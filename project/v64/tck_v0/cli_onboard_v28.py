"""Public Onboarding CLI v28: Conflicting-Alias Refusal & ABA Generation-Safe CAS (100% stdlib).

Minimal, maintainable extension of `cli_onboard_v26` fixing the two remaining migration gaps:
1. Conflicting-Alias Refusal (`validate_alias_bindings_no_conflicts_v28`):
   Rejects overlapping `(leaf_tokens, allowed_namespaces)` alias bindings (including wildcard
   `allowed_namespaces=None` and case-insensitive namespace collisions) BEFORE hashing, staging,
   or writing any files (exit 2, `VALIDATION_ERROR`, `field_path="bindings[j]"`).
2. ABA Generation-Safe Compare-And-Swap & Read Pinning:
   - `publish`: `--expected-prior-revision` and `--expected-prior-commit-sha256` alongside
     `--expected-prior-hash` prevent a stale `rev=1` writer from reviving stale state on top of
     an ABA-restored `rev=3` commit that shares the same `active_state_hash` (exit 4,
     `STALE_VERSION_CONFLICT`).
   - `rollback`: `--expected-active-revision` and `--expected-active-commit-sha256` alongside
     `--expected-active-hash` (exit 4, `STALE_VERSION_CONFLICT`).
   - `read-active` & `dry-run --dest`: `--expected-revision` and `--expected-commit-sha256`
     fail closed on stale or mid-update generations (exit 4, `STALE_VERSION_CONFLICT`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from tck_v0.cli_onboard_v17 import (
    MAX_ERROR_CHARS,
    InputValidationError,
    LockTimeoutError,
    StaleVersionConflictError,
    load_and_validate_registry_v17,
)
from tck_v0.cli_onboard_v18 import COMMIT_FILENAME, REVISIONS_DIRNAME
from tck_v0.cli_onboard_v20 import (
    InjectedFaultV20Error,
    StagedWriteError,
    _fsync_dir,
    _maybe_inject_fault_v20,
    _write_all_fsync_temp,
)
from tck_v0.cli_onboard_v21 import (
    _atomic_replace_cross_platform,
    _exclusive_local_lock_v21,
    _lock_backend_name,
)
from tck_v0.cli_onboard_v25 import (
    VALID_EVALUATOR_POLICIES,
    AmbiguousEvaluatorRestoreError,
    _load_snapshot_bytes_readonly,
)
from tck_v0.cli_onboard_v26 import (
    CACHE_SCHEMA_V26,
    EvaluatorVersionMismatchError,
    run_dry_run_v26,
)
from tck_v0.semantic_contract_v7 import TypedAliasBinding
from tck_v0.semantic_contract_v17 import ContractValidationError
from tck_v0.static_mapper_v25 import (
    SafeStaticMapperV25,
    semantics_for_evaluator_version,
)

CLI_VERSION = "28.0.0"
CACHE_SCHEMA_V28 = CACHE_SCHEMA_V26


def _canonical_contract_id(state_hash: str) -> str:
    return f"tck-v28:{state_hash[:16]}"


def validate_alias_bindings_no_conflicts_v28(bindings: Sequence[TypedAliasBinding]) -> None:
    """Fail-closed check rejecting duplicate or conflicting alias bindings across overlapping namespaces."""
    for i in range(len(bindings)):
        b_i = bindings[i]
        ns_i = None if b_i.allowed_namespaces is None else {n.strip().lower() for n in b_i.allowed_namespaces}
        for j in range(i + 1, len(bindings)):
            b_j = bindings[j]
            if b_i.leaf_tokens != b_j.leaf_tokens:
                continue
            ns_j = None if b_j.allowed_namespaces is None else {n.strip().lower() for n in b_j.allowed_namespaces}
            overlaps = ns_i is None or ns_j is None or bool(ns_i & ns_j)
            if not overlaps:
                continue
            if b_i.target != b_j.target or (
                b_i.required_value_type == b_j.required_value_type
                and b_i.required_unit == b_j.required_unit
            ):
                raise InputValidationError(
                    f"Conflicting alias binding at bindings[{j}] for leaf_tokens={list(b_j.leaf_tokens)}: "
                    f"overlaps bindings[{i}] (targets {b_i.target!r} vs {b_j.target!r}).",
                    field_path=f"bindings[{j}]",
                )


def load_and_validate_registry_v28(
    registry_path: Path,
    *,
    evaluator_version: Optional[str] = None,
) -> Tuple[SafeStaticMapperV25, Dict[str, Any]]:
    base_mapper, meta = load_and_validate_registry_v17(registry_path)
    validate_alias_bindings_no_conflicts_v28(base_mapper.alias_registry.bindings)
    mapper = SafeStaticMapperV25(
        domain=base_mapper.domain,
        canonical_fields=base_mapper.canonical_fields,
        namespace_contracts=base_mapper.namespace_contracts,
        alias_registry=base_mapper.alias_registry,
        online_learning_enabled=False,
        persisted_code_version=CLI_VERSION,
        evaluator_version=evaluator_version or CLI_VERSION,
    )
    meta["mapper_version"] = CLI_VERSION
    meta["persisted_code_version"] = mapper.persisted_code_version
    meta["evaluator_version"] = mapper.evaluator_version
    meta["evaluator_semantics"] = mapper.evaluator_semantics
    meta["config_hash"] = mapper.config_hash
    meta["state_hash"] = mapper.state_hash
    meta["contract_id"] = _canonical_contract_id(mapper.state_hash)
    return mapper, meta


def load_committed_mapper_v28_readonly(
    dest: Path,
    *,
    expected_evaluator_version: Optional[str] = None,
    expected_evaluator_semantics: Optional[str] = None,
    expected_revision: Optional[int] = None,
    expected_commit_sha256: Optional[str] = None,
) -> Tuple[SafeStaticMapperV25, Dict[str, Any], int, Dict[str, Any], str]:
    commit_path = dest / COMMIT_FILENAME
    if not commit_path.exists():
        raise InputValidationError("No active commit found in destination.", field_path="dest")
    commit_bytes = commit_path.read_bytes()
    commit_sha256 = hashlib.sha256(commit_bytes).hexdigest()
    commit = json.loads(commit_bytes.decode("utf-8"))
    rev = int(commit["revision"])

    if expected_revision is not None and rev != expected_revision:
        raise StaleVersionConflictError(f"revision={expected_revision}", f"revision={rev}")
    if expected_commit_sha256 is not None and commit_sha256 != expected_commit_sha256:
        raise StaleVersionConflictError(f"commit_sha256={expected_commit_sha256}", f"commit_sha256={commit_sha256}")

    override_eval = commit.get("effective_evaluator_version")
    mapper = _load_snapshot_bytes_readonly(
        dest,
        commit["active_state_file"],
        commit["active_state_file_sha256"],
        commit["active_state_hash"],
        override_evaluator_version=override_eval,
    )
    if "active_config_hash" in commit and commit["active_config_hash"] != mapper.config_hash:
        raise ContractValidationError(
            "Committed active_config_hash does not match loaded configuration.",
            field_path="active_config_hash",
        )
    if expected_evaluator_version is not None and mapper.evaluator_version != expected_evaluator_version:
        raise EvaluatorVersionMismatchError(
            f"Active evaluator_version {mapper.evaluator_version!r} != expected {expected_evaluator_version!r}.",
            expected=expected_evaluator_version,
            actual=mapper.evaluator_version,
        )
    if expected_evaluator_semantics is not None and mapper.evaluator_semantics != expected_evaluator_semantics:
        raise EvaluatorVersionMismatchError(
            f"Active evaluator_semantics {mapper.evaluator_semantics!r} != expected {expected_evaluator_semantics!r}.",
            expected=expected_evaluator_semantics,
            actual=mapper.evaluator_semantics,
        )
    meta = {
        "domain": mapper.domain,
        "registry_id": mapper.alias_registry.registry_id,
        "registry_version": mapper.alias_registry.version,
        "contract_id": commit["active_contract_id"],
        "state_hash": mapper.state_hash,
        "config_hash": mapper.config_hash,
        "commit_sha256": commit_sha256,
        "commit_id": commit.get("commit_id"),
        "mapper_version": CLI_VERSION,
        "persisted_code_version": mapper.persisted_code_version,
        "evaluator_version": mapper.evaluator_version,
        "evaluator_semantics": mapper.evaluator_semantics,
        "route": mapper.route,
        "online_learning_enabled": False,
    }
    return mapper, meta, rev, commit, commit_sha256


def publish_v28_internal(
    registry_path: Path,
    dest: Path,
    *,
    expected_prior_hash: Optional[str] = None,
    expected_prior_revision: Optional[int] = None,
    expected_prior_commit_sha256: Optional[str] = None,
    lock_timeout: float = 2.0,
    on_before_commit_replace: Optional[Callable[[], None]] = None,
    on_after_commit_replace: Optional[Callable[[], None]] = None,
) -> Dict[str, Any]:
    """Transactional publish with conflicting-alias guard and ABA generation-safe CAS."""
    mapper, meta = load_and_validate_registry_v28(registry_path)
    _maybe_inject_fault_v20("after_validation")
    dest.mkdir(parents=True, exist_ok=True)

    with _exclusive_local_lock_v21(dest, timeout_s=lock_timeout):
        commit_path = dest / COMMIT_FILENAME
        existing_commit: Optional[Dict[str, Any]] = None
        existing_commit_sha256: Optional[str] = None
        if commit_path.exists():
            raw_existing = commit_path.read_bytes()
            existing_commit_sha256 = hashlib.sha256(raw_existing).hexdigest()
            existing_commit = json.loads(raw_existing.decode("utf-8"))
        prior_hash = existing_commit["active_state_hash"] if existing_commit else None
        prior_rev = int(existing_commit["revision"]) if existing_commit else 0

        if existing_commit is not None:
            if not expected_prior_hash:
                raise StaleVersionConflictError(None, prior_hash)
            if expected_prior_hash != prior_hash:
                raise StaleVersionConflictError(expected_prior_hash, prior_hash)
            if expected_prior_revision is not None and expected_prior_revision != prior_rev:
                raise StaleVersionConflictError(f"revision={expected_prior_revision}", f"revision={prior_rev}")
            if expected_prior_commit_sha256 is not None and expected_prior_commit_sha256 != existing_commit_sha256:
                raise StaleVersionConflictError(
                    f"commit_sha256={expected_prior_commit_sha256}",
                    f"commit_sha256={existing_commit_sha256}",
                )
        else:
            if expected_prior_hash:
                raise StaleVersionConflictError(expected_prior_hash, None)
            if expected_prior_revision is not None and expected_prior_revision != 0:
                raise StaleVersionConflictError(f"revision={expected_prior_revision}", "revision=0")
            if expected_prior_commit_sha256 is not None:
                raise StaleVersionConflictError(f"commit_sha256={expected_prior_commit_sha256}", "commit_sha256=None")

        next_rev = prior_rev + 1
        with tempfile.TemporaryDirectory(prefix=".tck_v28_stage_") as sd_str:
            sd = Path(sd_str)
            state_bytes = mapper.save_state(sd).read_bytes()
        state_sha = hashlib.sha256(state_bytes).hexdigest()

        rev_dir = dest / REVISIONS_DIRNAME
        rev_rel = f"{REVISIONS_DIRNAME}/rev_{next_rev:04d}_{mapper.state_hash[:12]}.json"
        rev_final = dest / rev_rel
        rev_tmp = _write_all_fsync_temp(rev_dir, f"rev_{next_rev:04d}", state_bytes, stage="revision_snapshot")
        _atomic_replace_cross_platform(rev_tmp, rev_final)
        _fsync_dir(rev_dir)
        _maybe_inject_fault_v20("after_stage_before_replace")

        commit_id = uuid.uuid4().hex
        new_commit: Dict[str, Any] = {
            "schema_version": "tck_commit_v26",
            "commit_id": commit_id,
            "revision": next_rev,
            "active_state_hash": mapper.state_hash,
            "active_config_hash": mapper.config_hash,
            "active_config_version": mapper.alias_registry.version,
            "active_persisted_code_version": mapper.persisted_code_version,
            "effective_evaluator_version": mapper.evaluator_version,
            "effective_evaluator_semantics": mapper.evaluator_semantics,
            "active_contract_id": meta["contract_id"],
            "active_state_file": rev_rel,
            "active_state_file_sha256": state_sha,
            "previous_commit": (
                {
                    "revision": existing_commit["revision"],
                    "commit_id": existing_commit.get("commit_id"),
                    "commit_sha256": existing_commit_sha256,
                    "active_state_hash": existing_commit["active_state_hash"],
                    "active_config_hash": existing_commit.get("active_config_hash"),
                    "effective_evaluator_version": existing_commit.get("effective_evaluator_version"),
                    "active_contract_id": existing_commit["active_contract_id"],
                    "active_state_file": existing_commit["active_state_file"],
                    "active_state_file_sha256": existing_commit["active_state_file_sha256"],
                }
                if existing_commit
                else None
            ),
        }
        commit_bytes = json.dumps(new_commit, indent=2, sort_keys=True).encode("utf-8")
        commit_sha256 = hashlib.sha256(commit_bytes).hexdigest()
        commit_tmp = _write_all_fsync_temp(dest, "commit", commit_bytes, stage="commit_pointer")

        if on_before_commit_replace is not None:
            on_before_commit_replace()

        _atomic_replace_cross_platform(commit_tmp, commit_path)
        _fsync_dir(dest)

        if on_after_commit_replace is not None:
            on_after_commit_replace()

        _maybe_inject_fault_v20("after_replace")

    return {
        "ok": True,
        "cli_version": CLI_VERSION,
        "commit_outcome": "COMMITTED",
        "commit_id": commit_id,
        "commit_sha256": commit_sha256,
        "revision": next_rev,
        "active_state_hash": mapper.state_hash,
        "active_config_hash": mapper.config_hash,
        "active_config_version": mapper.alias_registry.version,
        "effective_evaluator_version": mapper.evaluator_version,
        "effective_evaluator_semantics": mapper.evaluator_semantics,
        "active_contract_id": meta["contract_id"],
        "lock_backend": _lock_backend_name(),
    }


def cmd_preflight_v28(_args: argparse.Namespace) -> int:
    backend = _lock_backend_name()
    print(
        json.dumps(
            {
                "ok": True,
                "cli_version": CLI_VERSION,
                "mapper_version": CLI_VERSION,
                "evaluator_semantics": semantics_for_evaluator_version(CLI_VERSION),
                "platform": sys.platform,
                "stdlib_only": True,
                "numpy_loaded": "numpy" in sys.modules,
                "lock_backend": backend,
                "publish_supported": backend in ("posix_flock", "win32_msvcrt"),
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


def cmd_validate_v28(args: argparse.Namespace) -> int:
    _, meta = load_and_validate_registry_v28(Path(args.registry))
    print(json.dumps({"ok": True, "cli_version": CLI_VERSION, "registry": meta}, indent=2, sort_keys=True))
    return 0


def cmd_dry_run_v28(args: argparse.Namespace) -> int:
    if bool(args.registry) == bool(args.dest):
        raise InputValidationError("Specify exactly one of --registry or --dest for dry-run.", field_path="dry_run")
    if args.dest:
        mapper, meta, rev, _, commit_sha = load_committed_mapper_v28_readonly(
            Path(args.dest),
            expected_evaluator_version=args.expected_evaluator_version,
            expected_evaluator_semantics=args.expected_evaluator_semantics,
            expected_revision=args.expected_revision,
            expected_commit_sha256=args.expected_commit_sha256,
        )
    else:
        if args.expected_revision is not None or args.expected_commit_sha256 is not None:
            raise InputValidationError(
                "--expected-revision and --expected-commit-sha256 require --dest mode.",
                field_path="dry_run",
            )
        mapper, meta = load_and_validate_registry_v28(Path(args.registry))
        if args.expected_evaluator_version and mapper.evaluator_version != args.expected_evaluator_version:
            raise EvaluatorVersionMismatchError(
                f"Active evaluator_version {mapper.evaluator_version!r} != expected {args.expected_evaluator_version!r}.",
                expected=args.expected_evaluator_version,
                actual=mapper.evaluator_version,
            )
        if args.expected_evaluator_semantics and mapper.evaluator_semantics != args.expected_evaluator_semantics:
            raise EvaluatorVersionMismatchError(
                f"Active evaluator_semantics {mapper.evaluator_semantics!r} != expected {args.expected_evaluator_semantics!r}.",
                expected=args.expected_evaluator_semantics,
                actual=mapper.evaluator_semantics,
            )
        rev = None
        commit_sha = None
    out = run_dry_run_v26(
        mapper,
        meta,
        Path(args.input),
        active_revision=rev,
        active_commit_sha256=commit_sha,
        cache_file=Path(args.cache_file) if args.cache_file else None,
        write_cache=Path(args.write_cache) if args.write_cache else None,
    )
    out["cli_version"] = CLI_VERSION
    print(json.dumps(out, indent=2, sort_keys=True))
    return 1 if (args.fail_on_reject and out["counts"]["REJECT"] > 0) else 0


def cmd_publish_v28(args: argparse.Namespace) -> int:
    out = publish_v28_internal(
        Path(args.registry),
        Path(args.dest),
        expected_prior_hash=args.expected_prior_hash,
        expected_prior_revision=args.expected_prior_revision,
        expected_prior_commit_sha256=args.expected_prior_commit_sha256,
        lock_timeout=args.lock_timeout,
    )
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0


def cmd_rollback_v28(args: argparse.Namespace) -> int:
    dest = Path(args.dest)
    policy = args.evaluator_policy
    if policy not in VALID_EVALUATOR_POLICIES:
        raise InputValidationError(
            f"Unsupported --evaluator-policy: {policy!r}", field_path="evaluator_policy"
        )
    with _exclusive_local_lock_v21(dest, timeout_s=args.lock_timeout):
        commit_path = dest / COMMIT_FILENAME
        if not commit_path.exists():
            raise InputValidationError("No active commit to roll back.", field_path="dest")
        raw_current = commit_path.read_bytes()
        current_sha = hashlib.sha256(raw_current).hexdigest()
        current = json.loads(raw_current.decode("utf-8"))
        prev = current.get("previous_commit")
        if not prev:
            raise InputValidationError("No previous revision recorded for rollback.", field_path="previous_commit")
        if args.expected_active_hash and args.expected_active_hash != current["active_state_hash"]:
            raise StaleVersionConflictError(args.expected_active_hash, current["active_state_hash"])
        if args.expected_active_revision is not None and args.expected_active_revision != int(current["revision"]):
            raise StaleVersionConflictError(
                f"revision={args.expected_active_revision}",
                f"revision={current['revision']}",
            )
        if args.expected_active_commit_sha256 is not None and args.expected_active_commit_sha256 != current_sha:
            raise StaleVersionConflictError(
                f"commit_sha256={args.expected_active_commit_sha256}",
                f"commit_sha256={current_sha}",
            )

        active_mapper = _load_snapshot_bytes_readonly(
            dest,
            current["active_state_file"],
            current["active_state_file_sha256"],
            current["active_state_hash"],
            override_evaluator_version=current.get("effective_evaluator_version"),
        )
        target_mapper = _load_snapshot_bytes_readonly(
            dest,
            prev["active_state_file"],
            prev["active_state_file_sha256"],
            prev["active_state_hash"],
            override_evaluator_version=prev.get("effective_evaluator_version"),
        )

        semantics_differ = active_mapper.evaluator_semantics != target_mapper.evaluator_semantics
        if semantics_differ and policy == "refuse-ambiguous":
            raise AmbiguousEvaluatorRestoreError(
                f"Refusing ambiguous cross-evaluator rollback: active uses "
                f"{active_mapper.evaluator_version} ({active_mapper.evaluator_semantics}), "
                f"target revision uses {target_mapper.evaluator_version} ({target_mapper.evaluator_semantics}).",
                active_evaluator=active_mapper.evaluator_version,
                target_evaluator=target_mapper.evaluator_version,
            )

        chosen_eval_ver = CLI_VERSION if policy == "upgrade-evaluator" else target_mapper.evaluator_version
        chosen_eval_sem = semantics_for_evaluator_version(chosen_eval_ver)
        next_rev = int(current["revision"]) + 1
        commit_id = uuid.uuid4().hex
        rolled: Dict[str, Any] = {
            "schema_version": "tck_commit_v26",
            "commit_id": commit_id,
            "revision": next_rev,
            "rolled_back_from_revision": current["revision"],
            "restored_revision": prev["revision"],
            "active_state_hash": prev["active_state_hash"],
            "active_config_hash": target_mapper.config_hash,
            "active_config_version": target_mapper.alias_registry.version,
            "active_persisted_code_version": target_mapper.persisted_code_version,
            "effective_evaluator_version": chosen_eval_ver,
            "effective_evaluator_semantics": chosen_eval_sem,
            "evaluator_policy_applied": policy,
            "evaluator_upgraded_on_rollback": chosen_eval_sem != target_mapper.evaluator_semantics,
            "active_contract_id": prev["active_contract_id"],
            "active_state_file": prev["active_state_file"],
            "active_state_file_sha256": prev["active_state_file_sha256"],
            "previous_commit": None,
        }
        commit_bytes = json.dumps(rolled, indent=2, sort_keys=True).encode("utf-8")
        commit_sha256 = hashlib.sha256(commit_bytes).hexdigest()
        commit_tmp = _write_all_fsync_temp(dest, "rollback_commit", commit_bytes, stage="commit_pointer")
        _atomic_replace_cross_platform(commit_tmp, commit_path)
        _fsync_dir(dest)

    print(
        json.dumps(
            {
                "ok": True,
                "cli_version": CLI_VERSION,
                "commit_outcome": "COMMITTED",
                "commit_id": commit_id,
                "commit_sha256": commit_sha256,
                "revision": next_rev,
                "restored_revision": prev["revision"],
                "active_state_hash": prev["active_state_hash"],
                "active_config_hash": target_mapper.config_hash,
                "active_config_version": target_mapper.alias_registry.version,
                "active_persisted_code_version": target_mapper.persisted_code_version,
                "effective_evaluator_version": chosen_eval_ver,
                "effective_evaluator_semantics": chosen_eval_sem,
                "evaluator_policy_applied": policy,
                "lock_backend": _lock_backend_name(),
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


def cmd_read_active_v28(args: argparse.Namespace) -> int:
    _, meta, rev, commit, commit_sha = load_committed_mapper_v28_readonly(
        Path(args.dest),
        expected_evaluator_version=args.expected_evaluator_version,
        expected_evaluator_semantics=args.expected_evaluator_semantics,
        expected_revision=args.expected_revision,
        expected_commit_sha256=args.expected_commit_sha256,
    )
    print(
        json.dumps(
            {
                "ok": True,
                "cli_version": CLI_VERSION,
                "revision": rev,
                "commit_id": commit.get("commit_id"),
                "commit_sha256": commit_sha,
                "active_state_hash": commit["active_state_hash"],
                "active_config_hash": meta["config_hash"],
                "active_config_version": meta["registry_version"],
                "persisted_code_version": meta["persisted_code_version"],
                "effective_evaluator_version": meta["evaluator_version"],
                "effective_evaluator_semantics": meta["evaluator_semantics"],
                "active_state_file": commit["active_state_file"],
                "active_state_file_sha256": commit["active_state_file_sha256"],
                "registry": meta,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


def build_parser_v28() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="tck-onboard-v28")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("preflight").set_defaults(func=cmd_preflight_v28)

    pv = sub.add_parser("validate")
    pv.add_argument("--registry", required=True)
    pv.set_defaults(func=cmd_validate_v28)

    pd = sub.add_parser("dry-run")
    pd.add_argument("--registry", default=None)
    pd.add_argument("--dest", default=None)
    pd.add_argument("--input", required=True)
    pd.add_argument("--cache-file", default=None)
    pd.add_argument("--write-cache", default=None)
    pd.add_argument("--expected-evaluator-version", default=None)
    pd.add_argument("--expected-evaluator-semantics", default=None)
    pd.add_argument("--expected-revision", type=int, default=None)
    pd.add_argument("--expected-commit-sha256", default=None)
    pd.add_argument("--fail-on-reject", action="store_true")
    pd.set_defaults(func=cmd_dry_run_v28)

    pp = sub.add_parser("publish")
    pp.add_argument("--registry", required=True)
    pp.add_argument("--dest", required=True)
    pp.add_argument("--expected-prior-hash", default=None)
    pp.add_argument("--expected-prior-revision", type=int, default=None)
    pp.add_argument("--expected-prior-commit-sha256", default=None)
    pp.add_argument("--lock-timeout", type=float, default=2.0)
    pp.set_defaults(func=cmd_publish_v28)

    pr = sub.add_parser("rollback")
    pr.add_argument("--dest", required=True)
    pr.add_argument("--expected-active-hash", default=None)
    pr.add_argument("--expected-active-revision", type=int, default=None)
    pr.add_argument("--expected-active-commit-sha256", default=None)
    pr.add_argument("--evaluator-policy", default="refuse-ambiguous", choices=VALID_EVALUATOR_POLICIES)
    pr.add_argument("--lock-timeout", type=float, default=2.0)
    pr.set_defaults(func=cmd_rollback_v28)

    pa = sub.add_parser("read-active")
    pa.add_argument("--dest", required=True)
    pa.add_argument("--expected-evaluator-version", default=None)
    pa.add_argument("--expected-evaluator-semantics", default=None)
    pa.add_argument("--expected-revision", type=int, default=None)
    pa.add_argument("--expected-commit-sha256", default=None)
    pa.set_defaults(func=cmd_read_active_v28)
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser_v28()
    try:
        args = parser.parse_args(argv)
        return int(args.func(args))
    except EvaluatorVersionMismatchError as exc:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error_code": "EVALUATOR_VERSION_MISMATCH",
                    "expected": exc.expected,
                    "actual": exc.actual,
                    "error": str(exc)[:MAX_ERROR_CHARS],
                },
                indent=2,
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 6
    except AmbiguousEvaluatorRestoreError as exc:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error_code": "AMBIGUOUS_EVALUATOR_RESTORE",
                    "commit_outcome": "DEFINITELY_UNCOMMITTED",
                    "active_evaluator_version": exc.active_evaluator,
                    "target_evaluator_version": exc.target_evaluator,
                    "error": str(exc)[:MAX_ERROR_CHARS],
                },
                indent=2,
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 2
    except (ContractValidationError, InputValidationError, ValueError) as exc:
        fp = getattr(exc, "field_path", None)
        print(
            json.dumps(
                {
                    "ok": False,
                    "error_code": "VALIDATION_ERROR",
                    "commit_outcome": "DEFINITELY_UNCOMMITTED",
                    "field_path": fp,
                    "error": str(exc)[:MAX_ERROR_CHARS],
                },
                indent=2,
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 2
    except LockTimeoutError as exc:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error_code": "LOCK_TIMEOUT",
                    "commit_outcome": "DEFINITELY_UNCOMMITTED",
                    "error": str(exc)[:MAX_ERROR_CHARS],
                },
                indent=2,
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 3
    except StaleVersionConflictError as exc:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error_code": "STALE_VERSION_CONFLICT",
                    "commit_outcome": "DEFINITELY_UNCOMMITTED",
                    "error": str(exc)[:MAX_ERROR_CHARS],
                },
                indent=2,
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 4
    except StagedWriteError as exc:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error_code": "STAGED_WRITE_ERROR",
                    "stage": exc.stage,
                    "reason": exc.reason,
                    "commit_outcome": "DEFINITELY_UNCOMMITTED",
                    "error": str(exc)[:MAX_ERROR_CHARS],
                },
                indent=2,
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 7
    except InjectedFaultV20Error as exc:
        outcome = "COMMITTED_AFTER_REPLACE_VERIFY_ACTIVE" if exc.stage == "after_replace" else "DEFINITELY_UNCOMMITTED"
        print(
            json.dumps(
                {
                    "ok": False,
                    "error_code": "INJECTED_FAULT",
                    "stage": exc.stage,
                    "commit_outcome": outcome,
                    "error": str(exc)[:MAX_ERROR_CHARS],
                },
                indent=2,
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 5


if __name__ == "__main__":
    raise SystemExit(main())
