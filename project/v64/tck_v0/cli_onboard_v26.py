"""Public Onboarding CLI v26: Commit-Pointer Cache Binding & Evaluator-Mismatch Fail-Closed Guard (100% stdlib).

Fixes v25 cache-binding & mismatched-evaluator gaps while preserving v24 concurrency isolation,
v22 native O_BINARY writes, and v25 cross-version upgrade & evaluator-aware rollback:
1. Unique `commit_id` + `commit_sha256` (SHA-256 of `current_commit.json` bytes) on every commit/rollback.
2. Strict `tck_cache_v26` binding on `(cache_schema, commit_sha256, revision, state_hash, config_hash,
   evaluator_version, evaluator_semantics, field_fingerprint)` with explicit `invalidation_reasons`.
3. Unbound `--registry` dry-run NEVER returns cache hits (`UNBOUND_REGISTRY_MODE_NO_COMMIT_POINTER`),
   and legacy cache schemas (`tck_revision_bound_cache_v19`, `tck_cache_v25`) are ALWAYS invalidated
   (`STALE_LEGACY_CACHE_SCHEMA`).
4. Fail-closed `--expected-evaluator-version` and `--expected-evaluator-semantics` guards on
   `read-active` and `dry-run` (exit 6, `EVALUATOR_VERSION_MISMATCH`).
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
    load_and_validate_input_batch,
    load_and_validate_registry_v17,
)
from tck_v0.cli_onboard_v18 import COMMIT_FILENAME, REVISIONS_DIRNAME
from tck_v0.cli_onboard_v19 import _field_fingerprint, _review_action_for_status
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
from tck_v0.semantic_contract_v17 import ContractValidationError
from tck_v0.static_mapper_v25 import (
    SafeStaticMapperV25,
    semantics_for_evaluator_version,
)

CLI_VERSION = "26.0.0"
CACHE_SCHEMA_V26 = "tck_cache_v26"


class EvaluatorVersionMismatchError(ValueError):
    """Raised when active revision's evaluator does not match client's expected evaluator."""

    def __init__(self, message: str, *, expected: str, actual: str) -> None:
        super().__init__(message)
        self.expected = expected
        self.actual = actual


def _canonical_contract_id(state_hash: str) -> str:
    return f"tck-v26:{state_hash[:16]}"


def load_and_validate_registry_v26(
    registry_path: Path,
    *,
    evaluator_version: Optional[str] = None,
) -> Tuple[SafeStaticMapperV25, Dict[str, Any]]:
    base_mapper, meta = load_and_validate_registry_v17(registry_path)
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


def load_committed_mapper_v26_readonly(
    dest: Path,
    *,
    expected_evaluator_version: Optional[str] = None,
    expected_evaluator_semantics: Optional[str] = None,
) -> Tuple[SafeStaticMapperV25, Dict[str, Any], int, Dict[str, Any], str]:
    commit_path = dest / COMMIT_FILENAME
    if not commit_path.exists():
        raise InputValidationError("No active commit found in destination.", field_path="dest")
    commit_bytes = commit_path.read_bytes()
    commit_sha256 = hashlib.sha256(commit_bytes).hexdigest()
    commit = json.loads(commit_bytes.decode("utf-8"))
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
    return mapper, meta, int(commit["revision"]), commit, commit_sha256


def run_dry_run_v26(
    mapper: SafeStaticMapperV25,
    meta: Dict[str, Any],
    input_path: Path,
    *,
    active_revision: Optional[int] = None,
    active_commit_sha256: Optional[str] = None,
    cache_file: Optional[Path] = None,
    write_cache: Optional[Path] = None,
) -> Dict[str, Any]:
    batch_id, specs = load_and_validate_input_batch(input_path)
    loaded_cache: Dict[str, Dict[str, Any]] = {}
    loaded_cache_schema: Optional[str] = None
    cache_invalidation_events: List[Dict[str, Any]] = []
    cache_hits = 0
    cache_misses = 0
    cache_invalidations = 0

    if cache_file is not None and cache_file.exists():
        raw_cache = json.loads(cache_file.read_text(encoding="utf-8"))
        loaded_cache_schema = raw_cache.get("cache_schema")
        for entry in raw_cache.get("entries", []):
            key = entry.get("source_key")
            if isinstance(key, str):
                loaded_cache[key] = entry

    live_results = mapper.map_batch(specs)
    decisions: List[Dict[str, Any]] = []
    human_review_queue: List[Dict[str, Any]] = []
    new_cache_entries: List[Dict[str, Any]] = []

    for spec, live_res in zip(specs, live_results):
        fp = _field_fingerprint(spec)
        cached = loaded_cache.get(spec.source_key)
        cache_status = "MISS"
        invalidation_reasons: List[str] = []

        if cached is not None:
            if active_revision is None or active_commit_sha256 is None:
                invalidation_reasons.append("UNBOUND_REGISTRY_MODE_NO_COMMIT_POINTER")
            else:
                if loaded_cache_schema != CACHE_SCHEMA_V26:
                    invalidation_reasons.append("STALE_LEGACY_CACHE_SCHEMA")
                if cached.get("commit_sha256") != active_commit_sha256:
                    invalidation_reasons.append("STALE_COMMIT_SHA256")
                if cached.get("revision") != active_revision:
                    invalidation_reasons.append("STALE_REVISION")
                if cached.get("state_hash") != mapper.state_hash:
                    invalidation_reasons.append("STALE_STATE_HASH")
                if cached.get("config_hash") != mapper.config_hash:
                    invalidation_reasons.append("STALE_CONFIG_HASH")
                if (
                    cached.get("evaluator_version") != mapper.evaluator_version
                    or cached.get("evaluator_semantics") != mapper.evaluator_semantics
                ):
                    invalidation_reasons.append("STALE_EVALUATOR_VERSION")
                if cached.get("field_fingerprint") != fp:
                    invalidation_reasons.append("STALE_FIELD_FINGERPRINT")

            if not invalidation_reasons:
                cache_status = "HIT"
                cache_hits += 1
            else:
                cache_status = "INVALIDATED"
                cache_invalidations += 1
                cache_invalidation_events.append(
                    {
                        "source_key": spec.source_key,
                        "invalidation_reasons": invalidation_reasons,
                        "cached_schema": loaded_cache_schema,
                        "cached_revision": cached.get("revision"),
                        "active_revision": active_revision,
                        "cached_evaluator_version": cached.get("evaluator_version"),
                        "active_evaluator_version": mapper.evaluator_version,
                        "cached_status": cached.get("status"),
                        "live_status": live_res.status,
                    }
                )
        else:
            cache_misses += 1

        needs_review, review_action = _review_action_for_status(live_res.status)
        item = {
            "source_key": spec.source_key,
            "status": live_res.status,
            "target": live_res.target,
            "reasons": list(live_res.reasons),
            "human_review_required": needs_review,
            "review_action": review_action,
            "cache_status": cache_status,
            "invalidation_reasons": invalidation_reasons,
        }
        decisions.append(item)
        if needs_review:
            human_review_queue.append(item)
        new_cache_entries.append(
            {
                "source_key": spec.source_key,
                "field_fingerprint": fp,
                "commit_sha256": active_commit_sha256,
                "state_hash": mapper.state_hash,
                "config_hash": mapper.config_hash,
                "revision": active_revision,
                "evaluator_version": mapper.evaluator_version,
                "evaluator_semantics": mapper.evaluator_semantics,
                "status": live_res.status,
                "target": live_res.target,
                "reasons": list(live_res.reasons),
            }
        )

    if write_cache is not None:
        write_cache.parent.mkdir(parents=True, exist_ok=True)
        write_cache.write_text(
            json.dumps(
                {
                    "cache_schema": CACHE_SCHEMA_V26,
                    "commit_sha256": active_commit_sha256,
                    "state_hash": mapper.state_hash,
                    "config_hash": mapper.config_hash,
                    "revision": active_revision,
                    "evaluator_version": mapper.evaluator_version,
                    "evaluator_semantics": mapper.evaluator_semantics,
                    "entries": new_cache_entries,
                },
                indent=2,
                sort_keys=True,
            ),
            encoding="utf-8",
            newline="\n",
        )

    counts = {
        "MAPPED": sum(1 for d in decisions if d["status"] == "MAPPED"),
        "ABSTAIN": sum(1 for d in decisions if d["status"] == "ABSTAIN"),
        "REJECT": sum(1 for d in decisions if d["status"] == "REJECT"),
    }
    return {
        "ok": True,
        "cli_version": CLI_VERSION,
        "batch_id": batch_id,
        "active_revision": active_revision,
        "active_commit_sha256": active_commit_sha256,
        "registry": meta,
        "counts": counts,
        "cache_summary": {
            "hits": cache_hits,
            "misses": cache_misses,
            "invalidations": cache_invalidations,
            "invalidation_events": cache_invalidation_events,
        },
        "human_review_queue": human_review_queue,
        "results": decisions,
    }


def publish_v26_internal(
    registry_path: Path,
    dest: Path,
    *,
    expected_prior_hash: Optional[str] = None,
    lock_timeout: float = 2.0,
    on_before_commit_replace: Optional[Callable[[], None]] = None,
    on_after_commit_replace: Optional[Callable[[], None]] = None,
) -> Dict[str, Any]:
    """Transactional publish with optional deterministic test hooks around atomic commit replace."""
    mapper, meta = load_and_validate_registry_v26(registry_path)
    _maybe_inject_fault_v20("after_validation")
    dest.mkdir(parents=True, exist_ok=True)

    with _exclusive_local_lock_v21(dest, timeout_s=lock_timeout):
        commit_path = dest / COMMIT_FILENAME
        existing_commit: Optional[Dict[str, Any]] = None
        if commit_path.exists():
            existing_commit = json.loads(commit_path.read_text(encoding="utf-8"))
        prior_hash = existing_commit["active_state_hash"] if existing_commit else None
        prior_rev = int(existing_commit["revision"]) if existing_commit else 0

        if existing_commit is not None:
            if not expected_prior_hash:
                raise StaleVersionConflictError(None, prior_hash)
            if expected_prior_hash != prior_hash:
                raise StaleVersionConflictError(expected_prior_hash, prior_hash)
        elif expected_prior_hash:
            raise StaleVersionConflictError(expected_prior_hash, None)

        next_rev = prior_rev + 1
        with tempfile.TemporaryDirectory(prefix=".tck_v26_stage_") as sd_str:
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

        # Deterministic hook: snapshot + commit_tmp are staged on disk, BEFORE atomic replace
        if on_before_commit_replace is not None:
            on_before_commit_replace()

        _atomic_replace_cross_platform(commit_tmp, commit_path)
        _fsync_dir(dest)

        # Deterministic hook: atomic replace has JUST committed the new pointer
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


def cmd_preflight_v26(_args: argparse.Namespace) -> int:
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


def cmd_validate_v26(args: argparse.Namespace) -> int:
    _, meta = load_and_validate_registry_v26(Path(args.registry))
    print(json.dumps({"ok": True, "cli_version": CLI_VERSION, "registry": meta}, indent=2, sort_keys=True))
    return 0


def cmd_dry_run_v26(args: argparse.Namespace) -> int:
    if bool(args.registry) == bool(args.dest):
        raise InputValidationError("Specify exactly one of --registry or --dest for dry-run.", field_path="dry_run")
    if args.dest:
        mapper, meta, rev, _, commit_sha = load_committed_mapper_v26_readonly(
            Path(args.dest),
            expected_evaluator_version=args.expected_evaluator_version,
            expected_evaluator_semantics=args.expected_evaluator_semantics,
        )
    else:
        mapper, meta = load_and_validate_registry_v26(Path(args.registry))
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
    print(json.dumps(out, indent=2, sort_keys=True))
    return 1 if (args.fail_on_reject and out["counts"]["REJECT"] > 0) else 0


def cmd_publish_v26(args: argparse.Namespace) -> int:
    out = publish_v26_internal(
        Path(args.registry),
        Path(args.dest),
        expected_prior_hash=args.expected_prior_hash,
        lock_timeout=args.lock_timeout,
    )
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0


def cmd_rollback_v26(args: argparse.Namespace) -> int:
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
        current = json.loads(commit_path.read_text(encoding="utf-8"))
        prev = current.get("previous_commit")
        if not prev:
            raise InputValidationError("No previous revision recorded for rollback.", field_path="previous_commit")
        if args.expected_active_hash and args.expected_active_hash != current["active_state_hash"]:
            raise StaleVersionConflictError(args.expected_active_hash, current["active_state_hash"])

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


def cmd_read_active_v26(args: argparse.Namespace) -> int:
    _, meta, rev, commit, commit_sha = load_committed_mapper_v26_readonly(
        Path(args.dest),
        expected_evaluator_version=args.expected_evaluator_version,
        expected_evaluator_semantics=args.expected_evaluator_semantics,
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


def build_parser_v26() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="tck-onboard-v26")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("preflight").set_defaults(func=cmd_preflight_v26)
    pv = sub.add_parser("validate")
    pv.add_argument("--registry", required=True)
    pv.set_defaults(func=cmd_validate_v26)
    pd = sub.add_parser("dry-run")
    pd.add_argument("--registry", default=None)
    pd.add_argument("--dest", default=None)
    pd.add_argument("--input", required=True)
    pd.add_argument("--cache-file", default=None)
    pd.add_argument("--write-cache", default=None)
    pd.add_argument("--expected-evaluator-version", default=None)
    pd.add_argument("--expected-evaluator-semantics", default=None)
    pd.add_argument("--fail-on-reject", action="store_true")
    pd.set_defaults(func=cmd_dry_run_v26)
    pp = sub.add_parser("publish")
    pp.add_argument("--registry", required=True)
    pp.add_argument("--dest", required=True)
    pp.add_argument("--expected-prior-hash", default=None)
    pp.add_argument("--lock-timeout", type=float, default=2.0)
    pp.set_defaults(func=cmd_publish_v26)
    pr = sub.add_parser("rollback")
    pr.add_argument("--dest", required=True)
    pr.add_argument("--expected-active-hash", default=None)
    pr.add_argument("--evaluator-policy", default="refuse-ambiguous", choices=VALID_EVALUATOR_POLICIES)
    pr.add_argument("--lock-timeout", type=float, default=2.0)
    pr.set_defaults(func=cmd_rollback_v26)
    pa = sub.add_parser("read-active")
    pa.add_argument("--dest", required=True)
    pa.add_argument("--expected-evaluator-version", default=None)
    pa.add_argument("--expected-evaluator-semantics", default=None)
    pa.set_defaults(func=cmd_read_active_v26)
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser_v26()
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
