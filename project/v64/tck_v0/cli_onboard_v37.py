"""Public Onboarding CLI v37: Identity-Precedent Key-Unit Conflict Scoping (100% stdlib).

Minimal, maintainable extension of `cli_onboard_v28` fixing the two bugs discovered by the
v29 bounded randomized state-machine oracle:
1. Structured `InjectedFaultV20Error` handling (`after_replace` lost response):
   Passes `after_replace=True` to `_maybe_inject_fault_v20` and reads `exc.boundary` +
   `exc.commit_outcome` (fixing the `AttributeError: 'InjectedFaultV20Error' object has no
   attribute 'stage'` crash in v26/v28), returning structured JSON on stderr with exit code 5.
2. Bounded Multi-Step `rollback_history` Stack:
   Preserves a bounded undo chain (`rollback_history`, max 64 entries) across `publish` and
   `rollback` while maintaining `previous_commit = rollback_history[-1]` for backward
   compatibility, enabling repeated rollbacks (`rev=3 -> rev=2 -> rev=1`) without losing
   earlier revision pointers.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from tck_v0.cli_onboard_v17 import (
    MAX_ERROR_CHARS,
    InputValidationError,
    LockTimeoutError,
    StaleVersionConflictError,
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
    EvaluatorVersionMismatchError,
    run_dry_run_v26,
)
from tck_v0.cli_onboard_v28 import (
    load_and_validate_registry_v28,
    load_committed_mapper_v28_readonly,
)
from tck_v0.semantic_contract_v17 import ContractValidationError
from tck_v0.static_mapper_v25 import semantics_for_evaluator_version

CLI_VERSION = "37.0.0"
MAX_ROLLBACK_HISTORY = 64


def _canonical_contract_id(state_hash: str) -> str:
    return f"tck-v29:{state_hash[:16]}"


def _extract_rollback_stack(commit: Dict[str, Any]) -> List[Dict[str, Any]]:
    raw_hist = commit.get("rollback_history")
    if isinstance(raw_hist, list):
        return [dict(item) for item in raw_hist if isinstance(item, dict)]
    prev = commit.get("previous_commit")
    if isinstance(prev, dict):
        return [dict(prev)]
    return []


def _commit_pointer_entry(commit: Dict[str, Any], commit_sha256: Optional[str]) -> Dict[str, Any]:
    return {
        "revision": commit["revision"],
        "commit_id": commit.get("commit_id"),
        "commit_sha256": commit_sha256,
        "active_state_hash": commit["active_state_hash"],
        "active_config_hash": commit.get("active_config_hash"),
        "effective_evaluator_version": commit.get("effective_evaluator_version"),
        "active_contract_id": commit["active_contract_id"],
        "active_state_file": commit["active_state_file"],
        "active_state_file_sha256": commit["active_state_file_sha256"],
    }


def load_and_validate_registry_v29(
    registry_path: Path,
    *,
    evaluator_version: Optional[str] = None,
):
    mapper, meta = load_and_validate_registry_v28(
        registry_path,
        evaluator_version=evaluator_version or CLI_VERSION,
    )
    mapper.persisted_code_version = CLI_VERSION
    # Recompute state_hash with persisted_code_version=29.0.0
    from tck_v0.static_mapper_v25 import SafeStaticMapperV25

    mapper_v29 = SafeStaticMapperV25(
        domain=mapper.domain,
        canonical_fields=mapper.canonical_fields,
        namespace_contracts=mapper.namespace_contracts,
        alias_registry=mapper.alias_registry,
        online_learning_enabled=False,
        persisted_code_version=CLI_VERSION,
        evaluator_version=evaluator_version or CLI_VERSION,
    )
    meta["mapper_version"] = CLI_VERSION
    meta["persisted_code_version"] = mapper_v29.persisted_code_version
    meta["evaluator_version"] = mapper_v29.evaluator_version
    meta["evaluator_semantics"] = mapper_v29.evaluator_semantics
    meta["config_hash"] = mapper_v29.config_hash
    meta["state_hash"] = mapper_v29.state_hash
    meta["contract_id"] = _canonical_contract_id(mapper_v29.state_hash)
    return mapper_v29, meta


def publish_v29_internal(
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
    """Transactional publish with alias-conflict refusal, generation CAS, rollback stack, and safe fault metadata."""
    mapper, meta = load_and_validate_registry_v29(registry_path)
    _maybe_inject_fault_v20("after_validation", after_replace=False, attempted_state_hash=mapper.state_hash, dest=dest)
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
        with tempfile.TemporaryDirectory(prefix=".tck_v29_stage_") as sd_str:
            sd = Path(sd_str)
            state_bytes = mapper.save_state(sd).read_bytes()
        state_sha = hashlib.sha256(state_bytes).hexdigest()

        rev_dir = dest / REVISIONS_DIRNAME
        rev_rel = f"{REVISIONS_DIRNAME}/rev_{next_rev:04d}_{mapper.state_hash[:12]}.json"
        rev_final = dest / rev_rel
        rev_tmp = _write_all_fsync_temp(rev_dir, f"rev_{next_rev:04d}", state_bytes, stage="revision_snapshot")
        _atomic_replace_cross_platform(rev_tmp, rev_final)
        _fsync_dir(rev_dir)
        _maybe_inject_fault_v20(
            "after_stage_before_replace",
            after_replace=False,
            attempted_state_hash=mapper.state_hash,
            dest=dest,
        )

        rollback_history: List[Dict[str, Any]] = []
        if existing_commit is not None:
            rollback_history = _extract_rollback_stack(existing_commit)
            rollback_history.append(_commit_pointer_entry(existing_commit, existing_commit_sha256))
            if len(rollback_history) > MAX_ROLLBACK_HISTORY:
                rollback_history = rollback_history[-MAX_ROLLBACK_HISTORY:]

        commit_id = uuid.uuid4().hex
        new_commit: Dict[str, Any] = {
            "schema_version": "tck_commit_v29",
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
            "previous_commit": rollback_history[-1] if rollback_history else None,
            "rollback_history": rollback_history,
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

        _maybe_inject_fault_v20(
            "after_replace",
            after_replace=True,
            attempted_state_hash=mapper.state_hash,
            dest=dest,
        )

    return {
        "ok": True,
        "cli_version": CLI_VERSION,
        "commit_outcome": "COMMITTED",
        "commit_id": commit_id,
        "commit_sha256": commit_sha256,
        "revision": next_rev,
        "rollback_history_depth": len(rollback_history),
        "active_state_hash": mapper.state_hash,
        "active_config_hash": mapper.config_hash,
        "active_config_version": mapper.alias_registry.version,
        "effective_evaluator_version": mapper.evaluator_version,
        "effective_evaluator_semantics": mapper.evaluator_semantics,
        "active_contract_id": meta["contract_id"],
        "lock_backend": _lock_backend_name(),
    }


def cmd_preflight_v29(_args: argparse.Namespace) -> int:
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


def cmd_validate_v29(args: argparse.Namespace) -> int:
    _, meta = load_and_validate_registry_v29(Path(args.registry))
    print(json.dumps({"ok": True, "cli_version": CLI_VERSION, "registry": meta}, indent=2, sort_keys=True))
    return 0


def cmd_dry_run_v29(args: argparse.Namespace) -> int:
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
        meta["mapper_version"] = CLI_VERSION
    else:
        if args.expected_revision is not None or args.expected_commit_sha256 is not None:
            raise InputValidationError(
                "--expected-revision and --expected-commit-sha256 require --dest mode.",
                field_path="dry_run",
            )
        mapper, meta = load_and_validate_registry_v29(Path(args.registry))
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


def cmd_publish_v29(args: argparse.Namespace) -> int:
    out = publish_v29_internal(
        Path(args.registry),
        Path(args.dest),
        expected_prior_hash=args.expected_prior_hash,
        expected_prior_revision=args.expected_prior_revision,
        expected_prior_commit_sha256=args.expected_prior_commit_sha256,
        lock_timeout=args.lock_timeout,
    )
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0


def cmd_rollback_v29(args: argparse.Namespace) -> int:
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

        stack = _extract_rollback_stack(current)
        if not stack:
            raise InputValidationError("No previous revision recorded for rollback.", field_path="previous_commit")
        prev = stack[-1]
        remaining_history = stack[:-1]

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
            "schema_version": "tck_commit_v29",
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
            "previous_commit": remaining_history[-1] if remaining_history else None,
            "rollback_history": remaining_history,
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
                "rollback_history_depth": len(remaining_history),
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


def cmd_read_active_v29(args: argparse.Namespace) -> int:
    _, meta, rev, commit, commit_sha = load_committed_mapper_v28_readonly(
        Path(args.dest),
        expected_evaluator_version=args.expected_evaluator_version,
        expected_evaluator_semantics=args.expected_evaluator_semantics,
        expected_revision=args.expected_revision,
        expected_commit_sha256=args.expected_commit_sha256,
    )
    meta["mapper_version"] = CLI_VERSION
    stack = _extract_rollback_stack(commit)
    print(
        json.dumps(
            {
                "ok": True,
                "cli_version": CLI_VERSION,
                "revision": rev,
                "commit_id": commit.get("commit_id"),
                "commit_sha256": commit_sha,
                "rollback_history_depth": len(stack),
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


def build_parser_v29() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="tck-onboard-v29")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("preflight").set_defaults(func=cmd_preflight_v29)

    pv = sub.add_parser("validate")
    pv.add_argument("--registry", required=True)
    pv.set_defaults(func=cmd_validate_v29)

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
    pd.set_defaults(func=cmd_dry_run_v29)

    pp = sub.add_parser("publish")
    pp.add_argument("--registry", required=True)
    pp.add_argument("--dest", required=True)
    pp.add_argument("--expected-prior-hash", default=None)
    pp.add_argument("--expected-prior-revision", type=int, default=None)
    pp.add_argument("--expected-prior-commit-sha256", default=None)
    pp.add_argument("--lock-timeout", type=float, default=2.0)
    pp.set_defaults(func=cmd_publish_v29)

    pr = sub.add_parser("rollback")
    pr.add_argument("--dest", required=True)
    pr.add_argument("--expected-active-hash", default=None)
    pr.add_argument("--expected-active-revision", type=int, default=None)
    pr.add_argument("--expected-active-commit-sha256", default=None)
    pr.add_argument("--evaluator-policy", default="refuse-ambiguous", choices=VALID_EVALUATOR_POLICIES)
    pr.add_argument("--lock-timeout", type=float, default=2.0)
    pr.set_defaults(func=cmd_rollback_v29)

    pa = sub.add_parser("read-active")
    pa.add_argument("--dest", required=True)
    pa.add_argument("--expected-evaluator-version", default=None)
    pa.add_argument("--expected-evaluator-semantics", default=None)
    pa.add_argument("--expected-revision", type=int, default=None)
    pa.add_argument("--expected-commit-sha256", default=None)
    pa.set_defaults(func=cmd_read_active_v29)
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser_v29()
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
        print(
            json.dumps(
                {
                    "ok": False,
                    "error_code": "INJECTED_FAULT",
                    "stage": exc.boundary,
                    "commit_outcome": exc.commit_outcome,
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
