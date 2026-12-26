"""Public Onboarding CLI v25: Cross-Version Upgrade & Evaluator-Aware Rollback (100% stdlib).

Fixes cross-version upgrade & exact-byte rollback evaluator-drift defects:
1. Separates `config_hash` (pure configuration) from `persisted_code_version` and
   `evaluator_version` (`17.0.0` legacy vs `23.0.0`/`24.0.0`/`25.0.0` domain-agnostic).
2. Cleanly reads real `cli_onboard_v21`, `v23`, `v24`, and `v25` committed states without
   failing on `state_hash` version mismatch, preserving persisted evaluator semantics by default.
3. On rollback across incompatible evaluator semantics (`legacy_strict_regex_v7` vs
   `domain_agnostic_id_v24`), refuses ambiguous restores by default (`AMBIGUOUS_EVALUATOR_RESTORE`,
   exit 2, `DEFINITELY_UNCOMMITTED`) unless caller explicitly sets `--evaluator-policy pin-persisted`
   (restores exact bytes AND exact historical evaluator semantics via zero-global-mutation injection)
   or `--evaluator-policy upgrade-evaluator` (explicitly upgrades evaluator semantics in audit log).
4. Binds decision caches to `(state_hash, config_hash, revision, evaluator_version, evaluator_semantics,
   field_fingerprint)` so any config, revision, or evaluator change invalidates stale caches (`0` leaks).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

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
from tck_v0.semantic_contract_v17 import ContractValidationError
from tck_v0.static_mapper_v25 import (
    SafeStaticMapperV25,
    semantics_for_evaluator_version,
)

CLI_VERSION = "25.0.0"
VALID_EVALUATOR_POLICIES = ("refuse-ambiguous", "pin-persisted", "upgrade-evaluator")


class AmbiguousEvaluatorRestoreError(ValueError):
    """Raised when rollback would cross incompatible evaluator semantics without explicit policy."""

    def __init__(self, message: str, *, active_evaluator: str, target_evaluator: str) -> None:
        super().__init__(message)
        self.active_evaluator = active_evaluator
        self.target_evaluator = target_evaluator


def _canonical_contract_id(state_hash: str) -> str:
    return f"tck-v25:{state_hash[:16]}"


def load_and_validate_registry_v25(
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
        persisted_code_version=SafeStaticMapperV25.VERSION,
        evaluator_version=evaluator_version or SafeStaticMapperV25.VERSION,
    )
    meta["mapper_version"] = mapper.VERSION
    meta["persisted_code_version"] = mapper.persisted_code_version
    meta["evaluator_version"] = mapper.evaluator_version
    meta["evaluator_semantics"] = mapper.evaluator_semantics
    meta["config_hash"] = mapper.config_hash
    meta["state_hash"] = mapper.state_hash
    meta["contract_id"] = _canonical_contract_id(mapper.state_hash)
    return mapper, meta


def _load_snapshot_bytes_readonly(
    dest: Path,
    rel_state_file: str,
    expected_file_sha256: str,
    expected_state_hash: str,
    *,
    override_evaluator_version: Optional[str] = None,
) -> SafeStaticMapperV25:
    state_path = dest / rel_state_file
    state_bytes = state_path.read_bytes()
    actual_sha = hashlib.sha256(state_bytes).hexdigest()
    if actual_sha != expected_file_sha256:
        raise ContractValidationError(
            "Committed revision file SHA-256 mismatch.",
            field_path="active_state_file_sha256",
        )
    with tempfile.TemporaryDirectory(prefix=".tck_v25_read_") as rd_str:
        rd = Path(rd_str)
        (rd / "mapper_v17_state.json").write_bytes(state_bytes)
        mapper = SafeStaticMapperV25.load_state(rd, override_evaluator_version=override_evaluator_version)
    if mapper.state_hash != expected_state_hash:
        raise ContractValidationError(
            "Loaded mapper state_hash mismatch.",
            field_path="active_state_hash",
        )
    return mapper


def load_committed_mapper_v25_readonly(
    dest: Path,
) -> Tuple[SafeStaticMapperV25, Dict[str, Any], int, Dict[str, Any]]:
    commit_path = dest / COMMIT_FILENAME
    if not commit_path.exists():
        raise InputValidationError("No active commit found in destination.", field_path="dest")
    commit = json.loads(commit_path.read_text(encoding="utf-8"))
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
    meta = {
        "domain": mapper.domain,
        "registry_id": mapper.alias_registry.registry_id,
        "registry_version": mapper.alias_registry.version,
        "contract_id": commit["active_contract_id"],
        "state_hash": mapper.state_hash,
        "config_hash": mapper.config_hash,
        "mapper_version": mapper.VERSION,
        "persisted_code_version": mapper.persisted_code_version,
        "evaluator_version": mapper.evaluator_version,
        "evaluator_semantics": mapper.evaluator_semantics,
        "route": mapper.route,
        "online_learning_enabled": False,
    }
    return mapper, meta, int(commit["revision"]), commit


def run_dry_run_v25(
    mapper: SafeStaticMapperV25,
    meta: Dict[str, Any],
    input_path: Path,
    *,
    active_revision: Optional[int] = None,
    cache_file: Optional[Path] = None,
    write_cache: Optional[Path] = None,
) -> Dict[str, Any]:
    batch_id, specs = load_and_validate_input_batch(input_path)
    loaded_cache: Dict[str, Dict[str, Any]] = {}
    cache_invalidation_events: List[Dict[str, Any]] = []
    cache_hits = 0
    cache_misses = 0
    cache_invalidations = 0

    if cache_file is not None and cache_file.exists():
        raw_cache = json.loads(cache_file.read_text(encoding="utf-8"))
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
        if cached is not None:
            same_binding = (
                cached.get("state_hash") == mapper.state_hash
                and cached.get("config_hash") == mapper.config_hash
                and cached.get("revision") == active_revision
                and cached.get("evaluator_version") == mapper.evaluator_version
                and cached.get("evaluator_semantics") == mapper.evaluator_semantics
                and cached.get("field_fingerprint") == fp
            )
            if same_binding:
                cache_status = "HIT"
                cache_hits += 1
            else:
                cache_status = "INVALIDATED_STALE_BINDING"
                cache_invalidations += 1
                cache_invalidation_events.append(
                    {
                        "source_key": spec.source_key,
                        "cached_revision": cached.get("revision"),
                        "active_revision": active_revision,
                        "cached_config_hash": cached.get("config_hash"),
                        "active_config_hash": mapper.config_hash,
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
        }
        decisions.append(item)
        if needs_review:
            human_review_queue.append(item)
        new_cache_entries.append(
            {
                "source_key": spec.source_key,
                "field_fingerprint": fp,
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
                    "cache_schema": "tck_cache_v25",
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


def cmd_preflight_v25(_args: argparse.Namespace) -> int:
    backend = _lock_backend_name()
    print(
        json.dumps(
            {
                "ok": True,
                "cli_version": CLI_VERSION,
                "mapper_version": SafeStaticMapperV25.VERSION,
                "evaluator_semantics": semantics_for_evaluator_version(SafeStaticMapperV25.VERSION),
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


def cmd_validate_v25(args: argparse.Namespace) -> int:
    _, meta = load_and_validate_registry_v25(Path(args.registry))
    print(json.dumps({"ok": True, "cli_version": CLI_VERSION, "registry": meta}, indent=2, sort_keys=True))
    return 0


def cmd_dry_run_v25(args: argparse.Namespace) -> int:
    if bool(args.registry) == bool(args.dest):
        raise InputValidationError("Specify exactly one of --registry or --dest for dry-run.", field_path="dry_run")
    if args.dest:
        mapper, meta, rev, _ = load_committed_mapper_v25_readonly(Path(args.dest))
    else:
        mapper, meta = load_and_validate_registry_v25(Path(args.registry))
        rev = None
    out = run_dry_run_v25(
        mapper,
        meta,
        Path(args.input),
        active_revision=rev,
        cache_file=Path(args.cache_file) if args.cache_file else None,
        write_cache=Path(args.write_cache) if args.write_cache else None,
    )
    print(json.dumps(out, indent=2, sort_keys=True))
    return 1 if (args.fail_on_reject and out["counts"]["REJECT"] > 0) else 0


def cmd_publish_v25(args: argparse.Namespace) -> int:
    dest = Path(args.dest)
    mapper, meta = load_and_validate_registry_v25(Path(args.registry))
    _maybe_inject_fault_v20("after_validation")
    dest.mkdir(parents=True, exist_ok=True)

    with _exclusive_local_lock_v21(dest, timeout_s=args.lock_timeout):
        commit_path = dest / COMMIT_FILENAME
        existing_commit: Optional[Dict[str, Any]] = None
        if commit_path.exists():
            existing_commit = json.loads(commit_path.read_text(encoding="utf-8"))
        prior_hash = existing_commit["active_state_hash"] if existing_commit else None
        prior_rev = int(existing_commit["revision"]) if existing_commit else 0

        if existing_commit is not None:
            if not args.expected_prior_hash:
                raise StaleVersionConflictError(None, prior_hash)
            if args.expected_prior_hash != prior_hash:
                raise StaleVersionConflictError(args.expected_prior_hash, prior_hash)
        elif args.expected_prior_hash:
            raise StaleVersionConflictError(args.expected_prior_hash, None)

        next_rev = prior_rev + 1
        with tempfile.TemporaryDirectory(prefix=".tck_v25_stage_") as sd_str:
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

        new_commit: Dict[str, Any] = {
            "schema_version": "tck_commit_v25",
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
        commit_tmp = _write_all_fsync_temp(dest, "commit", commit_bytes, stage="commit_pointer")
        _atomic_replace_cross_platform(commit_tmp, commit_path)
        _fsync_dir(dest)
        _maybe_inject_fault_v20("after_replace")

    print(
        json.dumps(
            {
                "ok": True,
                "cli_version": CLI_VERSION,
                "commit_outcome": "COMMITTED",
                "revision": next_rev,
                "active_state_hash": mapper.state_hash,
                "active_config_hash": mapper.config_hash,
                "active_config_version": mapper.alias_registry.version,
                "effective_evaluator_version": mapper.evaluator_version,
                "effective_evaluator_semantics": mapper.evaluator_semantics,
                "active_contract_id": meta["contract_id"],
                "lock_backend": _lock_backend_name(),
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


def cmd_rollback_v25(args: argparse.Namespace) -> int:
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

        # Load both active and target snapshots read-only to inspect evaluator semantics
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
                f"target revision uses {target_mapper.evaluator_version} ({target_mapper.evaluator_semantics}). "
                f"Specify --evaluator-policy pin-persisted or --evaluator-policy upgrade-evaluator.",
                active_evaluator=active_mapper.evaluator_version,
                target_evaluator=target_mapper.evaluator_version,
            )

        if policy == "upgrade-evaluator":
            chosen_eval_ver = SafeStaticMapperV25.VERSION
        else:
            chosen_eval_ver = target_mapper.evaluator_version
        chosen_eval_sem = semantics_for_evaluator_version(chosen_eval_ver)

        next_rev = int(current["revision"]) + 1
        rolled: Dict[str, Any] = {
            "schema_version": "tck_commit_v25",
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
        commit_tmp = _write_all_fsync_temp(dest, "rollback_commit", commit_bytes, stage="commit_pointer")
        _atomic_replace_cross_platform(commit_tmp, commit_path)
        _fsync_dir(dest)

    print(
        json.dumps(
            {
                "ok": True,
                "cli_version": CLI_VERSION,
                "commit_outcome": "COMMITTED",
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


def cmd_read_active_v25(args: argparse.Namespace) -> int:
    _, meta, rev, commit = load_committed_mapper_v25_readonly(Path(args.dest))
    print(
        json.dumps(
            {
                "ok": True,
                "cli_version": CLI_VERSION,
                "revision": rev,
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


def build_parser_v25() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="tck-onboard-v25")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("preflight").set_defaults(func=cmd_preflight_v25)
    pv = sub.add_parser("validate")
    pv.add_argument("--registry", required=True)
    pv.set_defaults(func=cmd_validate_v25)
    pd = sub.add_parser("dry-run")
    pd.add_argument("--registry", default=None)
    pd.add_argument("--dest", default=None)
    pd.add_argument("--input", required=True)
    pd.add_argument("--cache-file", default=None)
    pd.add_argument("--write-cache", default=None)
    pd.add_argument("--fail-on-reject", action="store_true")
    pd.set_defaults(func=cmd_dry_run_v25)
    pp = sub.add_parser("publish")
    pp.add_argument("--registry", required=True)
    pp.add_argument("--dest", required=True)
    pp.add_argument("--expected-prior-hash", default=None)
    pp.add_argument("--lock-timeout", type=float, default=2.0)
    pp.set_defaults(func=cmd_publish_v25)
    pr = sub.add_parser("rollback")
    pr.add_argument("--dest", required=True)
    pr.add_argument("--expected-active-hash", default=None)
    pr.add_argument("--evaluator-policy", default="refuse-ambiguous", choices=VALID_EVALUATOR_POLICIES)
    pr.add_argument("--lock-timeout", type=float, default=2.0)
    pr.set_defaults(func=cmd_rollback_v25)
    pa = sub.add_parser("read-active")
    pa.add_argument("--dest", required=True)
    pa.set_defaults(func=cmd_read_active_v25)
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser_v25()
    try:
        args = parser.parse_args(argv)
        return int(args.func(args))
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
