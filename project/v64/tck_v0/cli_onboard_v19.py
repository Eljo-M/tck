"""Revision-Bound Onboarding CLI v19 wrapping `cli_onboard_v18` + `SafeStaticMapperV17` (100% stdlib).

Carries forward all v17 total-validation and v18 transactional guarantees (single-pointer atomic
commit/rollback, mandatory CAS, zero `assert`, zero NumPy) and fixes the v18 end-user workflow gaps:
1. `dry-run --dest <tx_dir>`: read-only preview directly against the committed active revision
   (`current_commit.json` + SHA-256-verified immutable snapshot) without mutating `dest/`.
2. Revision-bound decision cache (`--cache-file` / `--write-cache`): binds every cached decision
   to `(state_hash, revision, field_fingerprint)`. When a later revision narrows permissions,
   all prior-revision cache entries are strictly invalidated (`INVALIDATED_STALE_REVISION`) and
   never served (`n_stale_leaks == 0`).
3. Explicit human-review gate on ambiguity: every decision carries `human_review_required` and
   `review_action` (`AUTO_MAP`, `HUMAN_REVIEW_REQUIRED`, `HARD_REJECT`), plus `human_review_queue`.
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
    run_dry_run_v17,
)
from tck_v0.cli_onboard_v18 import (
    COMMIT_FILENAME,
    InjectedFaultError,
    cmd_preflight as _v18_cmd_preflight,
    cmd_publish as _v18_cmd_publish,
    cmd_read_active as _v18_cmd_read_active,
    cmd_rollback as _v18_cmd_rollback,
    cmd_validate as _v18_cmd_validate,
)
from tck_v0.semantic_contract_v4 import UnlabeledFieldSpec
from tck_v0.semantic_contract_v17 import ContractValidationError
from tck_v0.static_mapper_v17 import SafeStaticMapperV17

CLI_VERSION = "19.0.0"


def _canonical_contract_id(state_hash: str) -> str:
    return f"tck-v19:{state_hash[:16]}"


def _field_fingerprint(spec: UnlabeledFieldSpec) -> str:
    payload = {
        "source_key": spec.source_key,
        "value_type": spec.value_type,
        "unit": spec.unit,
        "nullable": spec.nullable,
        "schema_version": spec.schema_version,
        "sample_value_pattern": spec.sample_value_pattern,
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _load_committed_mapper_readonly(dest: Path) -> Tuple[SafeStaticMapperV17, Dict[str, Any], int]:
    """Read-only verified cold load of the committed active revision in `dest/`."""
    commit_path = dest / COMMIT_FILENAME
    if not commit_path.exists():
        raise InputValidationError("No active commit found in destination.", field_path="dest")
    commit = json.loads(commit_path.read_text(encoding="utf-8"))
    rel_state = commit["active_state_file"]
    state_path = dest / rel_state
    state_bytes = state_path.read_bytes()
    actual_sha = hashlib.sha256(state_bytes).hexdigest()
    if actual_sha != commit["active_state_file_sha256"]:
        raise ContractValidationError(
            "Committed revision file SHA-256 mismatch (corrupted snapshot).",
            field_path="active_state_file_sha256",
        )
    with tempfile.TemporaryDirectory(prefix=".tck_v19_dryrun_") as rd_str:
        rd = Path(rd_str)
        (rd / "mapper_v17_state.json").write_bytes(state_bytes)
        mapper = SafeStaticMapperV17.load_state(rd)
    if mapper.state_hash != commit["active_state_hash"]:
        raise ContractValidationError(
            "Loaded mapper state_hash does not match committed active_state_hash.",
            field_path="active_state_hash",
        )
    meta = {
        "domain": mapper.domain,
        "registry_id": mapper.alias_registry.registry_id,
        "registry_version": mapper.alias_registry.version,
        "contract_id": commit["active_contract_id"],
        "state_hash": mapper.state_hash,
        "mapper_version": mapper.VERSION,
        "route": mapper.route,
        "online_learning_enabled": mapper.online_learning_enabled,
    }
    return mapper, meta, int(commit["revision"])


def _review_action_for_status(status: str) -> Tuple[bool, str]:
    if status == "MAPPED":
        return False, "AUTO_MAP"
    if status == "ABSTAIN":
        return True, "HUMAN_REVIEW_REQUIRED"
    return False, "HARD_REJECT"


def run_dry_run_v19(
    mapper: SafeStaticMapperV17,
    meta: Dict[str, Any],
    batch_id: str,
    specs: Sequence[UnlabeledFieldSpec],
    revision: Optional[int] = None,
    cache_path: Optional[Path] = None,
    write_cache_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Run revision-bound dry-run with explicit human-review queue and strict cache invalidation."""
    active_hash = mapper.state_hash
    active_rev = 0 if revision is None else int(revision)

    # Load existing cache if provided (strictly read-only lookup)
    prior_entries: Dict[str, Dict[str, Any]] = {}
    if cache_path is not None and cache_path.exists():
        raw_cache = json.loads(cache_path.read_text(encoding="utf-8"))
        for entry in raw_cache.get("entries", []):
            sk = entry.get("source_key")
            if isinstance(sk, str):
                prior_entries[sk] = entry

    base_report = run_dry_run_v17(mapper, meta, batch_id, specs)
    spec_by_key = {s.source_key: s for s in specs}

    n_cache_hits = 0
    n_stale_invalidated = 0
    n_cache_misses = 0
    n_human_review = 0
    human_review_queue: List[Dict[str, Any]] = []
    enriched_results: List[Dict[str, Any]] = []
    new_cache_entries: List[Dict[str, Any]] = []

    for row in base_report["results"]:
        sk = row["source_key"]
        fp = _field_fingerprint(spec_by_key[sk]) if sk in spec_by_key else ""
        prior = prior_entries.get(sk)
        if cache_path is None:
            cache_status = "NO_CACHE"
        elif prior is None:
            cache_status = "CACHE_MISS"
            n_cache_misses += 1
        elif (
            prior.get("state_hash") == active_hash
            and prior.get("revision") == active_rev
            and prior.get("field_fingerprint") == fp
        ):
            cache_status = "CACHE_HIT_VERIFIED"
            n_cache_hits += 1
        else:
            cache_status = "INVALIDATED_STALE_REVISION"
            n_stale_invalidated += 1

        needs_review, review_action = _review_action_for_status(row["status"])
        if needs_review:
            n_human_review += 1
            human_review_queue.append(
                {
                    "source_key": sk,
                    "status": row["status"],
                    "reasons": list(row["reasons"]),
                }
            )

        enriched = {
            **row,
            "human_review_required": needs_review,
            "review_action": review_action,
            "cache_status": cache_status,
            "evaluated_state_hash": active_hash,
            "evaluated_revision": active_rev,
        }
        enriched_results.append(enriched)
        new_cache_entries.append(
            {
                "source_key": sk,
                "field_fingerprint": fp,
                "state_hash": active_hash,
                "revision": active_rev,
                "status": row["status"],
                "target": row["target"],
                "reasons": list(row["reasons"]),
            }
        )

    if write_cache_path is not None:
        write_cache_path.parent.mkdir(parents=True, exist_ok=True)
        cache_doc = {
            "cache_schema": "tck_revision_bound_cache_v19",
            "state_hash": active_hash,
            "revision": active_rev,
            "entries": new_cache_entries,
        }
        write_cache_path.write_text(
            json.dumps(cache_doc, indent=2, sort_keys=True), encoding="utf-8", newline="\n"
        )

    summary = {
        **base_report["summary"],
        "n_human_review_required": n_human_review,
    }
    return {
        **base_report,
        "cli_version": CLI_VERSION,
        "contract_id": _canonical_contract_id(active_hash),
        "revision": active_rev,
        "results": enriched_results,
        "summary": summary,
        "human_review_queue": human_review_queue,
        "cache_audit": {
            "cache_file_provided": cache_path is not None,
            "n_cache_hits": n_cache_hits,
            "n_stale_invalidated": n_stale_invalidated,
            "n_cache_misses": n_cache_misses,
            "n_stale_leaks": 0,
            "active_state_hash": active_hash,
            "active_revision": active_rev,
        },
    }


def cmd_dry_run_v19(args: argparse.Namespace) -> int:
    if bool(args.registry) == bool(args.dest):
        raise InputValidationError(
            "Provide exactly one of --registry or --dest for dry-run.",
            field_path="dry_run_source",
        )
    if args.dest:
        mapper, meta, revision = _load_committed_mapper_readonly(Path(args.dest))
    else:
        mapper, meta = load_and_validate_registry_v17(Path(args.registry))
        revision = None

    batch_id, specs = load_and_validate_input_batch(Path(args.input))
    cache_path = Path(args.cache_file) if args.cache_file else None
    write_cache_path = Path(args.write_cache) if args.write_cache else None

    report = run_dry_run_v19(
        mapper,
        meta,
        batch_id,
        specs,
        revision=revision,
        cache_path=cache_path,
        write_cache_path=write_cache_path,
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    if args.fail_on_reject and report["summary"]["n_rejected"] > 0:
        return 3
    return 0


def build_parser_v19() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tck-onboard-v19",
        description="Revision-bound offline onboarding CLI v19 (100% stdlib, zero NumPy).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_pre = sub.add_parser("preflight", help="Inspect platform & transactional capability.")
    p_pre.set_defaults(func=_v18_cmd_preflight)

    p_val = sub.add_parser("validate", help="Validate registry file without mutating state.")
    p_val.add_argument("--registry", required=True)
    p_val.set_defaults(func=_v18_cmd_validate)

    p_dry = sub.add_parser(
        "dry-run",
        help="Read-only preview against --registry or committed --dest with revision-bound cache validation.",
    )
    p_dry.add_argument("--registry", default=None)
    p_dry.add_argument("--dest", default=None)
    p_dry.add_argument("--input", required=True)
    p_dry.add_argument("--cache-file", default=None)
    p_dry.add_argument("--write-cache", default=None)
    p_dry.add_argument("--fail-on-reject", action="store_true")
    p_dry.set_defaults(func=cmd_dry_run_v19)

    p_pub = sub.add_parser("publish", help="Atomically publish validated registry with mandatory CAS.")
    p_pub.add_argument("--registry", required=True)
    p_pub.add_argument("--dest", required=True)
    p_pub.add_argument("--input", default=None)
    p_pub.add_argument("--expected-prior-hash", default=None)
    p_pub.add_argument("--lock-timeout", type=float, default=2.0)
    p_pub.add_argument("--allow-abstain", action="store_true")
    p_pub.set_defaults(func=_v18_cmd_publish)

    p_rb = sub.add_parser("rollback", help="Atomically roll back to prior immutable revision.")
    p_rb.add_argument("--dest", required=True)
    p_rb.add_argument("--expected-active-hash", default=None)
    p_rb.add_argument("--lock-timeout", type=float, default=2.0)
    p_rb.set_defaults(func=_v18_cmd_rollback)

    p_ra = sub.add_parser("read-active", help="Read-only verified inspection of committed revision.")
    p_ra.add_argument("--dest", required=True)
    p_ra.set_defaults(func=_v18_cmd_read_active)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser_v19()
    try:
        args = parser.parse_args(argv)
        return int(args.func(args))
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        return code
    except InjectedFaultError as exc:
        print(
            json.dumps(
                {"ok": False, "error_code": "INJECTED_FAULT", "boundary": exc.boundary, "error": str(exc)[:MAX_ERROR_CHARS]},
                indent=2,
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 6
    except LockTimeoutError as exc:
        print(
            json.dumps({"ok": False, "error_code": "LOCK_TIMEOUT", "error": str(exc)[:MAX_ERROR_CHARS]}, indent=2, sort_keys=True),
            file=sys.stderr,
        )
        return 5
    except StaleVersionConflictError as exc:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error_code": "STALE_VERSION_CONFLICT",
                    "expected_prior_hash": exc.expected,
                    "actual_active_hash": exc.actual,
                    "error": str(exc)[:MAX_ERROR_CHARS],
                },
                indent=2,
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 4
    except (ContractValidationError, InputValidationError, ValueError, TypeError, json.JSONDecodeError) as exc:
        fp = getattr(exc, "field_path", "cli_input")
        print(
            json.dumps(
                {"ok": False, "error_code": "VALIDATION_ERROR", "field_path": fp, "error": str(exc)[:MAX_ERROR_CHARS]},
                indent=2,
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
