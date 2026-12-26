"""TCK v58 Independent On-Disk Store Inspector (100% stdlib, ZERO mapper imports).

Inspects a durable TCK store purely from on-disk JSON files and SHA-256 digests
WITHOUT importing `SafeStaticMapperV25`, `semantic_contract_*`, `cli_onboard_*`,
or `policy_conflict_audit_*`.

Used to independently verify:
1. `current_commit.json` byte integrity, schema/protocol identity, revision,
   active evaluator claim, and idempotency ledger consistency.
2. Snapshot file (`revisions/rev_*.json`) byte integrity and internal evaluator
   metadata (checked directly from raw JSON without constructing any mapper).
3. Immutable reviewed-correction receipts (`revisions/correction_rev_*.json`):
   byte SHA-256 verification, scope/evaluator binding against `current_commit.json`,
   1-to-1 batch cardinality check, before/after outcome audit, and NBSP conflict
   explanation provenance.
4. Rollback history chain & full inventory of immutable receipts on disk, proving
   that prior `revisions/rev_*.json` and `revisions/correction_rev_*.json` files
   remain intact across publications and rollbacks.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from tck_v0.committed_history_v61 import read_and_verify_committed_history_v61

COMMIT_FILENAME = "current_commit.json"
REVISIONS_DIRNAME = "revisions"

# Canonical evaluator version -> semantics table duplicated independently here
# so this inspector never imports `static_mapper_v25` or any `semantic_contract_*`.
INDEPENDENT_EVALUATOR_SEMANTICS: Dict[str, str] = {
    "17.0.0": "legacy_strict_regex_v7",
    "23.0.0": "domain_agnostic_id_v24",
    "24.0.0": "domain_agnostic_id_v24",
    "25.0.0": "domain_agnostic_id_v24",
    "26.0.0": "domain_agnostic_id_v24",
    "27.0.0": "domain_agnostic_id_v24",
    "28.0.0": "domain_agnostic_id_v24",
    "29.0.0": "domain_agnostic_id_v24",
    "34.0.0": "abstention_calibrated_v34",
    "35.0.0": "hardened_abstention_v35",
    "36.0.0": "hardened_abstention_v36",
    "37.0.0": "identity_precedent_v37",
    "39.0.0": "identity_precedent_v37",
    "42.0.0": "identity_precedent_v37",
    "44.0.0": "identity_precedent_v37",
    "45.0.0": "identity_precedent_v37",
    "46.0.0": "identity_precedent_v37",
    "47.0.0": "identity_precedent_v37",
    "48.0.0": "identity_precedent_v37",
    "49.0.0": "identity_precedent_v37",
    "50.0.0": "identity_precedent_v37",
    "51.0.0": "identity_precedent_v37",
    "52.0.0": "unicode_norm_dup_guard_v52",
    "53.0.0": "physical_bounds_v53",
    "54.0.0": "strict_unicode_control_v54",
}

FORBIDDEN_MAPPER_MODULES = (
    "tck_v0.static_mapper_v25",
    "tck_v0.semantic_contract_v52",
    "tck_v0.semantic_contract_v53",
    "tck_v0.semantic_contract_v54",
    "tck_v0.policy_conflict_audit_v56",
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _safe_rel_path(store_dir: Path, rel_path: str) -> Path:
    if not isinstance(rel_path, str) or not rel_path or rel_path.startswith("/") or ".." in Path(rel_path).parts:
        raise ValueError(f"Unsafe relative path in store record: {rel_path!r}")
    root = store_dir.resolve()
    candidate = (store_dir / rel_path).resolve()
    candidate.relative_to(root)
    return candidate


def _verify_file_digest(store_dir: Path, rel_path: str, expected_sha256: str) -> Dict[str, Any]:
    path = _safe_rel_path(store_dir, rel_path)
    if not path.exists() or not path.is_file():
        return {
            "exists": False,
            "path": rel_path,
            "expected_sha256": expected_sha256,
            "actual_sha256": None,
            "sha256_ok": False,
            "size_bytes": None,
        }
    raw = path.read_bytes()
    actual_sha = _sha256_bytes(raw)
    return {
        "exists": True,
        "path": rel_path,
        "expected_sha256": expected_sha256,
        "actual_sha256": actual_sha,
        "sha256_ok": actual_sha == expected_sha256,
        "size_bytes": len(raw),
        "_raw_bytes": raw,
    }


def _inventory_revisions_dir(store_dir: Path) -> Dict[str, Any]:
    rev_dir = store_dir / REVISIONS_DIRNAME
    state_snapshots: Dict[str, Dict[str, Any]] = {}
    correction_receipts: Dict[str, Dict[str, Any]] = {}
    other_files: Dict[str, Dict[str, Any]] = {}
    if rev_dir.exists() and rev_dir.is_dir():
        for p in sorted(rev_dir.iterdir(), key=lambda x: x.name):
            if not p.is_file():
                continue
            rel = f"{REVISIONS_DIRNAME}/{p.name}"
            raw = p.read_bytes()
            entry = {"size_bytes": len(raw), "sha256": _sha256_bytes(raw)}
            if p.name.startswith("rev_") and p.name.endswith(".json"):
                state_snapshots[rel] = entry
            elif p.name.startswith("correction_rev_") and p.name.endswith(".json"):
                correction_receipts[rel] = entry
            else:
                other_files[rel] = entry
    return {
        "state_snapshots": state_snapshots,
        "correction_receipts": correction_receipts,
        "other_files": other_files,
        "total_immutable_receipts": len(state_snapshots) + len(correction_receipts),
    }


def inspect_store_on_disk_independently_v58(store_dir: Path) -> Dict[str, Any]:
    """Independently inspect a TCK store purely from on-disk files without invoking any mapper."""
    store_dir = Path(store_dir)
    commit_path = store_dir / COMMIT_FILENAME
    errors: List[str] = []

    if not commit_path.exists():
        return {
            "ok": False,
            "inspector": "independent_store_inspector_v58",
            "mapper_modules_loaded": [m for m in FORBIDDEN_MAPPER_MODULES if m in sys.modules],
            "errors": [f"Missing {COMMIT_FILENAME} in store directory."],
        }

    raw_commit = commit_path.read_bytes()
    commit_sha256 = _sha256_bytes(raw_commit)
    if b"\r\n" in raw_commit:
        errors.append("CRLF line endings detected in current_commit.json.")

    commit = json.loads(raw_commit.decode("utf-8"))
    adv_eval_ver = commit.get("effective_evaluator_version")
    adv_eval_sem = commit.get("effective_evaluator_semantics")
    expected_sem = INDEPENDENT_EVALUATOR_SEMANTICS.get(str(adv_eval_ver))
    if expected_sem is None:
        errors.append(f"Unknown advertised effective_evaluator_version: {adv_eval_ver!r}")
    elif adv_eval_sem != expected_sem:
        errors.append(
            f"Advertised effective_evaluator_semantics {adv_eval_sem!r} != canonical {expected_sem!r} for {adv_eval_ver!r}"
        )

    # Verify active state snapshot directly from JSON bytes
    snap_check = _verify_file_digest(
        store_dir,
        str(commit.get("active_state_file", "")),
        str(commit.get("active_state_file_sha256", "")),
    )
    snap_meta: Dict[str, Any] = {}
    if not snap_check["sha256_ok"]:
        errors.append(f"Active state snapshot verification failed for {commit.get('active_state_file')!r}")
    else:
        snap_json = json.loads(snap_check["_raw_bytes"].decode("utf-8"))
        snap_meta = {
            "snapshot_state_hash": snap_json.get("state_hash"),
            "snapshot_config_hash": snap_json.get("config_hash"),
            "snapshot_evaluator_version": snap_json.get("evaluator_version"),
            "snapshot_evaluator_semantics": snap_json.get("evaluator_semantics"),
        }
        if snap_json.get("state_hash") != commit.get("active_state_hash"):
            errors.append("Snapshot state_hash disagrees with current_commit.active_state_hash.")
        if snap_json.get("config_hash") != commit.get("active_config_hash"):
            errors.append("Snapshot config_hash disagrees with current_commit.active_config_hash.")
    snap_check.pop("_raw_bytes", None)

    # Inspect active reviewed correction receipt if present
    active_corr_ref = commit.get("active_reviewed_correction")
    active_corr_audit: Optional[Dict[str, Any]] = None
    if active_corr_ref is not None:
        if not isinstance(active_corr_ref, dict):
            errors.append("active_reviewed_correction must be a JSON object or null.")
        else:
            rec_file = str(active_corr_ref.get("receipt_file", ""))
            rec_sha = str(active_corr_ref.get("receipt_sha256", ""))
            rec_check = _verify_file_digest(store_dir, rec_file, rec_sha)
            if not rec_check["sha256_ok"]:
                errors.append(f"Active reviewed-correction receipt SHA-256 verification failed for {rec_file!r}")
                rec_check.pop("_raw_bytes", None)
                active_corr_audit = {"receipt_check": rec_check, "valid": False}
            else:
                rec_json = json.loads(rec_check["_raw_bytes"].decode("utf-8"))
                rec_check.pop("_raw_bytes", None)
                scope = rec_json.get("review_scope", {})
                card = rec_json.get("batch_cardinality", {})
                scope_ok = (
                    adv_eval_ver == "54.0.0"
                    and adv_eval_sem == "strict_unicode_control_v54"
                    and scope.get("active_config_hash") == commit.get("active_config_hash")
                    and scope.get("effective_evaluator_version") == adv_eval_ver
                    and scope.get("effective_evaluator_semantics") == adv_eval_sem
                )
                cardinality_ok = (
                    isinstance(card.get("input_count"), int)
                    and card.get("input_count") == card.get("before_count") == card.get("after_count")
                    and card.get("input_count", 0) > 0
                )
                if not scope_ok:
                    errors.append("Reviewed-correction receipt scope disagrees with current_commit scope/evaluator.")
                if not cardinality_ok:
                    errors.append("Reviewed-correction receipt batch_cardinality is inconsistent.")
                if rec_json.get("policy_version") != "58.0.0":
                    errors.append(f"Unexpected receipt policy_version: {rec_json.get('policy_version')!r}")
                prov = rec_json.get("provenance") or {}
                bef = rec_json.get("before") or {}
                aft = rec_json.get("after") or {}
                summary_pairs = (
                    ("policy_version", active_corr_ref.get("policy_version"), rec_json.get("policy_version")),
                    ("correction_payload_sha256", active_corr_ref.get("correction_payload_sha256"), rec_json.get("correction_payload_sha256")),
                    ("reviewer_id", active_corr_ref.get("reviewer_id"), prov.get("reviewer_id")),
                    ("audit_ticket", active_corr_ref.get("audit_ticket"), prov.get("audit_ticket")),
                    ("original_source_key_repr", active_corr_ref.get("original_source_key_repr"), prov.get("original_source_key_repr")),
                    ("corrected_source_key_repr", active_corr_ref.get("corrected_source_key_repr"), prov.get("corrected_source_key_repr")),
                    ("before_status", active_corr_ref.get("before_status"), bef.get("status")),
                    ("after_status", active_corr_ref.get("after_status"), aft.get("status")),
                    ("after_target", active_corr_ref.get("after_target"), aft.get("target")),
                )
                summary_mismatches = [
                    f"{k}: commit={cv!r} != receipt={rv!r}"
                    for k, cv, rv in summary_pairs
                    if cv != rv
                ]
                for mm in summary_mismatches:
                    errors.append(f"active_reviewed_correction summary mismatch ({mm})")
                active_corr_audit = {
                    "valid": (
                        scope_ok
                        and cardinality_ok
                        and rec_json.get("policy_version") == "58.0.0"
                        and len(summary_mismatches) == 0
                    ),
                    "summary_matches_receipt": len(summary_mismatches) == 0,
                    "receipt_check": rec_check,
                    "policy_version": rec_json.get("policy_version"),
                    "correction_payload_sha256": rec_json.get("correction_payload_sha256"),
                    "review_scope": scope,
                    "scope_matches_commit": scope_ok,
                    "batch_cardinality": card,
                    "cardinality_ok": cardinality_ok,
                    "provenance": rec_json.get("provenance"),
                    "before": rec_json.get("before"),
                    "after": rec_json.get("after"),
                    "nbsp_conflict_explanation": rec_json.get("nbsp_conflict_explanation"),
                }

    # Verify rollback history references (every historical state snapshot and correction receipt must stay intact)
    history = commit.get("rollback_history") or []
    history_checks: List[Dict[str, Any]] = []
    for idx, entry in enumerate(history):
        h_snap = _verify_file_digest(
            store_dir,
            str(entry.get("active_state_file", "")),
            str(entry.get("active_state_file_sha256", "")),
        )
        h_snap.pop("_raw_bytes", None)
        if not h_snap["sha256_ok"]:
            errors.append(f"rollback_history[{idx}] snapshot integrity failed: {entry.get('active_state_file')!r}")
        h_corr_ref = entry.get("active_reviewed_correction")
        h_corr_ok: Optional[bool] = None
        if isinstance(h_corr_ref, dict):
            hc = _verify_file_digest(
                store_dir,
                str(h_corr_ref.get("receipt_file", "")),
                str(h_corr_ref.get("receipt_sha256", "")),
            )
            hc.pop("_raw_bytes", None)
            h_corr_ok = hc["sha256_ok"]
            if not h_corr_ok:
                errors.append(f"rollback_history[{idx}] correction receipt integrity failed.")
        history_checks.append(
            {
                "revision": entry.get("revision"),
                "effective_evaluator_version": entry.get("effective_evaluator_version"),
                "snapshot_ok": h_snap["sha256_ok"],
                "has_reviewed_correction": h_corr_ref is not None,
                "correction_receipt_ok": h_corr_ok,
            }
        )

    inventory = _inventory_revisions_dir(store_dir)
    ledger = commit.get("idempotency_ledger") or {}
    cur_rev = commit.get("revision")

    # Verify rollback_history monotonicity & prior-pointer chain coherence
    prev_h_rev: Optional[int] = None
    for idx, entry in enumerate(history):
        hr = entry.get("revision")
        if not isinstance(hr, int) or (prev_h_rev is not None and hr <= prev_h_rev):
            errors.append(f"rollback_history[{idx}] revision {hr!r} is not strictly increasing.")
        if isinstance(cur_rev, int) and isinstance(hr, int) and hr >= cur_rev:
            errors.append(f"rollback_history[{idx}] revision {hr!r} >= active revision {cur_rev!r}.")
        prev_h_rev = hr if isinstance(hr, int) else prev_h_rev
    if history:
        if commit.get("previous_commit") != history[-1]:
            errors.append("current_commit.previous_commit does not match rollback_history[-1].")
        if commit.get("rolled_back_from_revision") is None:
            if commit.get("prior_revision") != history[-1].get("revision"):
                errors.append("current_commit.prior_revision disagrees with rollback_history[-1].revision.")
            if commit.get("prior_commit_sha256") != history[-1].get("commit_sha256"):
                errors.append("current_commit.prior_commit_sha256 disagrees with rollback_history[-1].commit_sha256.")
        else:
            rb_from = commit.get("rolled_back_from_revision")
            rb_to = commit.get("restored_revision")
            if commit.get("prior_revision") != rb_from:
                errors.append("Rollback commit prior_revision disagrees with rolled_back_from_revision.")
            if not (isinstance(rb_to, int) and isinstance(rb_from, int) and isinstance(cur_rev, int) and rb_to < rb_from < cur_rev):
                errors.append(f"Invalid rollback revision ordering: restored={rb_to!r}, from={rb_from!r}, active={cur_rev!r}.")

    # Verify idempotency_ledger coherence and collect all referenced correction receipts
    referenced_correction_receipts = set()
    if isinstance(active_corr_ref, dict) and active_corr_ref.get("receipt_file"):
        referenced_correction_receipts.add(str(active_corr_ref["receipt_file"]))
    for entry in history:
        hc_ref = entry.get("active_reviewed_correction")
        if isinstance(hc_ref, dict) and hc_ref.get("receipt_file"):
            referenced_correction_receipts.add(str(hc_ref["receipt_file"]))

    active_idem_key = commit.get("idempotency_key")
    if active_idem_key is not None:
        l_entry = ledger.get(active_idem_key)
        if not isinstance(l_entry, dict):
            errors.append(f"Active idempotency_key {active_idem_key!r} missing from idempotency_ledger.")
        else:
            if l_entry.get("commit_id") != commit.get("commit_id") or l_entry.get("revision") != cur_rev:
                errors.append(f"idempotency_ledger[{active_idem_key!r}] disagrees with active commit_id/revision.")
            if isinstance(active_corr_ref, dict):
                for fk in ("receipt_file", "receipt_sha256", "correction_payload_sha256"):
                    if l_entry.get(fk) != active_corr_ref.get(fk):
                        errors.append(f"idempotency_ledger[{active_idem_key!r}].{fk} disagrees with active_reviewed_correction.")

    for lk, l_entry in sorted(ledger.items()):
        if isinstance(l_entry, dict) and l_entry.get("receipt_file"):
            rfile = str(l_entry["receipt_file"])
            referenced_correction_receipts.add(rfile)
            rsha = str(l_entry.get("receipt_sha256", ""))
            lc = _verify_file_digest(store_dir, rfile, rsha)
            lc.pop("_raw_bytes", None)
            if not lc["sha256_ok"]:
                errors.append(f"Ledger-referenced correction receipt integrity failed for {lk!r}: {rfile!r}")

    journal_audit = read_and_verify_committed_history_v61(store_dir)
    if not journal_audit["ok"]:
        errors.extend(journal_audit["errors"])
    for rfile, rsha in sorted(journal_audit["referenced_receipts"].items()):
        referenced_correction_receipts.add(rfile)
        jc = _verify_file_digest(store_dir, rfile, rsha)
        jc.pop("_raw_bytes", None)
        if not jc["sha256_ok"]:
            errors.append(f"Journal-referenced correction receipt integrity failed: {rfile!r}")

    orphan_correction_receipts = sorted(
        rel for rel in inventory["correction_receipts"].keys()
        if rel not in referenced_correction_receipts
    )
    for orph in orphan_correction_receipts:
        errors.append(f"Unreferenced/orphan correction receipt on disk: {orph!r}")

    return {
        "ok": len(errors) == 0,
        "inspector": "independent_store_inspector_v58",
        "mapper_modules_loaded": [m for m in FORBIDDEN_MAPPER_MODULES if m in sys.modules],
        "commit_sha256": commit_sha256,
        "schema_version": commit.get("schema_version"),
        "protocol_version": commit.get("protocol_version"),
        "revision": commit.get("revision"),
        "commit_id": commit.get("commit_id"),
        "idempotency_key": commit.get("idempotency_key"),
        "idempotency_ledger_size": len(ledger),
        "effective_evaluator_version": adv_eval_ver,
        "effective_evaluator_semantics": adv_eval_sem,
        "active_state_hash": commit.get("active_state_hash"),
        "active_config_hash": commit.get("active_config_hash"),
        "rolled_back_from_revision": commit.get("rolled_back_from_revision"),
        "restored_revision": commit.get("restored_revision"),
        "active_snapshot_check": snap_check,
        "active_snapshot_metadata": snap_meta,
        "has_active_reviewed_correction": active_corr_ref is not None,
        "active_reviewed_correction": active_corr_audit,
        "rollback_history_depth": len(history),
        "rollback_history_checks": history_checks,
        "revisions_inventory": inventory,
        "committed_history_count": journal_audit["entry_count"],
        "committed_history_ok": journal_audit["ok"],
        "orphan_correction_receipts": orphan_correction_receipts,
        "errors": errors,
    }


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="tck-independent-inspector-v58")
    p.add_argument("--dest", required=True, help="Path to durable TCK store directory.")
    args = p.parse_args(argv)
    report = inspect_store_on_disk_independently_v58(Path(args.dest))
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
