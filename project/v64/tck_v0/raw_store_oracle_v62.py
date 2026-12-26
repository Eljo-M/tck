"""TCK v62 Second Independent Raw-File Store Oracle (100% stdlib, ZERO TCK imports).

Independently verifies a durable TCK store strictly from raw disk bytes, SHA-256
digests, and JSON parsing without importing ANY CLI, mapper, semantic_contract,
policy_conflict_audit, committed_history_v61, independent_store_inspector_v58, or
crash_consistency_inspector_v60 module.

Checks:
1. `current_commit.json` raw integrity, LF endings, `operation_kind` vs payload/rollback
   invariants, active snapshot SHA-256 + internal `state_hash`/`config_hash`, and active
   reviewed-correction receipt SHA-256 + provenance/before/after parity.
2. `committed_history.jsonl` raw LF check, `seq` 1..N continuity, `prev_entry_sha256`
   hash chain from genesis (`0*64`), recomputed canonical `entry_sha256`, strictly
   monotonic revisions, zero duplicate non-null `idempotency_key`s across all history,
   and every historical snapshot & correction receipt SHA-256 intact on disk.
3. Journal head vs `current_commit.json` coherence: either exact match (clean state)
   or `journal_last_rev < current_rev` (valid crash-recoverable window between atomic
   `current_commit.json` replace and journal append).
4. Optional cross-check against `explain-active` output to verify restored correction
   audit explanation matches raw disk state.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

FORBIDDEN_TCK_MODULES = (
    "tck_v0.cli_onboard_v49",
    "tck_v0.cli_onboard_v55",
    "tck_v0.cli_onboard_v58",
    "tck_v0.committed_history_v61",
    "tck_v0.independent_store_inspector_v58",
    "tck_v0.crash_consistency_inspector_v60",
    "tck_v0.static_mapper_v25",
    "tck_v0.semantic_contract_v52",
    "tck_v0.semantic_contract_v53",
    "tck_v0.semantic_contract_v54",
    "tck_v0.policy_conflict_audit_v56",
)

VALID_OP_KINDS = ("publish_registry", "publish_reviewed_correction", "rollback")

ORACLE_EVALUATOR_SEMANTICS: Dict[str, str] = {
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


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canon_sha256(obj: Dict[str, Any]) -> str:
    return _sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8"))


def _safe_path(root: Path, rel: str) -> Path:
    if not isinstance(rel, str) or not rel or rel.startswith("/") or ".." in Path(rel).parts:
        raise ValueError(f"Unsafe relative path: {rel!r}")
    r = root.resolve()
    cand = (root / rel).resolve()
    cand.relative_to(r)
    return cand


def _verify_raw_file(
    store_dir: Path,
    rel: str,
    expected_sha: str,
    errors: List[str],
    label: str,
) -> Optional[bytes]:
    try:
        fpath = _safe_path(store_dir, rel)
    except ValueError as exc:
        errors.append(f"{label}: {exc}")
        return None
    if not fpath.exists() or not fpath.is_file():
        errors.append(f"{label}: missing file {rel!r}")
        return None
    raw = fpath.read_bytes()
    actual = _sha256(raw)
    if actual != expected_sha:
        errors.append(f"{label}: SHA-256 mismatch for {rel!r} (expected {expected_sha[:12]}, got {actual[:12]})")
        return None
    return raw


def verify_store_raw_oracle_v62(
    store_dir: Path,
    *,
    explain_output: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    store_dir = Path(store_dir)
    errors: List[str] = []
    forbidden_loaded = [m for m in FORBIDDEN_TCK_MODULES if m in sys.modules]

    commit_path = store_dir / "current_commit.json"
    if not commit_path.exists():
        return {
            "ok": False,
            "oracle": "raw_store_oracle_v62",
            "forbidden_modules_loaded": forbidden_loaded,
            "errors": ["Missing current_commit.json"],
        }

    raw_commit = commit_path.read_bytes()
    commit_sha = _sha256(raw_commit)
    if b"\r\n" in raw_commit:
        errors.append("CRLF line endings in current_commit.json")
    try:
        commit = json.loads(raw_commit.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return {
            "ok": False,
            "oracle": "raw_store_oracle_v62",
            "forbidden_modules_loaded": forbidden_loaded,
            "errors": [f"Corrupted current_commit.json: {exc}"],
        }

    cur_rev = commit.get("revision")
    if not isinstance(cur_rev, int) or isinstance(cur_rev, bool) or cur_rev < 1:
        errors.append(f"Invalid current revision: {cur_rev!r}")

    adv_eval_ver = commit.get("effective_evaluator_version")
    adv_eval_sem = commit.get("effective_evaluator_semantics")
    expected_sem = ORACLE_EVALUATOR_SEMANTICS.get(str(adv_eval_ver))
    if expected_sem is None:
        errors.append(f"Unknown advertised effective_evaluator_version: {adv_eval_ver!r}")
    elif adv_eval_sem != expected_sem:
        errors.append(
            f"Advertised effective_evaluator_semantics {adv_eval_sem!r} != canonical {expected_sem!r} for {adv_eval_ver!r}"
        )

    # 1. Verify operation_kind invariants
    op_kind = commit.get("operation_kind")
    active_corr = commit.get("active_reviewed_correction")
    if op_kind is not None:
        if op_kind not in VALID_OP_KINDS:
            errors.append(f"Invalid operation_kind in current_commit.json: {op_kind!r}")
        elif op_kind == "publish_registry" and active_corr is not None:
            errors.append("publish_registry commit must not carry active_reviewed_correction")
        elif op_kind == "publish_reviewed_correction" and not isinstance(active_corr, dict):
            errors.append("publish_reviewed_correction commit must carry active_reviewed_correction dict")
        elif op_kind == "rollback" and commit.get("rolled_back_from_revision") is None:
            errors.append("rollback commit missing rolled_back_from_revision")

    # 2. Verify active state snapshot
    snap_raw = _verify_raw_file(
        store_dir,
        str(commit.get("active_state_file", "")),
        str(commit.get("active_state_file_sha256", "")),
        errors,
        "active_snapshot",
    )
    if snap_raw is not None:
        snap_obj = json.loads(snap_raw.decode("utf-8"))
        if snap_obj.get("state_hash") != commit.get("active_state_hash"):
            errors.append("Active snapshot state_hash != current_commit.active_state_hash")
        if snap_obj.get("config_hash") != commit.get("active_config_hash"):
            errors.append("Active snapshot config_hash != current_commit.active_config_hash")

    # 3. Verify active reviewed-correction receipt (if present)
    referenced_receipts: Dict[str, str] = {}
    active_receipt_obj: Optional[Dict[str, Any]] = None
    if isinstance(active_corr, dict):
        rfile = str(active_corr.get("receipt_file", ""))
        rsha = str(active_corr.get("receipt_sha256", ""))
        referenced_receipts[rfile] = rsha
        rec_raw = _verify_raw_file(store_dir, rfile, rsha, errors, "active_correction_receipt")
        if rec_raw is not None:
            active_receipt_obj = json.loads(rec_raw.decode("utf-8"))
            prov = active_receipt_obj.get("provenance") or {}
            aft = active_receipt_obj.get("after") or {}
            bef = active_receipt_obj.get("before") or {}
            for k, cv, rv in (
                ("correction_payload_sha256", active_corr.get("correction_payload_sha256"), active_receipt_obj.get("correction_payload_sha256")),
                ("reviewer_id", active_corr.get("reviewer_id"), prov.get("reviewer_id")),
                ("audit_ticket", active_corr.get("audit_ticket"), prov.get("audit_ticket")),
                ("original_source_key_repr", active_corr.get("original_source_key_repr"), prov.get("original_source_key_repr")),
                ("corrected_source_key_repr", active_corr.get("corrected_source_key_repr"), prov.get("corrected_source_key_repr")),
                ("before_status", active_corr.get("before_status"), bef.get("status")),
                ("after_status", active_corr.get("after_status"), aft.get("status")),
                ("after_target", active_corr.get("after_target"), aft.get("target")),
            ):
                if cv != rv:
                    errors.append(f"active_reviewed_correction.{k} disagrees with receipt JSON")
            rec_scope = active_receipt_obj.get("review_scope") or {}
            if adv_eval_ver != "54.0.0" or adv_eval_sem != "strict_unicode_control_v54":
                errors.append(
                    f"Active reviewed correction requires strict 54.0.0 (strict_unicode_control_v54); "
                    f"commit has {adv_eval_ver!r} ({adv_eval_sem!r})"
                )
            if (
                rec_scope.get("effective_evaluator_version") != adv_eval_ver
                or rec_scope.get("effective_evaluator_semantics") != adv_eval_sem
                or rec_scope.get("active_config_hash") != commit.get("active_config_hash")
            ):
                errors.append("Active reviewed-correction receipt review_scope disagrees with current_commit evaluator/scope")

    # 4. Verify rollback_history snapshots & receipts
    history = commit.get("rollback_history") or []
    prev_hr = 0
    for idx, h in enumerate(history):
        hr = h.get("revision")
        if not isinstance(hr, int) or hr <= prev_hr or (isinstance(cur_rev, int) and hr >= cur_rev):
            errors.append(f"rollback_history[{idx}] invalid revision {hr!r}")
        else:
            prev_hr = hr
        _verify_raw_file(
            store_dir,
            str(h.get("active_state_file", "")),
            str(h.get("active_state_file_sha256", "")),
            errors,
            f"rollback_history[{idx}].snapshot",
        )
        hc = h.get("active_reviewed_correction")
        if isinstance(hc, dict) and hc.get("receipt_file"):
            rf = str(hc["receipt_file"])
            rs = str(hc.get("receipt_sha256", ""))
            referenced_receipts[rf] = rs
            _verify_raw_file(store_dir, rf, rs, errors, f"rollback_history[{idx}].receipt")

    # 5. Verify idempotency_ledger receipts
    ledger = commit.get("idempotency_ledger") or {}
    for lk, le in sorted(ledger.items()):
        if isinstance(le, dict) and le.get("receipt_file"):
            rf = str(le["receipt_file"])
            rs = str(le.get("receipt_sha256", ""))
            referenced_receipts[rf] = rs
            _verify_raw_file(store_dir, rf, rs, errors, f"ledger[{lk}].receipt")

    # 6. Verify committed_history.jsonl independently from raw bytes
    jpath = store_dir / "committed_history.jsonl"
    journal_entries: List[Dict[str, Any]] = []
    journal_keys_seen: Set[str] = set()
    journal_synced_with_current = False
    if jpath.exists():
        jraw = jpath.read_bytes()
        if b"\r\n" in jraw:
            errors.append("CRLF line endings in committed_history.jsonl")
        if jraw and not jraw.endswith(b"\n"):
            errors.append("Unterminated final line in committed_history.jsonl (missing trailing LF)")
        exp_prev = "0" * 64
        exp_seq = 1
        prev_jrev = 0
        for lno, raw_line in enumerate(jraw.splitlines(), start=1):
            if not raw_line:
                errors.append(f"Empty line in committed_history.jsonl:{lno}")
                continue
            try:
                jobj = json.loads(raw_line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                errors.append(f"Malformed JSON in committed_history.jsonl:{lno}: {exc}")
                continue
            if jobj.get("seq") != exp_seq:
                errors.append(f"committed_history.jsonl:{lno} seq mismatch: expected {exp_seq}, got {jobj.get('seq')!r}")
            if jobj.get("prev_entry_sha256") != exp_prev:
                errors.append(f"committed_history.jsonl:{lno} broken prev_entry_sha256 chain")
            jbody = {k: v for k, v in jobj.items() if k != "entry_sha256"}
            csha = _canon_sha256(jbody)
            if jobj.get("entry_sha256") != csha:
                errors.append(f"committed_history.jsonl:{lno} entry_sha256 mismatch")
            jrev = jobj.get("revision")
            if not isinstance(jrev, int) or isinstance(jrev, bool) or jrev <= prev_jrev:
                errors.append(f"committed_history.jsonl:{lno} non-monotonic revision {jrev!r}")
            else:
                prev_jrev = jrev

            ikey = jobj.get("idempotency_key")
            if isinstance(ikey, str) and ikey:
                if ikey in journal_keys_seen:
                    errors.append(f"Duplicate committed idempotency_key {ikey!r} in committed_history.jsonl:{lno}")
                journal_keys_seen.add(ikey)

            sf = jobj.get("active_state_file")
            ss = jobj.get("active_state_file_sha256")
            if isinstance(sf, str) and sf:
                _verify_raw_file(store_dir, sf, str(ss or ""), errors, f"journal[{lno}].snapshot")

            rf = jobj.get("receipt_file")
            rs = jobj.get("receipt_sha256")
            if isinstance(rf, str) and rf:
                if rf in referenced_receipts and referenced_receipts[rf] != rs:
                    errors.append(f"journal[{lno}] conflicting receipt_sha256 for {rf!r}")
                referenced_receipts[rf] = str(rs or "")
                _verify_raw_file(store_dir, rf, str(rs or ""), errors, f"journal[{lno}].receipt")

            journal_entries.append(jobj)
            exp_prev = str(jobj.get("entry_sha256") or csha)
            exp_seq += 1

        if journal_entries and isinstance(cur_rev, int):
            last_j = journal_entries[-1]
            if last_j.get("revision") == cur_rev:
                if last_j.get("commit_sha256") != commit_sha:
                    errors.append("Journal last entry commit_sha256 disagrees with current_commit.json")
                else:
                    journal_synced_with_current = True
            elif int(last_j.get("revision") or 0) > cur_rev:
                errors.append(f"Journal revision {last_j.get('revision')} ahead of current_commit revision {cur_rev}")

    # 7. Check for unexpected orphan correction receipts in revisions/
    dangling_tmp: List[str] = []
    uncommitted_future_receipts: List[str] = []
    unexpected_orphans: List[str] = []
    for p in sorted(store_dir.iterdir(), key=lambda x: x.name):
        if p.is_file() and p.name.endswith(".tmp"):
            dangling_tmp.append(p.name)
    rev_dir = store_dir / "revisions"
    if rev_dir.exists() and rev_dir.is_dir():
        for p in sorted(rev_dir.iterdir(), key=lambda x: x.name):
            if not p.is_file():
                continue
            rel = f"revisions/{p.name}"
            if p.name.endswith(".tmp"):
                dangling_tmp.append(rel)
            elif p.name.startswith("correction_rev_") and p.name.endswith(".json") and rel not in referenced_receipts:
                try:
                    cobj = json.loads(p.read_text(encoding="utf-8"))
                    if isinstance(cur_rev, int) and cobj.get("published_revision") == cur_rev + 1 and cobj.get("prior_revision") == cur_rev:
                        uncommitted_future_receipts.append(rel)
                    else:
                        unexpected_orphans.append(rel)
                        errors.append(f"Unexpected orphan correction receipt: {rel}")
                except (UnicodeDecodeError, json.JSONDecodeError):
                    unexpected_orphans.append(rel)
                    errors.append(f"Corrupted unreferenced correction receipt: {rel}")

    # 8. Optional cross-check against explain-active output
    explain_matches_raw = None
    if explain_output is not None:
        explain_matches_raw = True
        if explain_output.get("revision") != cur_rev:
            errors.append("explain-active revision != raw current_commit revision")
            explain_matches_raw = False
        if explain_output.get("commit_sha256") != commit_sha:
            errors.append("explain-active commit_sha256 != raw current_commit SHA-256")
            explain_matches_raw = False
        if explain_output.get("has_active_reviewed_correction") != (active_receipt_obj is not None):
            errors.append("explain-active has_active_reviewed_correction disagrees with raw store")
            explain_matches_raw = False
        if active_receipt_obj is not None:
            exp_rec = explain_output.get("active_reviewed_correction_receipt")
            if exp_rec != active_receipt_obj:
                errors.append("explain-active receipt payload disagrees with raw receipt JSON on disk")
                explain_matches_raw = False

    return {
        "ok": len(errors) == 0 and len(forbidden_loaded) == 0,
        "oracle": "raw_store_oracle_v62",
        "forbidden_modules_loaded": forbidden_loaded,
        "revision": cur_rev,
        "commit_sha256": commit_sha,
        "operation_kind": op_kind,
        "has_active_reviewed_correction": active_receipt_obj is not None,
        "active_correction_ticket": (
            active_receipt_obj.get("provenance", {}).get("audit_ticket")
            if isinstance(active_receipt_obj, dict)
            else None
        ),
        "journal_entry_count": len(journal_entries),
        "journal_synced_with_current": journal_synced_with_current,
        "journal_unique_key_count": len(journal_keys_seen),
        "verified_receipt_count": len(referenced_receipts),
        "dangling_tmp_files": dangling_tmp,
        "uncommitted_future_receipts": uncommitted_future_receipts,
        "unexpected_orphan_receipts": unexpected_orphans,
        "explain_matches_raw": explain_matches_raw,
        "errors": errors,
    }


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="tck-raw-oracle-v62")
    p.add_argument("--dest", required=True)
    p.add_argument("--explain-json", default=None)
    args = p.parse_args(argv)
    exp = json.loads(Path(args.explain_json).read_text(encoding="utf-8")) if args.explain_json else None
    rep = verify_store_raw_oracle_v62(Path(args.dest), explain_output=exp)
    print(json.dumps(rep, indent=2, sort_keys=True))
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
