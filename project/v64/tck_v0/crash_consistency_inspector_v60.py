"""TCK v60 Independent Crash-Consistency Inspector (100% stdlib, raw file reads only).

Independently inspects a durable TCK store using ONLY raw file reads, JSON parsing,
and SHA-256 verification. Imports ZERO mapper, semantic_contract, CLI, or v58
inspector modules.

Distinguishes:
- Required committed state (`current_commit.json`, active snapshot, active reviewed
  correction receipt, every `rollback_history` snapshot/receipt, and every
  `idempotency_ledger` receipt): ANY missing file, SHA-256 mismatch, summary-vs-receipt
  tampering, or chain break yields `coherent: false` (`INCONSISTENT`, exit 1).
- Inert crash-staging artifacts left by an abrupt process exit (`os._exit` / `SIGKILL`)
  before the atomic `current_commit.json` linearization point:
  - `dangling_tmp_files` (`*.tmp` in store root or `revisions/`),
  - `uncommitted_future_receipts` (`revisions/correction_rev_*.json` unreferenced by
    committed state whose JSON parses cleanly with `published_revision > active_revision`).
  These are reported transparently without false-positive corruption on a crashed-before-commit
  store, while any unreferenced receipt that is NOT a valid future pre-commit receipt is
  flagged as `unexpected_orphan_receipts` (`coherent: false`, exit 1).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

COMMIT_FILENAME = "current_commit.json"
REVISIONS_DIRNAME = "revisions"
QUARANTINE_DIRNAME = ".quarantine_uncommitted"
HISTORY_JOURNAL_FILENAME = "committed_history.jsonl"

INDEPENDENT_EVALUATOR_SEMANTICS_V60: Dict[str, str] = {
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

FORBIDDEN_MODULES = (
    "tck_v0.static_mapper_v25",
    "tck_v0.semantic_contract_v52",
    "tck_v0.semantic_contract_v53",
    "tck_v0.semantic_contract_v54",
    "tck_v0.policy_conflict_audit_v56",
    "tck_v0.cli_onboard_v55",
    "tck_v0.cli_onboard_v58",
    "tck_v0.independent_store_inspector_v58",
    "tck_v0.committed_history_v61",
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _safe_rel(store_dir: Path, rel_path: str) -> Path:
    if not isinstance(rel_path, str) or not rel_path or rel_path.startswith("/") or ".." in Path(rel_path).parts:
        raise ValueError(f"Unsafe relative path: {rel_path!r}")
    root = store_dir.resolve()
    cand = (store_dir / rel_path).resolve()
    cand.relative_to(root)
    return cand


def _check_required_file(
    store_dir: Path,
    rel_path: str,
    expected_sha256: str,
    missing: List[str],
    corrupted: List[str],
) -> Optional[bytes]:
    try:
        fpath = _safe_rel(store_dir, rel_path)
    except ValueError:
        corrupted.append(f"unsafe_path:{rel_path}")
        return None
    if not fpath.exists() or not fpath.is_file():
        missing.append(rel_path)
        return None
    raw = fpath.read_bytes()
    if _sha256_bytes(raw) != expected_sha256:
        corrupted.append(rel_path)
        return None
    return raw


def inspect_crash_consistency_v60(
    store_dir: Path,
    *,
    expected_old_rev: Optional[int] = None,
    expected_new_rev: Optional[int] = None,
) -> Dict[str, Any]:
    store_dir = Path(store_dir)
    commit_path = store_dir / COMMIT_FILENAME
    errors: List[str] = []
    missing_required: List[str] = []
    corrupted_required: List[str] = []

    if not commit_path.exists():
        return {
            "ok": False,
            "coherent": False,
            "state_classification": "INCONSISTENT",
            "inspector": "crash_consistency_inspector_v60",
            "forbidden_modules_loaded": [m for m in FORBIDDEN_MODULES if m in sys.modules],
            "missing_required_files": [COMMIT_FILENAME],
            "corrupted_required_files": [],
            "errors": [f"Missing required {COMMIT_FILENAME}."],
        }

    raw_commit = commit_path.read_bytes()
    commit_sha256 = _sha256_bytes(raw_commit)
    if b"\r\n" in raw_commit:
        errors.append("CRLF line endings in current_commit.json.")
    try:
        commit = json.loads(raw_commit.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return {
            "ok": False,
            "coherent": False,
            "state_classification": "INCONSISTENT",
            "inspector": "crash_consistency_inspector_v60",
            "forbidden_modules_loaded": [m for m in FORBIDDEN_MODULES if m in sys.modules],
            "missing_required_files": [],
            "corrupted_required_files": [COMMIT_FILENAME],
            "errors": [f"Corrupted current_commit.json: {exc}"],
        }

    cur_rev = commit.get("revision")
    if not isinstance(cur_rev, int) or isinstance(cur_rev, bool) or cur_rev < 1:
        errors.append(f"Invalid active revision: {cur_rev!r}")

    adv_eval_ver = commit.get("effective_evaluator_version")
    adv_eval_sem = commit.get("effective_evaluator_semantics")
    expected_sem = INDEPENDENT_EVALUATOR_SEMANTICS_V60.get(str(adv_eval_ver))
    if expected_sem is None:
        errors.append(f"Unknown advertised effective_evaluator_version: {adv_eval_ver!r}")
    elif adv_eval_sem != expected_sem:
        errors.append(
            f"Advertised effective_evaluator_semantics {adv_eval_sem!r} != canonical {expected_sem!r} for {adv_eval_ver!r}"
        )

    # 1. Active snapshot required file
    snap_raw = _check_required_file(
        store_dir,
        str(commit.get("active_state_file", "")),
        str(commit.get("active_state_file_sha256", "")),
        missing_required,
        corrupted_required,
    )
    if snap_raw is not None:
        snap_json = json.loads(snap_raw.decode("utf-8"))
        if snap_json.get("state_hash") != commit.get("active_state_hash"):
            errors.append("Active snapshot state_hash disagrees with current_commit.")
        if snap_json.get("config_hash") != commit.get("active_config_hash"):
            errors.append("Active snapshot config_hash disagrees with current_commit.")

    # 2. Active reviewed-correction receipt (if any)
    referenced_receipts = set()
    active_corr = commit.get("active_reviewed_correction")
    if active_corr is not None:
        if not isinstance(active_corr, dict):
            errors.append("active_reviewed_correction must be dict or null.")
        else:
            rfile = str(active_corr.get("receipt_file", ""))
            rsha = str(active_corr.get("receipt_sha256", ""))
            referenced_receipts.add(rfile)
            rec_raw = _check_required_file(store_dir, rfile, rsha, missing_required, corrupted_required)
            if rec_raw is not None:
                rec_json = json.loads(rec_raw.decode("utf-8"))
                prov = rec_json.get("provenance") or {}
                aft = rec_json.get("after") or {}
                bef = rec_json.get("before") or {}
                for k, cv, rv in (
                    ("correction_payload_sha256", active_corr.get("correction_payload_sha256"), rec_json.get("correction_payload_sha256")),
                    ("reviewer_id", active_corr.get("reviewer_id"), prov.get("reviewer_id")),
                    ("audit_ticket", active_corr.get("audit_ticket"), prov.get("audit_ticket")),
                    ("before_status", active_corr.get("before_status"), bef.get("status")),
                    ("after_status", active_corr.get("after_status"), aft.get("status")),
                    ("after_target", active_corr.get("after_target"), aft.get("target")),
                ):
                    if cv != rv:
                        errors.append(f"active_reviewed_correction.{k} disagrees with receipt.")
                rec_scope = rec_json.get("review_scope") or {}
                if adv_eval_ver != "54.0.0" or adv_eval_sem != "strict_unicode_control_v54":
                    errors.append(
                        f"Active reviewed correction requires strict 54.0.0 (strict_unicode_control_v54); "
                        f"commit has {adv_eval_ver!r} ({adv_eval_sem!r})."
                    )
                if (
                    rec_scope.get("effective_evaluator_version") != adv_eval_ver
                    or rec_scope.get("effective_evaluator_semantics") != adv_eval_sem
                    or rec_scope.get("active_config_hash") != commit.get("active_config_hash")
                ):
                    errors.append("Reviewed-correction receipt review_scope disagrees with current_commit evaluator/scope.")

    # 3. Rollback history & chain checks
    history = commit.get("rollback_history") or []
    prev_hr: Optional[int] = None
    for idx, entry in enumerate(history):
        hr = entry.get("revision")
        if not isinstance(hr, int) or (prev_hr is not None and hr <= prev_hr):
            errors.append(f"rollback_history[{idx}] revision non-monotonic.")
        if isinstance(cur_rev, int) and isinstance(hr, int) and hr >= cur_rev:
            errors.append(f"rollback_history[{idx}] revision >= active revision.")
        prev_hr = hr if isinstance(hr, int) else prev_hr
        _check_required_file(
            store_dir,
            str(entry.get("active_state_file", "")),
            str(entry.get("active_state_file_sha256", "")),
            missing_required,
            corrupted_required,
        )
        hc = entry.get("active_reviewed_correction")
        if isinstance(hc, dict) and hc.get("receipt_file"):
            rf = str(hc["receipt_file"])
            referenced_receipts.add(rf)
            _check_required_file(store_dir, rf, str(hc.get("receipt_sha256", "")), missing_required, corrupted_required)

    if history:
        if commit.get("previous_commit") != history[-1]:
            errors.append("previous_commit != rollback_history[-1].")
        if commit.get("rolled_back_from_revision") is None:
            if commit.get("prior_revision") != history[-1].get("revision"):
                errors.append("prior_revision disagrees with rollback_history[-1].revision.")
            if commit.get("prior_commit_sha256") != history[-1].get("commit_sha256"):
                errors.append("prior_commit_sha256 disagrees with rollback_history[-1].commit_sha256.")

    # 4. Idempotency ledger checks
    ledger = commit.get("idempotency_ledger") or {}
    active_key = commit.get("idempotency_key")
    if active_key is not None:
        le = ledger.get(active_key)
        if not isinstance(le, dict) or le.get("commit_id") != commit.get("commit_id") or le.get("revision") != cur_rev:
            errors.append(f"idempotency_ledger[{active_key!r}] disagrees with active commit.")
    for lk, le in sorted(ledger.items()):
        if isinstance(le, dict) and le.get("receipt_file"):
            rf = str(le["receipt_file"])
            referenced_receipts.add(rf)
            _check_required_file(store_dir, rf, str(le.get("receipt_sha256", "")), missing_required, corrupted_required)

    # 4b. Independent raw-file verification of committed_history.jsonl (if present)
    committed_history_count = 0
    jpath = store_dir / HISTORY_JOURNAL_FILENAME
    if jpath.exists():
        jraw = jpath.read_bytes()
        if b"\r\n" in jraw:
            errors.append("CRLF line endings in committed_history.jsonl.")
        if jraw and not jraw.endswith(b"\n"):
            errors.append("Unterminated final line in committed_history.jsonl (missing trailing LF).")
        exp_prev = "0" * 64
        exp_seq = 1
        prev_jrev = 0
        for lno, rline in enumerate(jraw.splitlines(), start=1):
            try:
                jobj = json.loads(rline.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                errors.append(f"Malformed committed_history.jsonl line {lno}: {exc}")
                continue
            if jobj.get("seq") != exp_seq or jobj.get("prev_entry_sha256") != exp_prev:
                errors.append(f"Broken committed_history.jsonl chain at line {lno}.")
            jbody = {k: v for k, v in jobj.items() if k != "entry_sha256"}
            csha = hashlib.sha256(json.dumps(jbody, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
            if jobj.get("entry_sha256") != csha:
                errors.append(f"committed_history.jsonl entry_sha256 mismatch at line {lno}.")
            jrev = jobj.get("revision")
            if not isinstance(jrev, int) or isinstance(jrev, bool) or jrev <= prev_jrev:
                errors.append(f"Non-monotonic revision in committed_history.jsonl line {lno}.")
            else:
                prev_jrev = jrev
            rf = jobj.get("receipt_file")
            rsha = jobj.get("receipt_sha256")
            if isinstance(rf, str) and rf:
                referenced_receipts.add(rf)
                _check_required_file(store_dir, rf, str(rsha or ""), missing_required, corrupted_required)
            exp_prev = str(jobj.get("entry_sha256") or csha)
            exp_seq += 1
            committed_history_count += 1

    # 5. Classify staging / uncommitted artifacts vs unexpected orphans
    dangling_tmp: List[str] = []
    uncommitted_future_receipts: List[str] = []
    unexpected_orphans: List[str] = []
    quarantined_artifacts: List[str] = []

    for p in sorted(store_dir.iterdir(), key=lambda x: x.name):
        if p.is_file() and p.name.endswith(".tmp"):
            dangling_tmp.append(p.name)

    qdir = store_dir / QUARANTINE_DIRNAME
    if qdir.exists() and qdir.is_dir():
        quarantined_artifacts = sorted(p.name for p in qdir.iterdir() if p.is_file())

    rev_dir = store_dir / REVISIONS_DIRNAME
    if rev_dir.exists() and rev_dir.is_dir():
        for p in sorted(rev_dir.iterdir(), key=lambda x: x.name):
            if not p.is_file():
                continue
            rel = f"{REVISIONS_DIRNAME}/{p.name}"
            if p.name.endswith(".tmp"):
                dangling_tmp.append(rel)
            elif p.name.startswith("correction_rev_") and p.name.endswith(".json") and rel not in referenced_receipts:
                try:
                    cand_json = json.loads(p.read_text(encoding="utf-8"))
                    pub_r = cand_json.get("published_revision")
                    pri_r = cand_json.get("prior_revision")
                    if isinstance(cur_rev, int) and pub_r == cur_rev + 1 and pri_r == cur_rev:
                        uncommitted_future_receipts.append(rel)
                    else:
                        unexpected_orphans.append(rel)
                        errors.append(f"Unexpected orphan correction receipt: {rel}")
                except (UnicodeDecodeError, json.JSONDecodeError):
                    unexpected_orphans.append(rel)
                    errors.append(f"Corrupted unreferenced correction receipt: {rel}")

    if missing_required:
        errors.append(f"Missing required files: {missing_required}")
    if corrupted_required:
        errors.append(f"Corrupted required files: {corrupted_required}")

    coherent = len(errors) == 0
    if not coherent:
        state_cls = "INCONSISTENT"
    elif dangling_tmp or uncommitted_future_receipts:
        state_cls = "COHERENT_CRASH_RECOVERABLE"
    else:
        state_cls = "COHERENT_CLEAN"

    transition_state: Optional[str] = None
    if coherent and expected_old_rev is not None and expected_new_rev is not None:
        if cur_rev == expected_old_rev:
            transition_state = "OLD_COHERENT_STATE"
        elif cur_rev == expected_new_rev:
            transition_state = "NEW_COHERENT_STATE"
        else:
            coherent = False
            state_cls = "INCONSISTENT"
            transition_state = "UNEXPECTED_REVISION"
            errors.append(f"Revision {cur_rev} is neither old={expected_old_rev} nor new={expected_new_rev}.")

    return {
        "ok": coherent,
        "coherent": coherent,
        "state_classification": state_cls,
        "transition_state": transition_state,
        "inspector": "crash_consistency_inspector_v60",
        "forbidden_modules_loaded": [m for m in FORBIDDEN_MODULES if m in sys.modules],
        "revision": cur_rev,
        "commit_id": commit.get("commit_id"),
        "commit_sha256": commit_sha256,
        "rolled_back_from_revision": commit.get("rolled_back_from_revision"),
        "restored_revision": commit.get("restored_revision"),
        "has_active_reviewed_correction": active_corr is not None,
        "missing_required_files": missing_required,
        "corrupted_required_files": corrupted_required,
        "dangling_tmp_files": dangling_tmp,
        "uncommitted_future_receipts": uncommitted_future_receipts,
        "unexpected_orphan_receipts": unexpected_orphans,
        "committed_history_count": committed_history_count,
        "quarantined_artifacts": quarantined_artifacts,
        "errors": errors,
    }


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="tck-crash-inspector-v60")
    p.add_argument("--dest", required=True)
    p.add_argument("--expected-old-rev", type=int, default=None)
    p.add_argument("--expected-new-rev", type=int, default=None)
    args = p.parse_args(argv)
    report = inspect_crash_consistency_v60(
        Path(args.dest),
        expected_old_rev=args.expected_old_rev,
        expected_new_rev=args.expected_new_rev,
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
