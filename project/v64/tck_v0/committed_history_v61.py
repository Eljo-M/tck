"""TCK v61/v62 Immutable Chronological Commit & Receipt Journal (100% stdlib, zero mapper imports).

Provides an append-only, hash-chained chronological record (`committed_history.jsonl`)
independent of `current_commit.json`, the 64-entry `rollback_history` window, and the
64-entry `idempotency_ledger` window.

Invariants:
- `current_commit.json` remains the single atomic linearization point.
- Every committed revision is appended as one LF-terminated canonical JSON line with
  `seq`, `prev_entry_sha256`, `entry_sha256`, `operation_kind`, and
  `request_fingerprint_sha256`, followed by `os.fsync` and dir fsync.
- If a process crashes (`os._exit` / `SIGKILL`) after replacing `current_commit.json`
  and before appending to `committed_history.jsonl`, the next writer under lock heals
  the journal by appending `existing_commit` first before staging the next revision.
- Unacknowledged staging before `current_commit.json` replace never appends to the
  journal, so uncommitted staging artifacts can never pollute committed history.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

HISTORY_JOURNAL_FILENAME = "committed_history.jsonl"
HISTORY_ENTRY_SCHEMA_V61 = "tck_committed_history_entry_v61"
GENESIS_PREV_SHA256 = "0" * 64


def _canonical_sha256(obj: Dict[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _fsync_dir_safe(path: Path) -> None:
    if os.name == "nt":
        return
    fd = os.open(str(path), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _infer_entry_operation_kind(commit: Dict[str, Any], event_type: str) -> str:
    op = commit.get("operation_kind")
    if isinstance(op, str) and op:
        return op
    if event_type == "rollback" or commit.get("rolled_back_from_revision") is not None:
        return "rollback"
    if event_type == "publish_reviewed_correction" or isinstance(commit.get("active_reviewed_correction"), dict):
        return "publish_reviewed_correction"
    return "publish_registry"


def read_and_verify_committed_history_v61(store_dir: Path) -> Dict[str, Any]:
    """Read and verify the entire `committed_history.jsonl` hash chain from raw disk bytes."""
    store_dir = Path(store_dir)
    jpath = store_dir / HISTORY_JOURNAL_FILENAME
    if not jpath.exists():
        return {
            "exists": False,
            "ok": True,
            "entry_count": 0,
            "entries": [],
            "last_entry": None,
            "last_entry_sha256": GENESIS_PREV_SHA256,
            "referenced_receipts": {},
            "committed_idempotency_keys": set(),
            "committed_idempotency_key_ops": {},
            "committed_revisions": set(),
            "errors": [],
        }

    raw = jpath.read_bytes()
    errors: List[str] = []
    if b"\r\n" in raw:
        errors.append("CRLF line endings detected in committed_history.jsonl.")
    if raw and not raw.endswith(b"\n"):
        errors.append("Unterminated final line in committed_history.jsonl (missing trailing LF).")

    entries: List[Dict[str, Any]] = []
    referenced_receipts: Dict[str, str] = {}
    committed_keys: Set[str] = set()
    committed_key_ops: Dict[str, str] = {}
    committed_revs: Set[int] = set()
    expected_prev_sha = GENESIS_PREV_SHA256
    expected_seq = 1
    prev_rev = 0

    for line_no, raw_line in enumerate(raw.splitlines(), start=1):
        if not raw_line:
            errors.append(f"Empty line at committed_history.jsonl:{line_no}.")
            continue
        try:
            obj = json.loads(raw_line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            errors.append(f"Malformed JSON at committed_history.jsonl:{line_no}: {exc}")
            continue
        if not isinstance(obj, dict):
            errors.append(f"Non-object entry at committed_history.jsonl:{line_no}.")
            continue
        if obj.get("entry_schema") != HISTORY_ENTRY_SCHEMA_V61:
            errors.append(f"Unknown entry_schema at line {line_no}: {obj.get('entry_schema')!r}")
        if obj.get("seq") != expected_seq:
            errors.append(f"Non-sequential seq at line {line_no}: expected {expected_seq}, got {obj.get('seq')!r}")
        if obj.get("prev_entry_sha256") != expected_prev_sha:
            errors.append(f"Broken prev_entry_sha256 hash chain at line {line_no}.")

        body = {k: v for k, v in obj.items() if k != "entry_sha256"}
        computed_sha = _canonical_sha256(body)
        recorded_sha = obj.get("entry_sha256")
        if recorded_sha != computed_sha:
            errors.append(f"entry_sha256 mismatch at line {line_no}.")

        rev = obj.get("revision")
        if not isinstance(rev, int) or isinstance(rev, bool) or rev <= prev_rev:
            errors.append(f"Non-monotonic revision at line {line_no}: {rev!r} <= {prev_rev!r}")
        else:
            prev_rev = rev
            committed_revs.add(rev)

        rfile = obj.get("receipt_file")
        rsha = obj.get("receipt_sha256")
        if isinstance(rfile, str) and rfile:
            if not isinstance(rsha, str) or len(rsha) != 64:
                errors.append(f"Invalid receipt_sha256 for {rfile!r} at line {line_no}.")
            else:
                if rfile in referenced_receipts and referenced_receipts[rfile] != rsha:
                    errors.append(f"Conflicting receipt_sha256 for {rfile!r} at line {line_no}.")
                referenced_receipts[rfile] = rsha

        ikey = obj.get("idempotency_key")
        if isinstance(ikey, str) and ikey:
            committed_keys.add(ikey)
            committed_key_ops[ikey] = str(obj.get("operation_kind") or obj.get("event_type") or "")

        entries.append(obj)
        expected_prev_sha = str(recorded_sha) if isinstance(recorded_sha, str) else computed_sha
        expected_seq += 1

    return {
        "exists": True,
        "ok": len(errors) == 0,
        "entry_count": len(entries),
        "entries": entries,
        "last_entry": entries[-1] if entries else None,
        "last_entry_sha256": expected_prev_sha,
        "referenced_receipts": referenced_receipts,
        "committed_idempotency_keys": committed_keys,
        "committed_idempotency_key_ops": committed_key_ops,
        "committed_revisions": committed_revs,
        "errors": errors,
    }


def _build_entry_from_commit(
    commit: Dict[str, Any],
    commit_sha256: str,
    *,
    seq: int,
    prev_entry_sha256: str,
    event_type: str,
) -> Dict[str, Any]:
    active_corr = commit.get("active_reviewed_correction")
    receipt_file: Optional[str] = None
    receipt_sha256: Optional[str] = None
    payload_sha256: Optional[str] = None
    if isinstance(active_corr, dict) and event_type in ("publish_reviewed_correction", "backfill_commit", "rollback"):
        receipt_file = active_corr.get("receipt_file")
        receipt_sha256 = active_corr.get("receipt_sha256")
        payload_sha256 = active_corr.get("correction_payload_sha256")

    body: Dict[str, Any] = {
        "entry_schema": HISTORY_ENTRY_SCHEMA_V61,
        "seq": seq,
        "prev_entry_sha256": prev_entry_sha256,
        "event_type": event_type,
        "operation_kind": _infer_entry_operation_kind(commit, event_type),
        "request_fingerprint_sha256": commit.get("request_fingerprint_sha256"),
        "revision": int(commit["revision"]),
        "prior_revision": int(commit.get("prior_revision") or 0),
        "commit_id": commit.get("commit_id"),
        "commit_sha256": commit_sha256,
        "idempotency_key": commit.get("idempotency_key"),
        "active_state_hash": commit.get("active_state_hash"),
        "active_state_file": commit.get("active_state_file"),
        "active_state_file_sha256": commit.get("active_state_file_sha256"),
        "effective_evaluator_version": commit.get("effective_evaluator_version"),
        "receipt_file": receipt_file,
        "receipt_sha256": receipt_sha256,
        "correction_payload_sha256": payload_sha256,
        "rolled_back_from_revision": commit.get("rolled_back_from_revision"),
        "restored_revision": commit.get("restored_revision"),
    }
    body["entry_sha256"] = _canonical_sha256(body)
    return body


def append_committed_history_entry_v61(
    store_dir: Path,
    commit: Dict[str, Any],
    commit_sha256: str,
    *,
    event_type: str,
) -> Dict[str, Any]:
    """Append one immutable chronological entry to `committed_history.jsonl` (caller holds lock)."""
    store_dir = Path(store_dir)
    state = read_and_verify_committed_history_v61(store_dir)
    if not state["ok"]:
        raise RuntimeError(f"Refusing to append to corrupted committed_history.jsonl: {state['errors']}")

    target_rev = int(commit["revision"])
    last = state["last_entry"]
    if last is not None and last["revision"] == target_rev and last["commit_sha256"] == commit_sha256:
        return last
    if last is not None and target_rev <= last["revision"]:
        raise RuntimeError(
            f"Cannot append non-monotonic revision {target_rev} after journal revision {last['revision']}."
        )

    entry = _build_entry_from_commit(
        commit,
        commit_sha256,
        seq=state["entry_count"] + 1,
        prev_entry_sha256=state["last_entry_sha256"],
        event_type=event_type,
    )
    line_bytes = (json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    jpath = store_dir / HISTORY_JOURNAL_FILENAME
    is_new = not jpath.exists()
    with open(jpath, "ab") as fh:
        fh.write(line_bytes)
        fh.flush()
        os.fsync(fh.fileno())
    if is_new:
        _fsync_dir_safe(store_dir)
    return entry


def sync_committed_history_for_existing_v61(
    store_dir: Path,
    existing_commit: Dict[str, Any],
    existing_commit_sha256: str,
) -> List[Dict[str, Any]]:
    """Heal/backfill `committed_history.jsonl` up to `existing_commit` before writing the next revision."""
    store_dir = Path(store_dir)
    state = read_and_verify_committed_history_v61(store_dir)
    if not state["ok"]:
        raise RuntimeError(f"Corrupted committed_history.jsonl: {state['errors']}")

    last_rev = int(state["last_entry"]["revision"]) if state["last_entry"] is not None else 0
    appended: List[Dict[str, Any]] = []

    # Backfill any unrecorded rollback_history entries in ascending revision order
    for h in existing_commit.get("rollback_history") or []:
        if not isinstance(h, dict):
            continue
        hr = int(h["revision"])
        if hr > last_rev:
            ev = "backfill_commit"
            e = append_committed_history_entry_v61(
                store_dir,
                h,
                str(h.get("commit_sha256", "")),
                event_type=ev,
            )
            appended.append(e)
            last_rev = hr

    cur_rev = int(existing_commit["revision"])
    if cur_rev > last_rev:
        if existing_commit.get("rolled_back_from_revision") is not None:
            ev = "rollback"
        elif existing_commit.get("active_reviewed_correction") is not None:
            ev = "publish_reviewed_correction"
        elif existing_commit.get("operation_kind") == "publish_registry":
            ev = "publish_registry"
        else:
            ev = "publish"
        e = append_committed_history_entry_v61(
            store_dir,
            existing_commit,
            existing_commit_sha256,
            event_type=ev,
        )
        appended.append(e)

    return appended
