"""TCK v64 Explicit Offline Journal Recovery Tool (Recover-to-FRESH-Copy Only, 100% stdlib).

Recovers an interrupted `committed_history.jsonl` append after atomic `current_commit.json`
publication into a brand-new `--dest` directory ONLY when recovery is 100% unambiguous from:
1. The pinned `current_commit.json` (valid canonical evaluator, intact snapshot, intact
   reviewed-correction receipt & strict 54.0.0 review_scope if present, intact rollback_history).
2. The exact existing LF-terminated prefix of `committed_history.jsonl` (valid hash chain,
   monotonic revisions, zero duplicate keys, intact historical snapshots & receipts, exact
   lineage binding to `current_commit.prior_revision` / `prior_commit_sha256` and
   `rollback_history`).
3. The unterminated trailing bytes (`tail_bytes`) at EOF of `committed_history.jsonl` being
   an exact strict byte prefix (`expected_line_bytes.startswith(tail_bytes)`) of the
   canonical JSONL entry for `current_commit.json`.

Strict Safety Guarantees:
- NEVER truncates or modifies `--source` in place.
- NEVER guesses a commit, clears history, or downgrades an evaluator.
- Refuses (`exit 2`) any ambiguous or corrupted store without creating `--dest`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from tck_v0.committed_history_v61 import (
    GENESIS_PREV_SHA256,
    HISTORY_ENTRY_SCHEMA_V61,
    HISTORY_JOURNAL_FILENAME,
    _build_entry_from_commit,
    _canonical_sha256,
    _fsync_dir_safe,
    read_and_verify_committed_history_v61,
)
from tck_v0.static_mapper_v25 import EVALUATOR_SEMANTICS_BY_VERSION

COMMIT_FILENAME = "current_commit.json"
REVISIONS_DIRNAME = "revisions"


class HistoryRecoveryRefusedError(Exception):
    def __init__(self, message: str, *, error_code: str, details: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.details = details or {}


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _safe_rel(root: Path, rel: str) -> Path:
    if not isinstance(rel, str) or not rel or rel.startswith("/") or ".." in Path(rel).parts:
        raise HistoryRecoveryRefusedError(
            f"Unsafe relative path in store metadata: {rel!r}",
            error_code="UNSAFE_PATH",
        )
    r = root.resolve()
    cand = (root / rel).resolve()
    try:
        cand.relative_to(r)
    except ValueError as exc:
        raise HistoryRecoveryRefusedError(
            f"Path escapes store root: {rel!r}",
            error_code="UNSAFE_PATH",
        ) from exc
    return cand


def _verify_file_bytes(root: Path, rel: str, expected_sha: str, label: str) -> bytes:
    fpath = _safe_rel(root, rel)
    if not fpath.exists() or not fpath.is_file():
        raise HistoryRecoveryRefusedError(
            f"Missing required file for {label}: {rel!r}",
            error_code="MISSING_REQUIRED_FILE",
            details={"label": label, "file": rel},
        )
    raw = fpath.read_bytes()
    actual = _sha256_bytes(raw)
    if actual != expected_sha:
        raise HistoryRecoveryRefusedError(
            f"SHA-256 mismatch for {label} ({rel!r})",
            error_code="CORRUPTED_REQUIRED_FILE",
            details={"label": label, "file": rel},
        )
    return raw


def _write_fsync(path: Path, data: bytes) -> None:
    with open(path, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())


def _infer_expected_event_type(commit: Dict[str, Any]) -> str:
    if commit.get("rolled_back_from_revision") is not None:
        return "rollback"
    if isinstance(commit.get("active_reviewed_correction"), dict):
        return "publish_reviewed_correction"
    if commit.get("operation_kind") == "publish_registry":
        return "publish_registry"
    return "publish"


def recover_history_to_fresh_copy_v64(source_dir: Path, dest_dir: Path) -> Dict[str, Any]:
    """Validate source store strictly read-only; if unambiguous, write recovered copy to fresh `dest_dir`."""
    source_dir = Path(source_dir)
    dest_dir = Path(dest_dir)

    if not source_dir.exists() or not source_dir.is_dir():
        raise HistoryRecoveryRefusedError(
            f"Source store directory does not exist: {source_dir}",
            error_code="MISSING_SOURCE_STORE",
        )
    if dest_dir.exists():
        raise HistoryRecoveryRefusedError(
            "Refusing recovery: --dest must be a non-existent fresh directory (never recover in place or overwrite).",
            error_code="DEST_MUST_BE_FRESH",
        )
    src_res = source_dir.resolve()
    dst_res = dest_dir.resolve()
    if dst_res == src_res or src_res in dst_res.parents or dst_res in src_res.parents:
        raise HistoryRecoveryRefusedError(
            "Refusing recovery: --dest overlaps with --source.",
            error_code="DEST_OVERLAPS_SOURCE",
        )

    # 1. Read & validate pinned current_commit.json (strictly read-only)
    commit_path = source_dir / COMMIT_FILENAME
    if not commit_path.exists() or not commit_path.is_file():
        raise HistoryRecoveryRefusedError(
            "Missing current_commit.json in source store.",
            error_code="MISSING_CURRENT_COMMIT",
        )
    raw_commit = commit_path.read_bytes()
    if b"\r\n" in raw_commit:
        raise HistoryRecoveryRefusedError(
            "CRLF line endings detected in current_commit.json.",
            error_code="INVALID_CURRENT_COMMIT",
        )
    try:
        commit = json.loads(raw_commit.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HistoryRecoveryRefusedError(
            f"Malformed current_commit.json: {exc}",
            error_code="INVALID_CURRENT_COMMIT",
        ) from exc
    if not isinstance(commit, dict):
        raise HistoryRecoveryRefusedError(
            "current_commit.json root must be an object.",
            error_code="INVALID_CURRENT_COMMIT",
        )
    commit_sha = _sha256_bytes(raw_commit)
    cur_rev = commit.get("revision")
    if not isinstance(cur_rev, int) or isinstance(cur_rev, bool) or cur_rev < 1:
        raise HistoryRecoveryRefusedError(
            f"Invalid active revision in current_commit.json: {cur_rev!r}",
            error_code="INVALID_CURRENT_COMMIT",
        )

    # Verify canonical evaluator (never downgrade or alter evaluator)
    adv_ver = commit.get("effective_evaluator_version")
    adv_sem = commit.get("effective_evaluator_semantics")
    canon_sem = EVALUATOR_SEMANTICS_BY_VERSION.get(str(adv_ver))
    if canon_sem is None or adv_sem != canon_sem:
        raise HistoryRecoveryRefusedError(
            f"Incompatible or unknown evaluator claim in current_commit.json: {adv_ver!r} ({adv_sem!r})",
            error_code="INVALID_EVALUATOR_CLAIM",
        )

    # Verify active snapshot
    snap_raw = _verify_file_bytes(
        source_dir,
        str(commit.get("active_state_file", "")),
        str(commit.get("active_state_file_sha256", "")),
        "active_snapshot",
    )
    snap_obj = json.loads(snap_raw.decode("utf-8"))
    if snap_obj.get("state_hash") != commit.get("active_state_hash") or snap_obj.get("config_hash") != commit.get("active_config_hash"):
        raise HistoryRecoveryRefusedError(
            "Active snapshot hashes disagree with current_commit.json.",
            error_code="INCONSISTENT_ACTIVE_SNAPSHOT",
        )

    # Verify active reviewed correction receipt & strict 54.0.0 review_scope if present
    active_corr = commit.get("active_reviewed_correction")
    if active_corr is not None:
        if not isinstance(active_corr, dict):
            raise HistoryRecoveryRefusedError(
                "Invalid active_reviewed_correction in current_commit.json.",
                error_code="INVALID_ACTIVE_CORRECTION",
            )
        if adv_ver != "54.0.0" or adv_sem != "strict_unicode_control_v54":
            raise HistoryRecoveryRefusedError(
                f"Active reviewed correction requires strict 54.0.0, found {adv_ver!r} ({adv_sem!r}).",
                error_code="INCOMPATIBLE_EVALUATOR_FOR_REVIEWED_CORRECTION",
            )
        rec_raw = _verify_file_bytes(
            source_dir,
            str(active_corr.get("receipt_file", "")),
            str(active_corr.get("receipt_sha256", "")),
            "active_reviewed_correction_receipt",
        )
        rec_obj = json.loads(rec_raw.decode("utf-8"))
        scope = rec_obj.get("review_scope") or {}
        if (
            scope.get("effective_evaluator_version") != adv_ver
            or scope.get("effective_evaluator_semantics") != adv_sem
            or scope.get("active_config_hash") != commit.get("active_config_hash")
        ):
            raise HistoryRecoveryRefusedError(
                "Active reviewed-correction receipt review_scope disagrees with current_commit.json.",
                error_code="INCOMPATIBLE_REVIEW_SCOPE",
            )

    # Verify rollback_history snapshots & receipts
    rollback_history = commit.get("rollback_history") or []
    rh_by_rev: Dict[int, Dict[str, Any]] = {}
    for idx, h in enumerate(rollback_history):
        if not isinstance(h, dict) or not isinstance(h.get("revision"), int):
            raise HistoryRecoveryRefusedError(
                f"Malformed rollback_history[{idx}] entry.",
                error_code="INVALID_ROLLBACK_HISTORY",
            )
        _verify_file_bytes(
            source_dir,
            str(h.get("active_state_file", "")),
            str(h.get("active_state_file_sha256", "")),
            f"rollback_history[{idx}].snapshot",
        )
        hc = h.get("active_reviewed_correction")
        if isinstance(hc, dict) and hc.get("receipt_file"):
            _verify_file_bytes(
                source_dir,
                str(hc["receipt_file"]),
                str(hc.get("receipt_sha256", "")),
                f"rollback_history[{idx}].receipt",
            )
        rh_by_rev[int(h["revision"])] = h

    # 2. Read & validate committed_history.jsonl exact prefix and trailing partial bytes
    jpath = source_dir / HISTORY_JOURNAL_FILENAME
    if not jpath.exists() or not jpath.is_file():
        raise HistoryRecoveryRefusedError(
            "Missing committed_history.jsonl; refusing to fabricate history from scratch.",
            error_code="MISSING_HISTORY_JOURNAL",
        )
    jraw = jpath.read_bytes()
    if b"\r\n" in jraw:
        raise HistoryRecoveryRefusedError(
            "CRLF line endings detected in committed_history.jsonl.",
            error_code="CORRUPTED_HISTORY_PREFIX",
        )

    last_nl = jraw.rfind(b"\n")
    if last_nl >= 0:
        prefix_bytes = jraw[: last_nl + 1]
        tail_bytes = jraw[last_nl + 1 :]
    else:
        prefix_bytes = b""
        tail_bytes = jraw

    prefix_entries: List[Dict[str, Any]] = []
    prefix_keys: Set[str] = set()
    prefix_by_rev: Dict[int, Dict[str, Any]] = {}
    expected_prev_sha = GENESIS_PREV_SHA256
    expected_seq = 1
    prev_jrev = 0

    if prefix_bytes:
        for lno, raw_line in enumerate(prefix_bytes.splitlines(), start=1):
            if not raw_line:
                raise HistoryRecoveryRefusedError(
                    f"Empty line in committed_history.jsonl prefix at line {lno}.",
                    error_code="CORRUPTED_HISTORY_PREFIX",
                )
            try:
                jobj = json.loads(raw_line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise HistoryRecoveryRefusedError(
                    f"Malformed JSON in committed_history.jsonl prefix at line {lno}: {exc}",
                    error_code="CORRUPTED_HISTORY_PREFIX",
                ) from exc
            if not isinstance(jobj, dict):
                raise HistoryRecoveryRefusedError(
                    f"Non-object entry in committed_history.jsonl prefix at line {lno}.",
                    error_code="CORRUPTED_HISTORY_PREFIX",
                )
            if jobj.get("entry_schema") != HISTORY_ENTRY_SCHEMA_V61:
                raise HistoryRecoveryRefusedError(
                    f"Unknown entry_schema at line {lno}: {jobj.get('entry_schema')!r}",
                    error_code="CORRUPTED_HISTORY_PREFIX",
                )
            if jobj.get("seq") != expected_seq:
                raise HistoryRecoveryRefusedError(
                    f"Non-sequential seq at line {lno}: expected {expected_seq}, got {jobj.get('seq')!r}",
                    error_code="CORRUPTED_HISTORY_PREFIX",
                )
            if jobj.get("prev_entry_sha256") != expected_prev_sha:
                raise HistoryRecoveryRefusedError(
                    f"Wrong predecessor hash chain at line {lno}.",
                    error_code="WRONG_PREDECESSOR_IN_PREFIX",
                )
            jbody = {k: v for k, v in jobj.items() if k != "entry_sha256"}
            csha = _canonical_sha256(jbody)
            if jobj.get("entry_sha256") != csha:
                raise HistoryRecoveryRefusedError(
                    f"entry_sha256 mismatch at line {lno}.",
                    error_code="CORRUPTED_HISTORY_PREFIX",
                )
            jrev = jobj.get("revision")
            if not isinstance(jrev, int) or isinstance(jrev, bool) or jrev <= prev_jrev:
                raise HistoryRecoveryRefusedError(
                    f"Non-monotonic revision at line {lno}: {jrev!r} <= {prev_jrev!r}",
                    error_code="CORRUPTED_HISTORY_PREFIX",
                )
            if prev_jrev > 0 and jrev != prev_jrev + 1:
                raise HistoryRecoveryRefusedError(
                    f"Omitted revision gap in committed_history.jsonl prefix at line {lno}: {prev_jrev} -> {jrev}",
                    error_code="OMITTED_MIDDLE_LINE",
                )
            prev_jrev = jrev

            ikey = jobj.get("idempotency_key")
            if isinstance(ikey, str) and ikey:
                if ikey in prefix_keys:
                    raise HistoryRecoveryRefusedError(
                        f"Duplicate idempotency_key {ikey!r} in committed_history.jsonl prefix at line {lno}.",
                        error_code="CORRUPTED_HISTORY_PREFIX",
                    )
                prefix_keys.add(ikey)

            sf = jobj.get("active_state_file")
            ss = jobj.get("active_state_file_sha256")
            if isinstance(sf, str) and sf:
                _verify_file_bytes(source_dir, sf, str(ss or ""), f"prefix[{lno}].snapshot")
            rf = jobj.get("receipt_file")
            rs = jobj.get("receipt_sha256")
            if isinstance(rf, str) and rf:
                _verify_file_bytes(source_dir, rf, str(rs or ""), f"prefix[{lno}].receipt")

            prefix_entries.append(jobj)
            prefix_by_rev[jrev] = jobj
            expected_prev_sha = csha
            expected_seq += 1

    # 3. Verify exact lineage binding between prefix and current_commit.json
    prior_rev = int(commit.get("prior_revision") or 0)
    prior_commit_sha = commit.get("prior_commit_sha256")

    if prefix_entries:
        last_p = prefix_entries[-1]
        if last_p["revision"] == cur_rev:
            if last_p.get("commit_sha256") != commit_sha:
                raise HistoryRecoveryRefusedError(
                    f"Same revision ({cur_rev}) in committed_history.jsonl has different commit_sha256 "
                    f"({str(last_p.get('commit_sha256'))[:12]} != {commit_sha[:12]}).",
                    error_code="SAME_REVISION_DIFFERENT_DIGEST",
                )
            if tail_bytes:
                raise HistoryRecoveryRefusedError(
                    "Unexpected trailing bytes after already-committed current revision.",
                    error_code="TRAILING_BYTES_AFTER_COMMITTED_HEAD",
                )
            raise HistoryRecoveryRefusedError(
                "Journal is already cleanly synced with current_commit.json; no recovery needed.",
                error_code="ALREADY_CLEAN_NO_RECOVERY_NEEDED",
            )
        if last_p["revision"] > cur_rev:
            raise HistoryRecoveryRefusedError(
                f"Journal prefix revision {last_p['revision']} is ahead of current_commit revision {cur_rev}.",
                error_code="JOURNAL_AHEAD_OF_COMMIT",
            )
        if last_p["revision"] != prior_rev or prior_rev != cur_rev - 1:
            raise HistoryRecoveryRefusedError(
                f"Prefix last revision ({last_p['revision']}) does not match current_commit prior_revision ({prior_rev}) for revision {cur_rev}.",
                error_code="UNRELATED_OR_GAP_PREFIX",
            )
        if last_p.get("commit_sha256") != prior_commit_sha:
            raise HistoryRecoveryRefusedError(
                f"Prefix last commit_sha256 ({str(last_p.get('commit_sha256'))[:12]}) != current_commit prior_commit_sha256 ({str(prior_commit_sha)[:12]}): unrelated store prefix.",
                error_code="UNRELATED_STORE_PREFIX",
            )
        if last_p.get("active_state_hash") != commit.get("prior_state_hash"):
            raise HistoryRecoveryRefusedError(
                "Prefix last active_state_hash disagrees with current_commit prior_state_hash: unrelated store prefix.",
                error_code="UNRELATED_STORE_PREFIX",
            )
        # Verify every rollback_history revision matches prefix_by_rev (catches re-chained omitted middle lines!)
        for rh_rev, rh in sorted(rh_by_rev.items()):
            pe = prefix_by_rev.get(rh_rev)
            if pe is None:
                raise HistoryRecoveryRefusedError(
                    f"Rollback history revision {rh_rev} is missing from committed_history.jsonl prefix.",
                    error_code="OMITTED_MIDDLE_LINE",
                )
            if pe.get("commit_sha256") != rh.get("commit_sha256"):
                raise HistoryRecoveryRefusedError(
                    f"Prefix revision {rh_rev} commit_sha256 disagrees with rollback_history: unrelated store prefix.",
                    error_code="UNRELATED_STORE_PREFIX",
                )
    else:
        if cur_rev != 1 or prior_rev != 0 or prior_commit_sha is not None:
            raise HistoryRecoveryRefusedError(
                f"Empty committed_history.jsonl prefix cannot unambiguously recover revision {cur_rev} (never clear or guess prior history).",
                error_code="MISSING_PRIOR_HISTORY",
            )

    # Verify idempotency_key of current_commit is not duplicated in prefix
    cur_ikey = commit.get("idempotency_key")
    if isinstance(cur_ikey, str) and cur_ikey and cur_ikey in prefix_keys:
        raise HistoryRecoveryRefusedError(
            f"Duplicate idempotency_key {cur_ikey!r} already exists in prefix.",
            error_code="DUPLICATE_IDEMPOTENCY_KEY",
        )

    # 4. Exact canonical entry reconstruction & byte-prefix proof for tail_bytes
    event_type = _infer_expected_event_type(commit)
    expected_entry = _build_entry_from_commit(
        commit,
        commit_sha,
        seq=expected_seq,
        prev_entry_sha256=expected_prev_sha,
        event_type=event_type,
    )
    expected_line_bytes = (json.dumps(expected_entry, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")

    if len(tail_bytes) >= len(expected_line_bytes) or not expected_line_bytes.startswith(tail_bytes):
        raise HistoryRecoveryRefusedError(
            f"Trailing {len(tail_bytes)} bytes in committed_history.jsonl are NOT a strict byte prefix of "
            f"the canonical entry for pinned revision {cur_rev}; refusing ambiguous recovery.",
            error_code="TAIL_PREFIX_MISMATCH",
            details={"tail_len": len(tail_bytes), "expected_line_len": len(expected_line_bytes)},
        )

    # 5. Materialize fresh recovered copy into dest_dir (source_dir remains 100% untouched)
    dest_dir.mkdir(parents=True, exist_ok=False)
    dest_rev_dir = dest_dir / REVISIONS_DIRNAME
    dest_rev_dir.mkdir(parents=True, exist_ok=True)

    # Copy all committed revision snapshots and correction receipts (skip *.tmp)
    src_rev_dir = source_dir / REVISIONS_DIRNAME
    copied_revisions: List[str] = []
    if src_rev_dir.exists() and src_rev_dir.is_dir():
        for p in sorted(src_rev_dir.iterdir(), key=lambda x: x.name):
            if p.is_file() and not p.name.endswith(".tmp"):
                _write_fsync(dest_rev_dir / p.name, p.read_bytes())
                copied_revisions.append(f"{REVISIONS_DIRNAME}/{p.name}")
    _fsync_dir_safe(dest_rev_dir)

    _write_fsync(dest_dir / COMMIT_FILENAME, raw_commit)
    recovered_journal_bytes = prefix_bytes + expected_line_bytes
    _write_fsync(dest_dir / HISTORY_JOURNAL_FILENAME, recovered_journal_bytes)
    _fsync_dir_safe(dest_dir)

    # Self-verify fresh copy journal integrity & head match
    jcheck = read_and_verify_committed_history_v61(dest_dir)
    last_e = jcheck.get("last_entry") or {}
    if not jcheck.get("ok") or last_e.get("revision") != cur_rev or last_e.get("commit_sha256") != commit_sha:
        raise HistoryRecoveryRefusedError(
            f"Post-recovery journal verification failed: {jcheck.get('errors')}",
            error_code="POST_RECOVERY_VERIFICATION_FAILED",
        )

    return {
        "ok": True,
        "tool": "recover_history_v64",
        "recovery_mode": "FRESH_COPY_ONLY",
        "source_untouched": True,
        "recovered_revision": cur_rev,
        "recovered_event_type": event_type,
        "recovered_commit_sha256": commit_sha,
        "effective_evaluator_version": adv_ver,
        "effective_evaluator_semantics": adv_sem,
        "prefix_entry_count": len(prefix_entries),
        "tail_bytes_matched": len(tail_bytes),
        "expected_line_bytes": len(expected_line_bytes),
        "recovered_journal_entry_count": len(prefix_entries) + 1,
        "copied_revision_files": len(copied_revisions),
        "journal_verified_ok": True,
        "journal_synced_with_current": True,
    }


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="tck-recover-history-v64")
    p.add_argument("--source", required=True)
    p.add_argument("--dest", required=True)
    args = p.parse_args(argv)
    try:
        out = recover_history_to_fresh_copy_v64(Path(args.source), Path(args.dest))
        print(json.dumps(out, indent=2, sort_keys=True))
        return 0
    except HistoryRecoveryRefusedError as exc:
        print(
            json.dumps(
                {
                    "ok": False,
                    "tool": "recover_history_v64",
                    "error_code": exc.error_code,
                    "details": exc.details,
                    "error": str(exc),
                },
                indent=2,
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
