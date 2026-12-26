r"""TCK v50 Explicit Store Format Detection, Consistency Validation, and Non-Destructive Migration (100% stdlib).

Ensures deployment safety for existing users:
1. Recognizes exact `(schema_version, protocol_version, idempotency_retention.policy)` tuples
   for `v48`, `v49`, and `v50`.
2. Explicitly refuses wrong schema versions (even with valid JSON bodies) and inconsistent
   stores (missing/corrupted snapshot files, ledger/retention counter mismatches, overflow,
   or non-canonical whitespace keys) before any disk mutation.
3. Never silently overwrites prior-version commits in place: reopening a real `v48` store
   under `v49` or `v50` allows validated read-only inspection (`read-active`, `dry-run`)
   while deliberately refusing in-place `publish`/`rollback` (`MIGRATION_REQUIRED`).
4. Provides non-destructive migration (`migrate_store_non_destructive_v50`) to a brand-new
   destination directory, preserving `revision`, `idempotency_ledger`, `active_state`,
   `rollback_history`, `idempotency_retention` counters/Bloom, and exact `IDEMPOTENT_REPLAY`
   without touching a single byte of the original store.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from tck_v0.cli_onboard_v17 import InputValidationError
from tck_v0.cli_onboard_v18 import COMMIT_FILENAME, REVISIONS_DIRNAME
from tck_v0.cli_onboard_v20 import InjectedFaultV20Error, _fsync_dir, _write_all_fsync_temp
from tck_v0.cli_onboard_v21 import _atomic_replace_cross_platform, _exclusive_local_lock_v21
from tck_v0.semantic_contract_v17 import ContractValidationError

MAX_IDEMPOTENCY_LEDGER = 64
BLOOM_BITS = 2048
BLOOM_BYTES = BLOOM_BITS // 8
BLOOM_K = 7
_STRICT_EPOCH_RE = re.compile(r"\Aep([1-9][0-9]*):([A-Za-z0-9_.-]+)\Z")
_STRICT_UNTAGGED_RE = re.compile(r"\A[A-Za-z0-9_.-]+\Z")


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _parse_key_epoch(key: str) -> int:
    if not isinstance(key, str) or not key or any(ch.isspace() for ch in key):
        raise InputValidationError(f"Non-canonical or whitespace key: {key!r}", field_path="idempotency_key")
    m = _STRICT_EPOCH_RE.fullmatch(key)
    if m is not None:
        return int(m.group(1))
    if _STRICT_UNTAGGED_RE.fullmatch(key) is not None:
        return 1
    raise InputValidationError(f"Non-canonical key: {key!r}", field_path="idempotency_key")


def _compute_retention_sha256(ret: Dict[str, Any]) -> str:
    body = {k: v for k, v in ret.items() if k != "retention_sha256"}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _validate_and_load_retention(commit: Dict[str, Any]) -> Tuple[Dict[str, Any], bytearray]:
    ret = commit.get("idempotency_retention")
    if not isinstance(ret, dict):
        raise ContractValidationError("idempotency_retention must be a dict.", field_path="idempotency_retention")
    for k in (
        "protocol_version", "max_entries", "evicted_key_count", "evicted_in_epoch",
        "retention_epoch", "min_accepted_epoch", "epoch_rotation_count",
        "bloom_bits", "bloom_k", "bloom_popcount",
    ):
        if k not in ret or not _is_strict_int(ret[k]):
            raise ContractValidationError(f"Invalid integer field idempotency_retention.{k}.", field_path=f"idempotency_retention.{k}")
    if ret["bloom_bits"] != BLOOM_BITS or ret["bloom_k"] != BLOOM_K or ret["max_entries"] != MAX_IDEMPOTENCY_LEDGER:
        raise ContractValidationError("Incompatible Bloom or ledger parameters.", field_path="idempotency_retention")
    if ret["evicted_key_count"] < 0 or ret["evicted_in_epoch"] < 0 or ret["retention_epoch"] < 1 or ret["min_accepted_epoch"] < 1:
        raise ContractValidationError("Out-of-range counters in idempotency_retention.", field_path="idempotency_retention")
    if ret["evicted_in_epoch"] > ret["evicted_key_count"]:
        raise ContractValidationError("evicted_in_epoch cannot exceed evicted_key_count.", field_path="idempotency_retention.evicted_in_epoch")
    if ret["min_accepted_epoch"] > ret["retention_epoch"]:
        raise ContractValidationError("min_accepted_epoch cannot exceed retention_epoch.", field_path="idempotency_retention.min_accepted_epoch")
    hex_str = ret.get("evicted_key_bloom_hex")
    if not isinstance(hex_str, str) or len(hex_str) != BLOOM_BYTES * 2:
        raise ContractValidationError("Missing or truncated evicted_key_bloom_hex.", field_path="idempotency_retention.evicted_key_bloom_hex")
    try:
        buf = bytearray(bytes.fromhex(hex_str))
    except ValueError as exc:
        raise ContractValidationError(f"Malformed hex in evicted_key_bloom_hex: {exc}", field_path="idempotency_retention.evicted_key_bloom_hex") from exc
    actual_pop = sum(b.bit_count() for b in buf)
    if actual_pop != ret["bloom_popcount"]:
        raise ContractValidationError(f"bloom_popcount mismatch: recorded={ret['bloom_popcount']} actual={actual_pop}", field_path="idempotency_retention.bloom_popcount")
    if ret["evicted_in_epoch"] > 0 and actual_pop == 0:
        raise ContractValidationError("Zeroed Bloom bitset with positive evicted_in_epoch.", field_path="idempotency_retention.evicted_key_bloom_hex")
    if ret["evicted_in_epoch"] == 0 and actual_pop != 0:
        raise ContractValidationError("Non-zero Bloom bitset with zero evicted_in_epoch.", field_path="idempotency_retention.evicted_key_bloom_hex")
    recorded_sha = ret.get("retention_sha256")
    if not isinstance(recorded_sha, str) or recorded_sha != _compute_retention_sha256(ret):
        raise ContractValidationError("retention_sha256 integrity check failed.", field_path="idempotency_retention.retention_sha256")
    return ret, buf

KNOWN_STORE_FORMATS: Dict[str, Tuple[int, str]] = {
    "tck_commit_v48": (48, "bounded_ledger_64_plus_rotating_bloom_2048_v48"),
    "tck_commit_v49": (49, "bounded_ledger_64_plus_rotating_bloom_2048_v49"),
    "tck_commit_v50": (50, "bounded_ledger_64_plus_rotating_bloom_2048_v50"),
}

POLICY_BY_PROTOCOL: Dict[int, str] = {
    48: "bounded_ledger_64_plus_rotating_bloom_2048_v48",
    49: "bounded_ledger_64_plus_rotating_bloom_2048_v49",
    50: "bounded_ledger_64_plus_rotating_bloom_2048_v50",
}


class StoreFormatError(ContractValidationError):
    """Structured refusal for unsupported schema versions, inconsistent stores, or blocked writes."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str,
        field_path: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(message, field_path=field_path or "store_format")
        self.error_code = error_code
        self.details = details or {}


def _safe_snapshot_path(dest: Path, rel_path: str) -> Path:
    if not isinstance(rel_path, str) or not rel_path or rel_path.startswith("/") or ".." in Path(rel_path).parts:
        raise StoreFormatError(
            f"Invalid snapshot relative path: {rel_path!r}",
            error_code="INCONSISTENT_STORE",
            field_path="active_state_file",
        )
    resolved_root = dest.resolve()
    candidate = (dest / rel_path).resolve()
    try:
        candidate.relative_to(resolved_root)
    except ValueError as exc:
        raise StoreFormatError(
            f"Snapshot path escapes store root: {rel_path!r}",
            error_code="INCONSISTENT_STORE",
            field_path="active_state_file",
        ) from exc
    return candidate


def _verify_snapshot_file(dest: Path, rel_path: str, expected_sha256: str, *, field_path: str) -> bytes:
    if not isinstance(expected_sha256, str) or len(expected_sha256) != 64:
        raise StoreFormatError(
            f"Malformed snapshot SHA-256 at {field_path}.",
            error_code="INCONSISTENT_STORE",
            field_path=field_path,
        )
    snap_path = _safe_snapshot_path(dest, rel_path)
    if not snap_path.exists() or not snap_path.is_file():
        raise StoreFormatError(
            f"Missing snapshot file {rel_path!r} referenced by {field_path}.",
            error_code="INCONSISTENT_STORE",
            field_path=field_path,
        )
    raw = snap_path.read_bytes()
    actual_sha = hashlib.sha256(raw).hexdigest()
    if actual_sha != expected_sha256:
        raise StoreFormatError(
            f"Snapshot SHA-256 mismatch for {rel_path!r}: expected={expected_sha256} actual={actual_sha}",
            error_code="INCONSISTENT_STORE",
            field_path=field_path,
        )
    return raw


def detect_and_validate_store_format_v50(
    dest: Path,
    *,
    native_protocol_version: int = 50,
    require_canonical_keys: bool = False,
) -> Dict[str, Any]:
    """Read-only format detection & consistency validation. Never mutates `dest`."""
    commit_path = dest / COMMIT_FILENAME
    if not commit_path.exists():
        return {
            "exists": False,
            "format_status": "EMPTY_STORE",
            "detected_schema": None,
            "detected_protocol_version": None,
            "native_protocol_version": native_protocol_version,
            "migration_required": False,
            "can_write_in_place": True,
            "non_canonical_keys": [],
        }

    raw = commit_path.read_bytes()
    commit_sha256 = hashlib.sha256(raw).hexdigest()
    if b"\r\n" in raw:
        raise StoreFormatError(
            "CRLF line endings detected in current_commit.json.",
            error_code="INCONSISTENT_STORE",
            field_path="current_commit.json",
        )
    try:
        commit = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise StoreFormatError(
            f"Malformed JSON in current_commit.json: {exc}",
            error_code="INCONSISTENT_STORE",
            field_path="current_commit.json",
        ) from exc

    if not isinstance(commit, dict):
        raise StoreFormatError(
            "current_commit.json root must be a JSON object.",
            error_code="INCONSISTENT_STORE",
            field_path="current_commit.json",
        )

    schema = commit.get("schema_version")
    proto = commit.get("protocol_version")
    if not isinstance(schema, str) or schema not in KNOWN_STORE_FORMATS:
        raise StoreFormatError(
            f"Unsupported or unknown schema_version: {schema!r}",
            error_code="UNSUPPORTED_SCHEMA_VERSION",
            field_path="schema_version",
            details={"detected_schema": schema, "supported_schemas": sorted(KNOWN_STORE_FORMATS)},
        )
    expected_proto, expected_policy = KNOWN_STORE_FORMATS[schema]
    if not _is_strict_int(proto) or proto != expected_proto:
        raise StoreFormatError(
            f"protocol_version {proto!r} does not match schema_version {schema!r} (expected {expected_proto}).",
            error_code="UNSUPPORTED_SCHEMA_VERSION",
            field_path="protocol_version",
            details={"detected_schema": schema, "detected_protocol_version": proto, "expected_protocol_version": expected_proto},
        )

    if proto > native_protocol_version:
        raise StoreFormatError(
            f"Store protocol_version {proto} is newer than this binary ({native_protocol_version}); refusing to open.",
            error_code="UNSUPPORTED_NEWER_SCHEMA_VERSION",
            field_path="protocol_version",
            details={"detected_protocol_version": proto, "native_protocol_version": native_protocol_version},
        )

    ret = commit.get("idempotency_retention")
    if not isinstance(ret, dict):
        raise StoreFormatError(
            "Missing or invalid idempotency_retention object.",
            error_code="INCONSISTENT_STORE",
            field_path="idempotency_retention",
        )
    if ret.get("policy") != expected_policy or ret.get("protocol_version") != expected_proto:
        raise StoreFormatError(
            f"idempotency_retention policy/protocol mismatch for {schema}: "
            f"policy={ret.get('policy')!r}, protocol_version={ret.get('protocol_version')!r}",
            error_code="UNSUPPORTED_SCHEMA_VERSION",
            field_path="idempotency_retention",
        )

    # Validate retention cryptographic integrity, bounds, and bidirectional Bloom invariants
    try:
        ret_valid, _ = _validate_and_load_retention(commit)
    except ContractValidationError as exc:
        raise StoreFormatError(
            str(exc),
            error_code="INCONSISTENT_STORE",
            field_path=getattr(exc, "field_path", "idempotency_retention"),
        ) from exc

    rev = commit.get("revision")
    if not _is_strict_int(rev) or rev < 1:
        raise StoreFormatError(
            f"Invalid revision: {rev!r}",
            error_code="INCONSISTENT_STORE",
            field_path="revision",
        )

    ledger = commit.get("idempotency_ledger")
    if not isinstance(ledger, dict):
        raise StoreFormatError(
            "Missing or invalid idempotency_ledger object.",
            error_code="INCONSISTENT_STORE",
            field_path="idempotency_ledger",
        )
    if len(ledger) > MAX_IDEMPOTENCY_LEDGER:
        raise StoreFormatError(
            f"idempotency_ledger size {len(ledger)} exceeds MAX_IDEMPOTENCY_LEDGER ({MAX_IDEMPOTENCY_LEDGER}).",
            error_code="INCONSISTENT_STORE",
            field_path="idempotency_ledger",
        )

    ledger_revs: List[int] = []
    non_canonical_keys: List[str] = []
    for k, entry in ledger.items():
        if not isinstance(k, str) or not isinstance(entry, dict):
            raise StoreFormatError(
                f"Malformed idempotency_ledger entry for key {k!r}.",
                error_code="INCONSISTENT_STORE",
                field_path="idempotency_ledger",
            )
        e_rev = entry.get("revision")
        if not _is_strict_int(e_rev) or e_rev < 1 or e_rev > rev:
            raise StoreFormatError(
                f"Out-of-range ledger revision {e_rev!r} for key {k!r} (active rev={rev}).",
                error_code="INCONSISTENT_STORE",
                field_path="idempotency_ledger",
            )
        if not isinstance(entry.get("active_state_hash"), str) or len(entry["active_state_hash"]) != 64:
            raise StoreFormatError(
                f"Malformed active_state_hash in ledger entry for key {k!r}.",
                error_code="INCONSISTENT_STORE",
                field_path="idempotency_ledger",
            )
        ledger_revs.append(e_rev)
        try:
            _parse_key_epoch(k)
        except InputValidationError:
            non_canonical_keys.append(k)

    # Cross-check ledger vs retention counters
    expected_retained_min = min(ledger_revs) if ledger_revs else None
    if ret_valid.get("retained_min_revision") != expected_retained_min:
        raise StoreFormatError(
            f"retained_min_revision mismatch: recorded={ret_valid.get('retained_min_revision')!r} "
            f"actual_min={expected_retained_min!r}",
            error_code="INCONSISTENT_STORE",
            field_path="idempotency_retention.retained_min_revision",
        )
    ev_max = ret_valid.get("evicted_max_revision")
    ev_count = int(ret_valid["evicted_key_count"])
    if ev_count == 0 and ev_max is not None:
        raise StoreFormatError(
            f"evicted_max_revision={ev_max!r} must be None when evicted_key_count==0.",
            error_code="INCONSISTENT_STORE",
            field_path="idempotency_retention.evicted_max_revision",
        )
    if ev_count > 0:
        if not _is_strict_int(ev_max) or ev_max < 1:
            raise StoreFormatError(
                f"Invalid evicted_max_revision={ev_max!r} with evicted_key_count={ev_count}.",
                error_code="INCONSISTENT_STORE",
                field_path="idempotency_retention.evicted_max_revision",
            )
        if expected_retained_min is not None and ev_max >= expected_retained_min:
            raise StoreFormatError(
                f"evicted_max_revision ({ev_max}) >= retained_min_revision ({expected_retained_min}).",
                error_code="INCONSISTENT_STORE",
                field_path="idempotency_retention.evicted_max_revision",
            )

    active_key = commit.get("idempotency_key")
    if active_key is not None:
        if not isinstance(active_key, str) or active_key not in ledger:
            raise StoreFormatError(
                f"Active idempotency_key {active_key!r} is missing from idempotency_ledger.",
                error_code="INCONSISTENT_STORE",
                field_path="idempotency_key",
            )
        if int(ledger[active_key]["revision"]) != rev:
            raise StoreFormatError(
                f"Active idempotency_key {active_key!r} ledger revision {ledger[active_key]['revision']} != active revision {rev}.",
                error_code="INCONSISTENT_STORE",
                field_path="idempotency_key",
            )
        if ledger[active_key]["active_state_hash"] != commit.get("active_state_hash"):
            raise StoreFormatError(
                f"Active idempotency_key {active_key!r} state_hash disagrees with active_state_hash.",
                error_code="INCONSISTENT_STORE",
                field_path="idempotency_key",
            )

    if require_canonical_keys and non_canonical_keys:
        raise StoreFormatError(
            f"Store contains non-canonical idempotency key(s) incompatible with strict v49/v50 parsing: "
            f"{non_canonical_keys[:3]!r}",
            error_code="INCONSISTENT_STORE_NON_CANONICAL_KEY",
            field_path="idempotency_ledger",
            details={"non_canonical_keys": non_canonical_keys},
        )

    # Verify active snapshot file & all rollback_history snapshot files exist and match SHA-256
    _verify_snapshot_file(
        dest,
        commit.get("active_state_file", ""),
        commit.get("active_state_file_sha256", ""),
        field_path="active_state_file",
    )
    rb_hist = commit.get("rollback_history")
    if rb_hist is None:
        rb_hist = []
    if not isinstance(rb_hist, list):
        raise StoreFormatError(
            "rollback_history must be a list.",
            error_code="INCONSISTENT_STORE",
            field_path="rollback_history",
        )
    for idx, entry in enumerate(rb_hist):
        if not isinstance(entry, dict):
            raise StoreFormatError(
                f"Malformed rollback_history[{idx}] entry.",
                error_code="INCONSISTENT_STORE",
                field_path=f"rollback_history[{idx}]",
            )
        _verify_snapshot_file(
            dest,
            entry.get("active_state_file", ""),
            entry.get("active_state_file_sha256", ""),
            field_path=f"rollback_history[{idx}].active_state_file",
        )

    if proto == native_protocol_version:
        status = "NATIVE_CURRENT"
        migration_required = False
        can_write_in_place = True
    else:
        status = "LEGACY_MIGRATABLE"
        migration_required = True
        can_write_in_place = False

    return {
        "exists": True,
        "format_status": status,
        "detected_schema": schema,
        "detected_protocol_version": proto,
        "native_protocol_version": native_protocol_version,
        "migration_required": migration_required,
        "can_write_in_place": can_write_in_place,
        "non_canonical_keys": non_canonical_keys,
        "revision": rev,
        "commit_sha256": commit_sha256,
        "active_state_hash": commit["active_state_hash"],
        "idempotency_ledger_size": len(ledger),
        "evicted_key_count": ev_count,
        "retention_epoch": int(ret_valid["retention_epoch"]),
        "commit": commit,
    }


def _maybe_wait_migrate_barrier_v51() -> None:
    """Optional deterministic multi-process barrier for offline race rehearsal."""
    arrive = os.environ.get("TCK_V51_BARRIER_ARRIVE_FILE")
    go = os.environ.get("TCK_V51_BARRIER_GO_FILE")
    if arrive:
        Path(arrive).write_text("arrived\n", encoding="utf-8")
    if go:
        deadline = time.monotonic() + float(os.environ.get("TCK_V51_BARRIER_TIMEOUT_S", "10.0"))
        go_path = Path(go)
        while not go_path.exists():
            if time.monotonic() > deadline:
                raise TimeoutError(f"TCK_V51_BARRIER_GO_FILE timeout: {go}")
            time.sleep(0.01)


def _maybe_inject_migrate_fault_v51(stage: str, *, after_replace: bool) -> None:
    if os.environ.get("TCK_V51_MIGRATE_FAULT") == stage:
        raise InjectedFaultV20Error(
            boundary=stage,
            after_replace=after_replace,
            attempted_state_hash="",
        )


def migrate_store_non_destructive_v50(
    source: Path,
    dest: Path,
    *,
    target_protocol_version: int = 50,
    lock_timeout: float = 10.0,
) -> Dict[str, Any]:
    """Non-destructively migrate a validated v48/v49 store into a brand-new destination directory.

    Explicit source generation boundary:
      Acquires the source exclusive lock only long enough to validate `source/current_commit.json`
      and read the exact SHA-256-verified bytes of all referenced snapshots into memory, pinning
      `(source_revision, source_commit_sha256, source_commit_id)` so concurrent sequential writes
      on `source` can never mix revision pointers from different cuts.

    Single linearization point:
      Acquires the destination exclusive lock, re-checks that `dest/current_commit.json` does not
      exist, stages snapshots and temp commit file, and promotes `dest/current_commit.json` via
      one atomic replace + directory fsync.
    """
    if target_protocol_version not in (49, 50):
        raise StoreFormatError(
            f"Unsupported migration target_protocol_version: {target_protocol_version!r}",
            error_code="UNSUPPORTED_SCHEMA_VERSION",
            field_path="target_protocol_version",
        )
    if source.resolve() == dest.resolve():
        raise StoreFormatError(
            "Refusing in-place migration: --dest must be a new directory distinct from --source.",
            error_code="MIGRATION_SAME_PATH_REFUSED",
            field_path="dest",
        )
    if (dest / COMMIT_FILENAME).exists():
        raise StoreFormatError(
            f"Refusing migration into non-empty destination: {dest / COMMIT_FILENAME} already exists.",
            error_code="MIGRATION_DEST_NOT_EMPTY",
            field_path="dest",
        )

    # Phase 1: Capture atomic source generation boundary under source lock
    if not (source / COMMIT_FILENAME).exists():
        raise StoreFormatError(
            f"Source store has no {COMMIT_FILENAME}: {source}",
            error_code="INCONSISTENT_STORE",
            field_path="source",
        )

    with _exclusive_local_lock_v21(source, timeout_s=lock_timeout):
        info = detect_and_validate_store_format_v50(
            source,
            native_protocol_version=target_protocol_version,
            require_canonical_keys=True,
        )
        if not info["exists"]:
            raise StoreFormatError(
                f"Source store has no {COMMIT_FILENAME}: {source}",
                error_code="INCONSISTENT_STORE",
                field_path="source",
            )
        src_proto = int(info["detected_protocol_version"])
        if src_proto == target_protocol_version:
            raise StoreFormatError(
                f"Source store is already at target protocol_version {target_protocol_version}; migration not needed.",
                error_code="MIGRATION_NOT_NEEDED",
                field_path="source",
            )
        src_commit = json.loads(json.dumps(info["commit"]))
        source_boundary = {
            "source_schema": src_commit["schema_version"],
            "source_protocol_version": src_proto,
            "source_revision": int(src_commit["revision"]),
            "source_commit_id": src_commit["commit_id"],
            "source_commit_sha256": info["commit_sha256"],
            "source_active_state_hash": src_commit["active_state_hash"],
        }
        # Read & SHA-256-verify every referenced snapshot for this exact source cut
        refs: List[Tuple[str, str]] = [
            (src_commit["active_state_file"], src_commit["active_state_file_sha256"])
        ]
        for entry in src_commit.get("rollback_history") or []:
            refs.append((entry["active_state_file"], entry["active_state_file_sha256"]))
        snapshot_blobs: List[Tuple[str, bytes]] = []
        seen_rel = set()
        for rel_path, expected_sha in refs:
            if rel_path in seen_rel:
                continue
            seen_rel.add(rel_path)
            raw_snap = _verify_snapshot_file(source, rel_path, expected_sha, field_path=rel_path)
            snapshot_blobs.append((rel_path, raw_snap))

    # Optional deterministic barrier before claiming destination lock
    _maybe_wait_migrate_barrier_v51()

    # Phase 2: Claim destination exclusively and promote at ONE linearization point
    dest.mkdir(parents=True, exist_ok=True)
    with _exclusive_local_lock_v21(dest, timeout_s=lock_timeout):
        if (dest / COMMIT_FILENAME).exists():
            raise StoreFormatError(
                f"Refusing migration into non-empty destination: {dest / COMMIT_FILENAME} already exists.",
                error_code="MIGRATION_DEST_NOT_EMPTY",
                field_path="dest",
            )

        dest_rev_dir = dest / REVISIONS_DIRNAME
        dest_rev_dir.mkdir(parents=True, exist_ok=True)
        copied_files: List[str] = []
        for rel_path, raw_snap in snapshot_blobs:
            dst_snap = dest / rel_path
            dst_snap.parent.mkdir(parents=True, exist_ok=True)
            tmp_snap = _write_all_fsync_temp(dst_snap.parent, "mig_snap_", raw_snap, stage="migrate_snapshot")
            _atomic_replace_cross_platform(tmp_snap, dst_snap)
            copied_files.append(rel_path)
        _fsync_dir(dest_rev_dir)

        new_commit = json.loads(json.dumps(src_commit))
        new_schema = f"tck_commit_v{target_protocol_version}"
        new_commit["schema_version"] = new_schema
        new_commit["protocol_version"] = target_protocol_version
        new_commit["migration_source_boundary"] = source_boundary

        new_ret = dict(new_commit["idempotency_retention"])
        new_ret["policy"] = POLICY_BY_PROTOCOL[target_protocol_version]
        new_ret["protocol_version"] = target_protocol_version
        new_ret["migrated_from_schema"] = src_commit["schema_version"]
        new_ret["retention_sha256"] = _compute_retention_sha256(new_ret)
        new_commit["idempotency_retention"] = new_ret

        commit_bytes = json.dumps(new_commit, indent=2, sort_keys=True).encode("utf-8")
        commit_sha256 = hashlib.sha256(commit_bytes).hexdigest()
        commit_tmp = _write_all_fsync_temp(dest, "mig_commit_", commit_bytes, stage="migrate_commit")

        # Fault boundary BEFORE the single linearization point
        _maybe_inject_migrate_fault_v51("after_stage_before_promote", after_replace=False)

        # SINGLE LINEARIZATION POINT: atomic promotion of current_commit.json under dest lock
        _atomic_replace_cross_platform(commit_tmp, dest / COMMIT_FILENAME)
        _fsync_dir(dest)

        # Fault boundary AFTER the single linearization point (interrupted promotion / lost ACK)
        _maybe_inject_migrate_fault_v51("after_promote", after_replace=True)

    return {
        "ok": True,
        "migration_outcome": "MIGRATED_NON_DESTRUCTIVELY",
        "source_schema": src_commit["schema_version"],
        "source_protocol_version": src_proto,
        "target_schema": new_schema,
        "target_protocol_version": target_protocol_version,
        "source_generation_boundary": source_boundary,
        "source_commit_sha256": info["commit_sha256"],
        "dest_commit_sha256": commit_sha256,
        "preserved_revision": int(new_commit["revision"]),
        "preserved_active_state_hash": new_commit["active_state_hash"],
        "preserved_idempotency_key": new_commit.get("idempotency_key"),
        "preserved_ledger_size": len(new_commit["idempotency_ledger"]),
        "preserved_evicted_key_count": int(new_ret["evicted_key_count"]),
        "preserved_retention_epoch": int(new_ret["retention_epoch"]),
        "copied_snapshot_files": sorted(copied_files),
    }
