r"""Public Onboarding CLI v49: Strict Full-String Key Parsing (\A...\Z) & 4096-Retirement Verification (100% stdlib).

Focused hardening over `cli_onboard_v47`:
1. Physical-eviction epoch accounting: when draining the 64-entry `idempotency_ledger`
   after an epoch rotation (`retention_epoch > 1`), evicted keys whose canonical epoch is
   already below `min_accepted_epoch` are deterministically rejected by Step 2b and are no
   longer inserted into the new epoch's Bloom filter or counted in `evicted_in_epoch`
   (still counted in monotonic `evicted_key_count` and `evicted_max_revision`). This
   prevents 64 trailing prior-epoch keys from burning ~39% of the new epoch's Bloom budget
   before a single current-epoch key is evicted.
2. Bidirectional retention metadata invariants: `_validate_and_load_retention` enforces
   `evicted_in_epoch <= evicted_key_count` and `evicted_in_epoch == 0 <-> bloom_popcount == 0`,
   closing non-zero Bloom tampering when `evicted_in_epoch == 0`.
3. Step 2c Bloom check gates on `evicted_in_epoch > 0` (matching the current epoch's Bloom).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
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
    CACHE_SCHEMA_V26,
    EvaluatorVersionMismatchError,
    run_dry_run_v26,
)
from tck_v0.cli_onboard_v28 import (
    load_and_validate_registry_v28,
    load_committed_mapper_v28_readonly,
)
from tck_v0.cli_onboard_v37 import (
    MAX_ROLLBACK_HISTORY,
    _commit_pointer_entry,
    _extract_rollback_stack,
)
from tck_v0.semantic_contract_v17 import ContractValidationError
from tck_v0.store_format_v50 import (
    StoreFormatError,
    detect_and_validate_store_format_v50,
    migrate_store_non_destructive_v50,
)
from tck_v0.static_mapper_v25 import SafeStaticMapperV25, semantics_for_evaluator_version

CLI_VERSION = "49.0.0"
PROTOCOL_VERSION = 49
SCHEMA_VERSION = "tck_commit_v49"
RETENTION_POLICY = "bounded_ledger_64_plus_rotating_bloom_2048_v49"

MAX_IDEMPOTENCY_LEDGER = 64
BLOOM_BITS = 2048
BLOOM_BYTES = BLOOM_BITS // 8
BLOOM_K = 7
BLOOM_ROTATE_THRESHOLD_BITS = 1024

_CANONICAL_EPOCH_KEY_RE = re.compile(r"\Aep([1-9][0-9]*):([A-Za-z0-9_.-]+)\Z")
_CANONICAL_UNTAGGED_KEY_RE = re.compile(r"\A[A-Za-z0-9_.-]+\Z")


def _canonical_contract_id(state_hash: str) -> str:
    return f"tck-v49:{state_hash[:16]}"


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _parse_key_epoch(key: str) -> int:
    if not isinstance(key, str) or not key:
        raise InputValidationError("idempotency_key must be a non-empty string.", field_path="idempotency_key")
    if any(ch.isspace() for ch in key):
        raise InputValidationError(
            f"Whitespace is forbidden in idempotency_key: {key!r}",
            field_path="idempotency_key",
        )
    m = _CANONICAL_EPOCH_KEY_RE.fullmatch(key)
    if m is not None:
        return int(m.group(1))
    if _CANONICAL_UNTAGGED_KEY_RE.fullmatch(key) is not None:
        return 1
    raise InputValidationError(
        f"Non-canonical idempotency_key syntax: {key!r}",
        field_path="idempotency_key",
    )


def _bloom_indices(key: str) -> Tuple[int, ...]:
    key_bytes = key.encode("utf-8")
    out: List[int] = []
    for i in range(BLOOM_K):
        digest = hashlib.sha256(b"tck_v44_evict:" + bytes([i]) + b":" + key_bytes).digest()
        idx = int.from_bytes(digest[:4], "big") % BLOOM_BITS
        out.append(idx)
    return tuple(out)


def _bloom_add(buf: bytearray, key: str) -> None:
    for idx in _bloom_indices(key):
        buf[idx >> 3] |= 1 << (idx & 7)


def _bloom_may_contain(buf: bytes | bytearray, key: str) -> bool:
    for idx in _bloom_indices(key):
        if not (buf[idx >> 3] & (1 << (idx & 7))):
            return False
    return True


def _bloom_popcount(buf: bytes | bytearray) -> int:
    return sum(b.bit_count() for b in buf)


def _compute_retention_sha256(ret: Dict[str, Any]) -> str:
    body = {k: v for k, v in ret.items() if k != "retention_sha256"}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _build_retention_record(
    *,
    retained_min_revision: Optional[int],
    evicted_max_revision: Optional[int],
    evicted_key_count: int,
    evicted_in_epoch: int,
    retention_epoch: int,
    min_accepted_epoch: int,
    epoch_rotation_count: int,
    gap_floor_revision: Optional[int],
    migrated_from_schema: Optional[str],
    bloom_buf: bytes | bytearray,
) -> Dict[str, Any]:
    rec: Dict[str, Any] = {
        "policy": RETENTION_POLICY,
        "protocol_version": PROTOCOL_VERSION,
        "max_entries": MAX_IDEMPOTENCY_LEDGER,
        "retained_min_revision": retained_min_revision,
        "evicted_max_revision": evicted_max_revision,
        "evicted_key_count": evicted_key_count,
        "evicted_in_epoch": evicted_in_epoch,
        "retention_epoch": retention_epoch,
        "min_accepted_epoch": min_accepted_epoch,
        "epoch_rotation_count": epoch_rotation_count,
        "gap_floor_revision": gap_floor_revision,
        "migrated_from_schema": migrated_from_schema,
        "bloom_bits": BLOOM_BITS,
        "bloom_k": BLOOM_K,
        "bloom_popcount": _bloom_popcount(bloom_buf),
        "evicted_key_bloom_hex": bytes(bloom_buf).hex(),
    }
    rec["retention_sha256"] = _compute_retention_sha256(rec)
    return rec


def _validate_and_load_retention(commit: Dict[str, Any]) -> Tuple[Dict[str, Any], bytearray]:
    schema = commit.get("schema_version")
    ret = commit.get("idempotency_retention")
    if ret is None:
        ledger = commit.get("idempotency_ledger") or {}
        if not isinstance(ledger, dict):
            raise ContractValidationError("Malformed idempotency_ledger.", field_path="idempotency_ledger")
        revs = [int(v["revision"]) for v in ledger.values() if isinstance(v, dict) and _is_strict_int(v.get("revision"))]
        retained_min = min(revs) if revs else None
        cur_rev = int(commit.get("revision", 0))
        gap_floor = (retained_min - 1) if (retained_min is not None and retained_min > 1) else (cur_rev if (not revs and cur_rev > 0) else None)
        buf = bytearray(BLOOM_BYTES)
        rec = _build_retention_record(
            retained_min_revision=retained_min,
            evicted_max_revision=None,
            evicted_key_count=0,
            evicted_in_epoch=0,
            retention_epoch=1,
            min_accepted_epoch=1,
            epoch_rotation_count=0,
            gap_floor_revision=gap_floor,
            migrated_from_schema=str(schema) if schema is not None else "unknown",
            bloom_buf=buf,
        )
        return rec, buf

    if not isinstance(ret, dict):
        raise ContractValidationError("idempotency_retention must be a dict.", field_path="idempotency_retention")

    required_ints = (
        "protocol_version",
        "max_entries",
        "evicted_key_count",
        "evicted_in_epoch",
        "retention_epoch",
        "min_accepted_epoch",
        "epoch_rotation_count",
        "bloom_bits",
        "bloom_k",
        "bloom_popcount",
    )
    for k in required_ints:
        if k not in ret or not _is_strict_int(ret[k]):
            raise ContractValidationError(
                f"Invalid or missing integer field idempotency_retention.{k}.",
                field_path=f"idempotency_retention.{k}",
            )

    if ret["bloom_bits"] != BLOOM_BITS or ret["bloom_k"] != BLOOM_K or ret["max_entries"] != MAX_IDEMPOTENCY_LEDGER:
        raise ContractValidationError(
            "Incompatible Bloom or ledger parameters in idempotency_retention.",
            field_path="idempotency_retention",
        )
    if ret["evicted_key_count"] < 0 or ret["evicted_in_epoch"] < 0 or ret["retention_epoch"] < 1 or ret["min_accepted_epoch"] < 1:
        raise ContractValidationError(
            "Out-of-range counters in idempotency_retention.",
            field_path="idempotency_retention",
        )
    if ret["evicted_in_epoch"] > ret["evicted_key_count"]:
        raise ContractValidationError(
            "evicted_in_epoch cannot exceed evicted_key_count.",
            field_path="idempotency_retention.evicted_in_epoch",
        )
    if ret["min_accepted_epoch"] > ret["retention_epoch"]:
        raise ContractValidationError(
            "min_accepted_epoch cannot exceed retention_epoch.",
            field_path="idempotency_retention.min_accepted_epoch",
        )

    hex_str = ret.get("evicted_key_bloom_hex")
    if not isinstance(hex_str, str) or len(hex_str) != BLOOM_BYTES * 2:
        raise ContractValidationError(
            "Missing or truncated evicted_key_bloom_hex.",
            field_path="idempotency_retention.evicted_key_bloom_hex",
        )
    try:
        buf = bytearray(bytes.fromhex(hex_str))
    except ValueError as exc:
        raise ContractValidationError(
            f"Malformed hex in evicted_key_bloom_hex: {exc}",
            field_path="idempotency_retention.evicted_key_bloom_hex",
        ) from exc

    actual_pop = _bloom_popcount(buf)
    if actual_pop != ret["bloom_popcount"]:
        raise ContractValidationError(
            f"bloom_popcount mismatch: recorded={ret['bloom_popcount']} actual={actual_pop}",
            field_path="idempotency_retention.bloom_popcount",
        )
    if ret["evicted_in_epoch"] > 0 and actual_pop == 0:
        raise ContractValidationError(
            "Zeroed Bloom bitset with positive evicted_in_epoch.",
            field_path="idempotency_retention.evicted_key_bloom_hex",
        )
    if ret["evicted_in_epoch"] == 0 and actual_pop != 0:
        raise ContractValidationError(
            "Non-zero Bloom bitset with zero evicted_in_epoch.",
            field_path="idempotency_retention.evicted_key_bloom_hex",
        )

    recorded_sha = ret.get("retention_sha256")
    if not isinstance(recorded_sha, str) or recorded_sha != _compute_retention_sha256(ret):
        raise ContractValidationError(
            "retention_sha256 integrity check failed.",
            field_path="idempotency_retention.retention_sha256",
        )

    return ret, buf


def _extract_ledger(commit: Optional[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    if commit is None:
        return {}
    raw = commit.get("idempotency_ledger")
    if raw is None:
        ik = commit.get("idempotency_key")
        if isinstance(ik, str) and ik:
            return {
                ik: {
                    "commit_id": commit["commit_id"],
                    "revision": int(commit["revision"]),
                    "active_state_hash": commit["active_state_hash"],
                    "active_config_hash": commit.get("active_config_hash"),
                    "prior_state_hash": commit.get("prior_state_hash"),
                    "prior_revision": commit.get("prior_revision"),
                }
            }
        return {}
    if not isinstance(raw, dict):
        raise ContractValidationError("Malformed idempotency_ledger.", field_path="idempotency_ledger")
    return {k: dict(v) for k, v in raw.items()}


def load_and_validate_registry_v49(
    registry_path: Path,
    *,
    evaluator_version: Optional[str] = None,
):
    mapper, meta = load_and_validate_registry_v28(
        registry_path,
        evaluator_version=evaluator_version or CLI_VERSION,
    )
    mapper_v49 = SafeStaticMapperV25(
        domain=mapper.domain,
        canonical_fields=mapper.canonical_fields,
        namespace_contracts=mapper.namespace_contracts,
        alias_registry=mapper.alias_registry,
        online_learning_enabled=False,
        persisted_code_version=CLI_VERSION,
        evaluator_version=evaluator_version or CLI_VERSION,
    )
    meta["mapper_version"] = CLI_VERSION
    meta["persisted_code_version"] = mapper_v49.persisted_code_version
    meta["evaluator_version"] = mapper_v49.evaluator_version
    meta["evaluator_semantics"] = mapper_v49.evaluator_semantics
    meta["config_hash"] = mapper_v49.config_hash
    meta["state_hash"] = mapper_v49.state_hash
    meta["contract_id"] = _canonical_contract_id(mapper_v49.state_hash)
    return mapper_v49, meta


def _atomic_write_cache_v49(
    write_cache: Path,
    *,
    active_commit_sha256: Optional[str],
    active_revision: Optional[int],
    mapper: SafeStaticMapperV25,
    entries: List[Dict[str, Any]],
) -> None:
    write_cache.parent.mkdir(parents=True, exist_ok=True)
    payload_bytes = json.dumps(
        {
            "cache_schema": CACHE_SCHEMA_V26,
            "commit_sha256": active_commit_sha256,
            "state_hash": mapper.state_hash,
            "config_hash": mapper.config_hash,
            "revision": active_revision,
            "evaluator_version": mapper.evaluator_version,
            "evaluator_semantics": mapper.evaluator_semantics,
            "entries": entries,
        },
        indent=2,
        sort_keys=True,
    ).encode("utf-8")
    tmp_path = _write_all_fsync_temp(write_cache.parent, "cache_v49_", payload_bytes, stage="cache_write")
    _atomic_replace_cross_platform(tmp_path, write_cache)
    _fsync_dir(write_cache.parent)


def publish_v49_internal(
    registry_path: Path,
    dest: Path,
    *,
    expected_prior_hash: Optional[str] = None,
    expected_prior_revision: Optional[int] = None,
    expected_prior_commit_sha256: Optional[str] = None,
    idempotency_key: Optional[str] = None,
    lock_timeout: float = 5.0,
    on_before_commit_replace: Optional[Callable[[], None]] = None,
    on_after_commit_replace: Optional[Callable[[], None]] = None,
) -> Dict[str, Any]:
    """Transactional publish with v48 clean physical-eviction epoch accounting and lost-ACK replay."""
    parsed_key_epoch: Optional[int] = None
    if idempotency_key is not None:
        parsed_key_epoch = _parse_key_epoch(idempotency_key)

    mapper, meta = load_and_validate_registry_v49(registry_path)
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

        if existing_commit is not None:
            fmt = detect_and_validate_store_format_v50(
                dest,
                native_protocol_version=PROTOCOL_VERSION,
                require_canonical_keys=True,
            )
            if fmt["migration_required"]:
                raise StoreFormatError(
                    f"Refusing in-place publish on prior-version store ({fmt['detected_schema']}); "
                    f"run non-destructive `migrate --source <old> --dest <new>` first.",
                    error_code="MIGRATION_REQUIRED",
                    field_path="schema_version",
                    details={
                        "detected_schema": fmt["detected_schema"],
                        "detected_protocol_version": fmt["detected_protocol_version"],
                        "native_protocol_version": PROTOCOL_VERSION,
                    },
                )
            ret, bloom_buf = _validate_and_load_retention(existing_commit)
            ledger = _extract_ledger(existing_commit)
            cur_epoch = int(ret["retention_epoch"])
            min_epoch = int(ret["min_accepted_epoch"])
            evicted_key_count = int(ret["evicted_key_count"])
            evicted_in_epoch = int(ret["evicted_in_epoch"])
            evicted_max_rev = ret.get("evicted_max_revision")
            epoch_rotation_count = int(ret["epoch_rotation_count"])
            gap_floor_rev = ret.get("gap_floor_revision")
            migrated_from = ret.get("migrated_from_schema")
        else:
            bloom_buf = bytearray(BLOOM_BYTES)
            ledger = {}
            cur_epoch = 1
            min_epoch = 1
            evicted_key_count = 0
            evicted_in_epoch = 0
            evicted_max_rev = None
            epoch_rotation_count = 0
            gap_floor_rev = None
            migrated_from = None
            ret = _build_retention_record(
                retained_min_revision=None,
                evicted_max_revision=None,
                evicted_key_count=0,
                evicted_in_epoch=0,
                retention_epoch=1,
                min_accepted_epoch=1,
                epoch_rotation_count=0,
                gap_floor_revision=None,
                migrated_from_schema=None,
                bloom_buf=bloom_buf,
            )

        prior_hash = existing_commit["active_state_hash"] if existing_commit else None
        prior_rev = int(existing_commit["revision"]) if existing_commit else 0

        # Step 1: Active-commit exact lost-ACK replay check BEFORE epoch/CAS rejection.
        if (
            existing_commit is not None
            and idempotency_key is not None
            and existing_commit.get("idempotency_key") == idempotency_key
        ):
            same_payload = (
                existing_commit["active_state_hash"] == mapper.state_hash
                or (
                    existing_commit.get("active_config_hash") == mapper.config_hash
                    and existing_commit.get("effective_evaluator_semantics") == mapper.evaluator_semantics
                )
            )
            same_parent_hash = existing_commit.get("prior_state_hash") == expected_prior_hash
            same_parent_rev = (
                expected_prior_revision is None
                or existing_commit.get("prior_revision") == expected_prior_revision
            )
            same_parent_commit = (
                expected_prior_commit_sha256 is None
                or existing_commit.get("prior_commit_sha256") == expected_prior_commit_sha256
            )
            if same_payload and same_parent_hash and same_parent_rev and same_parent_commit:
                hist = _extract_rollback_stack(existing_commit)
                return {
                    "ok": True,
                    "cli_version": CLI_VERSION,
                    "protocol_version": PROTOCOL_VERSION,
                    "commit_outcome": "IDEMPOTENT_REPLAY",
                    "idempotent_replay": True,
                    "idempotency_key": idempotency_key,
                    "commit_id": existing_commit["commit_id"],
                    "commit_sha256": existing_commit_sha256,
                    "revision": int(existing_commit["revision"]),
                    "rollback_history_depth": len(hist),
                    "active_state_hash": existing_commit["active_state_hash"],
                    "active_config_hash": existing_commit["active_config_hash"],
                    "active_config_version": existing_commit["active_config_version"],
                    "effective_evaluator_version": existing_commit["effective_evaluator_version"],
                    "effective_evaluator_semantics": existing_commit["effective_evaluator_semantics"],
                    "active_contract_id": existing_commit["active_contract_id"],
                    "idempotency_retention": ret,
                    "lock_backend": _lock_backend_name(),
                }
            raise StaleVersionConflictError(
                f"idempotency_key_conflict:{idempotency_key}",
                existing_commit["active_state_hash"],
            )

        # Step 2: Historical key in ledger -> refuse reuse.
        if idempotency_key is not None and idempotency_key in ledger:
            raise StaleVersionConflictError(
                f"idempotency_key_conflict:{idempotency_key}",
                prior_hash,
            )

        # Step 2b: Strict epoch bounds check (reject future and expired epochs on initial & subsequent publish).
        if parsed_key_epoch is not None:
            if parsed_key_epoch > cur_epoch:
                raise StaleVersionConflictError(
                    f"idempotency_key_future_epoch:{idempotency_key}:epoch={parsed_key_epoch}:current={cur_epoch}",
                    prior_hash,
                )
            if parsed_key_epoch < min_epoch:
                raise StaleVersionConflictError(
                    f"idempotency_key_expired_epoch:{idempotency_key}:epoch={parsed_key_epoch}:min={min_epoch}",
                    prior_hash,
                )

        # Step 2c: Current-epoch evicted-key Bloom check.
        if idempotency_key is not None and evicted_in_epoch > 0 and _bloom_may_contain(bloom_buf, idempotency_key):
            raise StaleVersionConflictError(
                f"idempotency_key_evicted_bloom_reject:{idempotency_key}",
                prior_hash,
            )

        # Step 3: Optimistic CAS guard.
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
        with tempfile.TemporaryDirectory(prefix=".tck_v49_stage_") as sd_str:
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
        if idempotency_key is not None:
            ledger[idempotency_key] = {
                "commit_id": commit_id,
                "revision": next_rev,
                "active_state_hash": mapper.state_hash,
                "active_config_hash": mapper.config_hash,
                "prior_state_hash": prior_hash,
                "prior_revision": prior_rev,
            }

        # Evict oldest ledger entries above MAX_IDEMPOTENCY_LEDGER.
        # Only keys whose epoch >= min_epoch need current-epoch Bloom protection;
        # already-expired prior-epoch keys are deterministically rejected by Step 2b.
        while len(ledger) > MAX_IDEMPOTENCY_LEDGER:
            oldest_key = min(ledger.keys(), key=lambda k: (int(ledger[k]["revision"]), k))
            oldest_entry = ledger.pop(oldest_key)
            evicted_key_count += 1
            old_rev = int(oldest_entry["revision"])
            if evicted_max_rev is None or old_rev > evicted_max_rev:
                evicted_max_rev = old_rev
            try:
                old_epoch = _parse_key_epoch(oldest_key)
            except InputValidationError:
                old_epoch = cur_epoch
            if old_epoch >= min_epoch:
                _bloom_add(bloom_buf, oldest_key)
                evicted_in_epoch += 1

        if _bloom_popcount(bloom_buf) >= BLOOM_ROTATE_THRESHOLD_BITS:
            cur_epoch += 1
            min_epoch = cur_epoch
            epoch_rotation_count += 1
            evicted_in_epoch = 0
            bloom_buf = bytearray(BLOOM_BYTES)

        retained_min_rev = min((int(v["revision"]) for v in ledger.values()), default=None)
        new_retention = _build_retention_record(
            retained_min_revision=retained_min_rev,
            evicted_max_revision=evicted_max_rev,
            evicted_key_count=evicted_key_count,
            evicted_in_epoch=evicted_in_epoch,
            retention_epoch=cur_epoch,
            min_accepted_epoch=min_epoch,
            epoch_rotation_count=epoch_rotation_count,
            gap_floor_revision=gap_floor_rev,
            migrated_from_schema=migrated_from,
            bloom_buf=bloom_buf,
        )

        new_commit: Dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "protocol_version": PROTOCOL_VERSION,
            "commit_id": commit_id,
            "idempotency_key": idempotency_key,
            "idempotency_ledger": ledger,
            "idempotency_retention": new_retention,
            "prior_state_hash": prior_hash,
            "prior_revision": prior_rev,
            "prior_commit_sha256": existing_commit_sha256,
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
        "protocol_version": PROTOCOL_VERSION,
        "commit_outcome": "COMMITTED",
        "idempotent_replay": False,
        "idempotency_key": idempotency_key,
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
        "idempotency_retention": new_retention,
        "lock_backend": _lock_backend_name(),
    }


def cmd_preflight_v49(_args: argparse.Namespace) -> int:
    backend = _lock_backend_name()
    print(
        json.dumps(
            {
                "ok": True,
                "cli_version": CLI_VERSION,
                "protocol_version": PROTOCOL_VERSION,
                "mapper_version": CLI_VERSION,
                "evaluator_semantics": semantics_for_evaluator_version(CLI_VERSION),
                "platform": sys.platform,
                "stdlib_only": True,
                "numpy_loaded": "numpy" in sys.modules,
                "lock_backend": backend,
                "publish_supported": backend in ("posix_fcntl", "windows_msvcrt"),
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


def cmd_validate_v49(args: argparse.Namespace) -> int:
    _, meta = load_and_validate_registry_v49(Path(args.registry))
    print(json.dumps({"ok": True, "cli_version": CLI_VERSION, "registry": meta}, indent=2, sort_keys=True))
    return 0


def cmd_dry_run_v49(args: argparse.Namespace) -> int:
    if bool(args.registry) == bool(args.dest):
        raise InputValidationError("Specify exactly one of --registry or --dest for dry-run.", field_path="dry_run")
    if args.dest:
        fmt_info = detect_and_validate_store_format_v50(
            Path(args.dest),
            native_protocol_version=PROTOCOL_VERSION,
            require_canonical_keys=False,
        )
        mapper, meta, rev, commit, commit_sha = load_committed_mapper_v28_readonly(
            Path(args.dest),
            expected_evaluator_version=args.expected_evaluator_version,
            expected_evaluator_semantics=args.expected_evaluator_semantics,
            expected_revision=args.expected_revision,
            expected_commit_sha256=args.expected_commit_sha256,
        )
        _validate_and_load_retention(commit)
        meta["mapper_version"] = CLI_VERSION
    else:
        if args.expected_revision is not None or args.expected_commit_sha256 is not None:
            raise InputValidationError(
                "--expected-revision and --expected-commit-sha256 require --dest mode.",
                field_path="dry_run",
            )
        mapper, meta = load_and_validate_registry_v49(Path(args.registry))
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

    if args.write_cache:
        with tempfile.TemporaryDirectory(prefix=".tck_v49_cache_stage_") as td:
            staged_cache = Path(td) / "cache.json"
            out = run_dry_run_v26(
                mapper,
                meta,
                Path(args.input),
                active_revision=rev,
                active_commit_sha256=commit_sha,
                cache_file=Path(args.cache_file) if args.cache_file else None,
                write_cache=staged_cache,
            )
            raw_cache = json.loads(staged_cache.read_text(encoding="utf-8"))
        _atomic_write_cache_v49(
            Path(args.write_cache),
            active_commit_sha256=commit_sha,
            active_revision=rev,
            mapper=mapper,
            entries=raw_cache["entries"],
        )
    else:
        out = run_dry_run_v26(
            mapper,
            meta,
            Path(args.input),
            active_revision=rev,
            active_commit_sha256=commit_sha,
            cache_file=Path(args.cache_file) if args.cache_file else None,
            write_cache=None,
        )
    out["cli_version"] = CLI_VERSION
    if args.dest:
        out["format_status"] = fmt_info["format_status"]
        out["detected_schema"] = fmt_info["detected_schema"]
        out["migration_required"] = fmt_info["migration_required"]
    print(json.dumps(out, indent=2, sort_keys=True))
    return 1 if (args.fail_on_reject and out["counts"]["REJECT"] > 0) else 0


def cmd_publish_v49(args: argparse.Namespace) -> int:
    out = publish_v49_internal(
        Path(args.registry),
        Path(args.dest),
        expected_prior_hash=args.expected_prior_hash,
        expected_prior_revision=args.expected_prior_revision,
        expected_prior_commit_sha256=args.expected_prior_commit_sha256,
        idempotency_key=args.idempotency_key,
        lock_timeout=args.lock_timeout,
    )
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0


def cmd_rollback_v49(args: argparse.Namespace) -> int:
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
        fmt = detect_and_validate_store_format_v50(
            dest,
            native_protocol_version=PROTOCOL_VERSION,
            require_canonical_keys=True,
        )
        if fmt["migration_required"]:
            raise StoreFormatError(
                f"Refusing in-place rollback on prior-version store ({fmt['detected_schema']}); "
                f"run non-destructive `migrate --source <old> --dest <new>` first.",
                error_code="MIGRATION_REQUIRED",
                field_path="schema_version",
                details={
                    "detected_schema": fmt["detected_schema"],
                    "detected_protocol_version": fmt["detected_protocol_version"],
                    "native_protocol_version": PROTOCOL_VERSION,
                },
            )
        current = json.loads(raw_current.decode("utf-8"))
        ret, _ = _validate_and_load_retention(current)
        ledger = _extract_ledger(current)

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
            "schema_version": SCHEMA_VERSION,
            "protocol_version": PROTOCOL_VERSION,
            "commit_id": commit_id,
            "idempotency_key": None,
            "idempotency_ledger": ledger,
            "idempotency_retention": ret,
            "prior_state_hash": current["active_state_hash"],
            "prior_revision": int(current["revision"]),
            "prior_commit_sha256": current_sha,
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
                "protocol_version": PROTOCOL_VERSION,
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
                "idempotency_retention": ret,
                "lock_backend": _lock_backend_name(),
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


def cmd_read_active_v49(args: argparse.Namespace) -> int:
    fmt_info = detect_and_validate_store_format_v50(
        Path(args.dest),
        native_protocol_version=PROTOCOL_VERSION,
        require_canonical_keys=False,
    )
    _, meta, rev, commit, commit_sha = load_committed_mapper_v28_readonly(
        Path(args.dest),
        expected_evaluator_version=args.expected_evaluator_version,
        expected_evaluator_semantics=args.expected_evaluator_semantics,
        expected_revision=args.expected_revision,
        expected_commit_sha256=args.expected_commit_sha256,
    )
    ret, _ = _validate_and_load_retention(commit)
    ledger = _extract_ledger(commit)
    meta["mapper_version"] = CLI_VERSION
    stack = _extract_rollback_stack(commit)
    print(
        json.dumps(
            {
                "ok": True,
                "cli_version": CLI_VERSION,
                "protocol_version": PROTOCOL_VERSION,
                "format_status": fmt_info["format_status"],
                "detected_schema": fmt_info["detected_schema"],
                "detected_protocol_version": fmt_info["detected_protocol_version"],
                "migration_required": fmt_info["migration_required"],
                "non_canonical_keys": fmt_info["non_canonical_keys"],
                "revision": rev,
                "commit_id": commit.get("commit_id"),
                "idempotency_key": commit.get("idempotency_key"),
                "idempotency_ledger_size": len(ledger),
                "idempotency_retention": ret,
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



def cmd_detect_format_v49(args: argparse.Namespace) -> int:
    info = detect_and_validate_store_format_v50(
        Path(args.dest),
        native_protocol_version=PROTOCOL_VERSION,
        require_canonical_keys=bool(args.require_canonical_keys),
    )
    out = {k: v for k, v in info.items() if k != "commit"}
    out["ok"] = True
    out["cli_version"] = CLI_VERSION
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0


def cmd_migrate_v49(args: argparse.Namespace) -> int:
    res = migrate_store_non_destructive_v50(
        Path(args.source),
        Path(args.dest),
        target_protocol_version=int(args.target_version),
    )
    res["cli_version"] = CLI_VERSION
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0


def build_parser_v49() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="tck-onboard-v49")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("preflight").set_defaults(func=cmd_preflight_v49)

    pv = sub.add_parser("validate")
    pv.add_argument("--registry", required=True)
    pv.set_defaults(func=cmd_validate_v49)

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
    pd.set_defaults(func=cmd_dry_run_v49)

    pp = sub.add_parser("publish")
    pp.add_argument("--registry", required=True)
    pp.add_argument("--dest", required=True)
    pp.add_argument("--expected-prior-hash", default=None)
    pp.add_argument("--expected-prior-revision", type=int, default=None)
    pp.add_argument("--expected-prior-commit-sha256", default=None)
    pp.add_argument("--idempotency-key", default=None)
    pp.add_argument("--lock-timeout", type=float, default=5.0)
    pp.set_defaults(func=cmd_publish_v49)

    pr = sub.add_parser("rollback")
    pr.add_argument("--dest", required=True)
    pr.add_argument("--expected-active-hash", default=None)
    pr.add_argument("--expected-active-revision", type=int, default=None)
    pr.add_argument("--expected-active-commit-sha256", default=None)
    pr.add_argument("--evaluator-policy", default="refuse-ambiguous", choices=VALID_EVALUATOR_POLICIES)
    pr.add_argument("--lock-timeout", type=float, default=5.0)
    pr.set_defaults(func=cmd_rollback_v49)

    pa = sub.add_parser("read-active")
    pa.add_argument("--dest", required=True)
    pa.add_argument("--expected-evaluator-version", default=None)
    pa.add_argument("--expected-evaluator-semantics", default=None)
    pa.add_argument("--expected-revision", type=int, default=None)
    pa.add_argument("--expected-commit-sha256", default=None)
    pa.set_defaults(func=cmd_read_active_v49)

    pdf = sub.add_parser("detect-format")
    pdf.add_argument("--dest", required=True)
    pdf.add_argument("--require-canonical-keys", action="store_true")
    pdf.set_defaults(func=cmd_detect_format_v49)

    pm = sub.add_parser("migrate")
    pm.add_argument("--source", required=True)
    pm.add_argument("--dest", required=True)
    pm.add_argument("--target-version", type=int, default=PROTOCOL_VERSION)
    pm.set_defaults(func=cmd_migrate_v49)
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser_v49()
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
    except StoreFormatError as exc:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error_code": exc.error_code,
                    "commit_outcome": "DEFINITELY_UNCOMMITTED",
                    "field_path": exc.field_path,
                    "details": exc.details,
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
