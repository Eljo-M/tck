"""Public Onboarding CLI v58: Durable Reviewed-Correction Publication, Replay & Audit (100% stdlib).

Extends `cli_onboard_v55` without modifying any prior baseline file (`cli_onboard_v49.py`,
`cli_onboard_v55.py`, `semantic_contract_v52/v53/v54.py`, `policy_conflict_audit_v56.py`).

Fixes the v57 discrepancy at source:
- In v57 (`policy_conflict_audit_v56.apply_reviewed_correction_v56`), reviewed corrections
  were in-memory only: they did not persist durable immutable receipts, did not bind
  `active_config_hash` scope, did not participate in idempotent lost-ACK replay, and could
  not be explained or replayed after process restart or rollback.
- In v58:
  1. `publish-reviewed-correction` persists an immutable `revisions/correction_rev_*.json`
     receipt atomically alongside `current_commit.json`, keeping all original
     `revisions/rev_*.json` and prior `revisions/correction_rev_*.json` receipts intact.
  2. Policy refusal for unsupported old revisions: refuses reviewed-correction publication
     on any store whose active evaluator is not strict `54.0.0` (`strict_unicode_control_v54`).
  3. Stale-review guards: rejects any review whose original header/spec digest, store
     `active_config_hash` scope, or `effective_evaluator_version`/`semantics` does not match
     the live store and input batch.
  4. Strict 1-to-1 prediction cardinality pre-check BEFORE staging any file: one missing
     prediction yields zero publication (on-disk revision and `current_commit.json` untouched).
  5. Idempotent lost-ACK replay & changed-body conflict rejection on `publish-reviewed-correction`.
  6. `explain-active` explains which correction was reviewed (with before/after provenance and
     explicit NBSP conflict explanation) directly from disk after a fresh process restart.
  7. `rollback` restores the prior revision (including its `active_reviewed_correction` state)
     while keeping all original immutable receipts intact on disk.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from tck_v0.cli_onboard_v17 import (
    MAX_ERROR_CHARS,
    InputValidationError,
    LockTimeoutError,
    StaleVersionConflictError,
    load_and_validate_input_batch,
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
from tck_v0.cli_onboard_v26 import EvaluatorVersionMismatchError
from tck_v0.cli_onboard_v28 import load_committed_mapper_v28_readonly
from tck_v0.cli_onboard_v37 import (
    MAX_ROLLBACK_HISTORY,
    _commit_pointer_entry,
    _extract_rollback_stack,
)
from tck_v0.cli_onboard_v49 import (
    BLOOM_BYTES,
    BLOOM_ROTATE_THRESHOLD_BITS,
    MAX_IDEMPOTENCY_LEDGER,
    PROTOCOL_VERSION,
    SCHEMA_VERSION,
    _bloom_add,
    _bloom_may_contain,
    _bloom_popcount,
    _build_retention_record,
    _canonical_contract_id,
    _extract_ledger,
    _parse_key_epoch,
    _validate_and_load_retention,
    cmd_detect_format_v49,
    cmd_migrate_v49,
    load_and_validate_registry_v49,
)
from tck_v0.committed_history_v61 import (
    append_committed_history_entry_v61,
    read_and_verify_committed_history_v61,
    sync_committed_history_for_existing_v61,
)
from tck_v0.recover_history_v64 import (
    HistoryRecoveryRefusedError,
    recover_history_to_fresh_copy_v64,
)
from tck_v0.cli_onboard_v55 import (
    DEFAULT_EVALUATOR_VERSION,
    cmd_dry_run_v55,
    cmd_publish_v55,
    cmd_validate_v55,
    verify_advertised_evaluator_claim_v55,
)
from tck_v0.policy_conflict_audit_v56 import (
    REQUIRED_EVALUATOR_VERSION_V56,
    PolicyCorrectionError,
    compute_comparison_keys_v56,
    spec_sha256_v56,
)
from tck_v0.semantic_contract_v4 import UnlabeledFieldSpec
from tck_v0.semantic_contract_v17 import ContractValidationError
from tck_v0.semantic_contract_v54 import find_invalid_unicode_codepoints_v54
from tck_v0.static_mapper_v25 import (
    EVALUATOR_SEMANTICS_BY_VERSION,
    SafeStaticMapperV25,
    semantics_for_evaluator_version,
)
from tck_v0.store_format_v50 import (
    StoreFormatError,
    detect_and_validate_store_format_v50,
)

CLI_VERSION_V58 = "58.0.0"
POLICY_VERSION_V58 = "58.0.0"
REQUIRED_EVALUATOR_VERSION_V58 = REQUIRED_EVALUATOR_VERSION_V56  # "54.0.0"
REQUIRED_EVALUATOR_SEMANTICS_V58 = semantics_for_evaluator_version(REQUIRED_EVALUATOR_VERSION_V58)

OP_KIND_PUBLISH_REGISTRY = "publish_registry"
OP_KIND_PUBLISH_REVIEWED_CORRECTION = "publish_reviewed_correction"
OP_KIND_ROLLBACK = "rollback"


def _infer_operation_kind_v62(commit: Dict[str, Any]) -> str:
    op = commit.get("operation_kind")
    if isinstance(op, str) and op:
        return op
    if commit.get("rolled_back_from_revision") is not None:
        return OP_KIND_ROLLBACK
    if isinstance(commit.get("active_reviewed_correction"), dict):
        return OP_KIND_PUBLISH_REVIEWED_CORRECTION
    return OP_KIND_PUBLISH_REGISTRY

NBSP_CONFLICT_EXPLANATION_V58: Dict[str, Any] = {
    "codepoint": "U+00A0",
    "codepoint_name": "NO-BREAK SPACE",
    "unicode_category": "Zs",
    "v54_rejection_reason": "invalid_unicode_space_separator:source_key",
    "conflicting_decision_equivalent_key": (
        '{"canonical_schema_identity":"pressure_kpa",'
        '"invalid_codepoint_classes":["invalid_unicode_space_separator:source_key"],'
        '"nullable":false,"range_class":"positive_numeric",'
        '"schema_version":"v2","unit":"kPa","value_type":"float"}'
    ),
    "lenient_v52_row_ref": "v52_dev:dev_benign_unicode[2] (expected MAPPED/pressure_kpa under NFKC 52.0.0)",
    "strict_v54_row_ref": "v54_strict_probes:sibling_dup_nbsp[1] (expected REJECT under strict 54.0.0)",
    "resolution_policy": (
        "No family-based policy branching or v54 guard bypass. Strict 54.0.0 rejects U+00A0 in raw headers; "
        "an explicit reviewed source-header correction replaces U+00A0 with ASCII '_' in a durable immutable receipt "
        "bound to original spec SHA-256, active_config_hash scope, and evaluator 54.0.0."
    ),
}


@dataclass(frozen=True)
class ReviewedCorrectionProposalV58:
    """Scope- and evaluator-bound reviewed header correction proposal for durable v58 publication."""

    policy_version: str
    reviewer_id: str
    audit_ticket: str
    rationale: str
    target_index: int
    original_source_key: str
    original_spec_sha256: str
    corrected_source_key: str
    expected_scope_config_hash: str
    expected_evaluator_version: str
    expected_evaluator_semantics: str


QUARANTINE_DIRNAME_V60 = ".quarantine_uncommitted"


def _quarantine_uncommitted_staging_v60(dest: Path, existing_commit: Dict[str, Any]) -> List[str]:
    """Non-destructively quarantine uncommitted .tmp files and unreferenced correction receipts under lock."""
    referenced = set()
    active_corr = existing_commit.get("active_reviewed_correction")
    if isinstance(active_corr, dict) and active_corr.get("receipt_file"):
        referenced.add(str(active_corr["receipt_file"]))
    for entry in existing_commit.get("rollback_history") or []:
        if isinstance(entry, dict):
            hc = entry.get("active_reviewed_correction")
            if isinstance(hc, dict) and hc.get("receipt_file"):
                referenced.add(str(hc["receipt_file"]))
    for l_entry in (existing_commit.get("idempotency_ledger") or {}).values():
        if isinstance(l_entry, dict) and l_entry.get("receipt_file"):
            referenced.add(str(l_entry["receipt_file"]))
    j_state = read_and_verify_committed_history_v61(dest)
    if not j_state["ok"]:
        raise StoreFormatError(
            f"Corrupted committed_history.jsonl: {j_state['errors']}",
            error_code="INCONSISTENT_STORE",
            field_path="committed_history.jsonl",
        )
    referenced.update(j_state["referenced_receipts"].keys())

    moved: List[str] = []
    qdir = dest / QUARANTINE_DIRNAME_V60
    rev_dir = dest / REVISIONS_DIRNAME
    candidates: List[Tuple[Path, str]] = []
    for p in sorted(dest.iterdir(), key=lambda x: x.name):
        if p.is_file() and p.name.endswith(".tmp"):
            candidates.append((p, p.name))
    if rev_dir.exists() and rev_dir.is_dir():
        for p in sorted(rev_dir.iterdir(), key=lambda x: x.name):
            if not p.is_file():
                continue
            rel = f"{REVISIONS_DIRNAME}/{p.name}"
            if p.name.endswith(".tmp") or (
                p.name.startswith("correction_rev_") and p.name.endswith(".json") and rel not in referenced
            ):
                candidates.append((p, f"revisions__{p.name}"))
    if candidates:
        qdir.mkdir(parents=True, exist_ok=True)
        for src_p, qname in candidates:
            dst_p = qdir / f"{uuid.uuid4().hex[:8]}_{qname}"
            _atomic_replace_cross_platform(src_p, dst_p)
            moved.append(src_p.relative_to(dest).as_posix())
        _fsync_dir(qdir)
        _fsync_dir(dest)
        if rev_dir.exists():
            _fsync_dir(rev_dir)
    return moved


def _commit_pointer_entry_v58(commit: Dict[str, Any], commit_sha256: str) -> Dict[str, Any]:
    entry = _commit_pointer_entry(commit, commit_sha256)
    entry["active_reviewed_correction"] = commit.get("active_reviewed_correction")
    entry["operation_kind"] = _infer_operation_kind_v62(commit)
    entry["request_fingerprint_sha256"] = commit.get("request_fingerprint_sha256")
    return entry


def _registry_publish_fingerprint_v62(mapper: SafeStaticMapperV25) -> str:
    return _canonical_json_sha256(
        {
            "operation_kind": OP_KIND_PUBLISH_REGISTRY,
            "active_state_hash": mapper.state_hash,
            "active_config_hash": mapper.config_hash,
            "effective_evaluator_version": mapper.evaluator_version,
            "effective_evaluator_semantics": mapper.evaluator_semantics,
        }
    )


def _canonical_json_sha256(obj: Dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _load_review_proposal_v58(path: Path) -> ReviewedCorrectionProposalV58:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise PolicyCorrectionError(
            "Review proposal JSON root must be an object.",
            error_code="INVALID_REVIEW_PAYLOAD",
            field_path="review",
        )
    required_fields = (
        "policy_version",
        "reviewer_id",
        "audit_ticket",
        "rationale",
        "target_index",
        "original_source_key",
        "original_spec_sha256",
        "corrected_source_key",
        "expected_scope_config_hash",
        "expected_evaluator_version",
        "expected_evaluator_semantics",
    )
    for k in required_fields:
        if k not in raw:
            raise PolicyCorrectionError(
                f"Missing required field {k!r} in reviewed correction proposal.",
                error_code="MISSING_AUDIT_METADATA",
                field_path=k,
            )
    if not isinstance(raw["target_index"], int) or isinstance(raw["target_index"], bool):
        raise PolicyCorrectionError(
            "target_index must be an integer.",
            error_code="INVALID_TARGET_INDEX",
            field_path="target_index",
        )
    return ReviewedCorrectionProposalV58(
        policy_version=str(raw["policy_version"]),
        reviewer_id=str(raw["reviewer_id"]),
        audit_ticket=str(raw["audit_ticket"]),
        rationale=str(raw["rationale"]),
        target_index=int(raw["target_index"]),
        original_source_key=str(raw["original_source_key"]),
        original_spec_sha256=str(raw["original_spec_sha256"]),
        corrected_source_key=str(raw["corrected_source_key"]),
        expected_scope_config_hash=str(raw["expected_scope_config_hash"]),
        expected_evaluator_version=str(raw["expected_evaluator_version"]),
        expected_evaluator_semantics=str(raw["expected_evaluator_semantics"]),
    )


def _correction_payload_digest_v58(
    proposal: ReviewedCorrectionProposalV58,
    specs: Sequence[UnlabeledFieldSpec],
) -> str:
    payload = {
        "proposal": asdict(proposal),
        "input_specs_sha256": [spec_sha256_v56(s) for s in specs],
    }
    return _canonical_json_sha256(payload)


def publish_reviewed_correction_v58_internal(
    dest: Path,
    input_path: Path,
    proposal: ReviewedCorrectionProposalV58,
    *,
    expected_prior_hash: Optional[str] = None,
    expected_prior_revision: Optional[int] = None,
    expected_prior_commit_sha256: Optional[str] = None,
    idempotency_key: Optional[str] = None,
    lock_timeout: float = 5.0,
    mapper_factory: Optional[Callable[[SafeStaticMapperV25], Any]] = None,
) -> Dict[str, Any]:
    """Durably publish an audited reviewed header correction into a strict v54 store."""
    # 1. Static proposal validation before taking lock or writing any bytes.
    if proposal.policy_version != POLICY_VERSION_V58:
        raise PolicyCorrectionError(
            f"Unsupported policy_version {proposal.policy_version!r}; expected {POLICY_VERSION_V58!r}.",
            error_code="WRONG_POLICY_VERSION",
            field_path="policy_version",
        )
    for attr in ("reviewer_id", "audit_ticket", "rationale"):
        val = getattr(proposal, attr)
        if not isinstance(val, str) or not val.strip():
            raise PolicyCorrectionError(
                f"Missing required audit metadata: {attr}.",
                error_code="MISSING_AUDIT_METADATA",
                field_path=attr,
            )

    parsed_key_epoch: Optional[int] = None
    if idempotency_key is not None:
        parsed_key_epoch = _parse_key_epoch(idempotency_key)

    _, specs = load_and_validate_input_batch(input_path)
    if not (0 <= proposal.target_index < len(specs)):
        raise PolicyCorrectionError(
            f"target_index {proposal.target_index} out of range for batch size {len(specs)}.",
            error_code="INVALID_TARGET_INDEX",
            field_path="target_index",
        )

    orig_spec = specs[proposal.target_index]
    actual_orig_sha = spec_sha256_v56(orig_spec)
    if proposal.original_source_key != orig_spec.source_key or proposal.original_spec_sha256 != actual_orig_sha:
        raise PolicyCorrectionError(
            f"Stale review: proposal targets {proposal.original_source_key!r} ({proposal.original_spec_sha256[:12]}), "
            f"but live batch[{proposal.target_index}] is {orig_spec.source_key!r} ({actual_orig_sha[:12]}).",
            error_code="STALE_REVIEW_HEADER_MISMATCH",
            field_path="original_source_key",
        )

    # Replacement header MUST pass strict v54 Unicode guard (no bypass).
    new_unicode_errs = find_invalid_unicode_codepoints_v54(
        proposal.corrected_source_key, field_label="corrected_source_key"
    )
    if new_unicode_errs:
        raise PolicyCorrectionError(
            f"Corrected header fails strict v54 Unicode guard: {list(new_unicode_errs)}",
            error_code="CORRECTION_BYPASS_REFUSED",
            field_path="corrected_source_key",
        )

    payload_sha256 = _correction_payload_digest_v58(proposal, specs)

    with _exclusive_local_lock_v21(dest, timeout_s=lock_timeout):
        commit_path = dest / COMMIT_FILENAME
        if not commit_path.exists():
            raise InputValidationError(
                "No committed store exists at --dest; publish a strict 54.0.0 baseline first.",
                field_path="dest",
            )
        raw_existing = commit_path.read_bytes()
        existing_commit_sha256 = hashlib.sha256(raw_existing).hexdigest()
        fmt = detect_and_validate_store_format_v50(
            dest,
            native_protocol_version=PROTOCOL_VERSION,
            require_canonical_keys=True,
        )
        if fmt["migration_required"]:
            raise StoreFormatError(
                f"Refusing in-place reviewed correction on prior-version store ({fmt['detected_schema']}); "
                f"migrate non-destructively first.",
                error_code="MIGRATION_REQUIRED",
                field_path="schema_version",
                details={"detected_schema": fmt["detected_schema"]},
            )
        existing_commit = json.loads(raw_existing.decode("utf-8"))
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

        prior_hash = existing_commit["active_state_hash"]
        prior_rev = int(existing_commit["revision"])

        # Step 1: Exact lost-ACK idempotent replay check (before CAS; enforces operation_kind + canonical semantics).
        if idempotency_key is not None and existing_commit.get("idempotency_key") == idempotency_key:
            active_corr = existing_commit.get("active_reviewed_correction")
            existing_op_kind = _infer_operation_kind_v62(existing_commit)
            existing_fp = existing_commit.get("request_fingerprint_sha256")
            same_payload = (
                existing_op_kind == OP_KIND_PUBLISH_REVIEWED_CORRECTION
                and isinstance(active_corr, dict)
                and active_corr.get("correction_payload_sha256") == payload_sha256
                and (existing_fp is None or existing_fp == payload_sha256)
                and existing_commit.get("effective_evaluator_version") == proposal.expected_evaluator_version
                and existing_commit.get("effective_evaluator_semantics") == proposal.expected_evaluator_semantics
                and existing_commit.get("active_config_hash") == proposal.expected_scope_config_hash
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
                    "cli_version": CLI_VERSION_V58,
                    "policy_version": POLICY_VERSION_V58,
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
                    "effective_evaluator_version": existing_commit["effective_evaluator_version"],
                    "effective_evaluator_semantics": existing_commit["effective_evaluator_semantics"],
                    "active_reviewed_correction": active_corr,
                    "lock_backend": _lock_backend_name(),
                }
            raise StaleVersionConflictError(
                f"idempotency_key_conflict:{idempotency_key}",
                existing_commit["active_state_hash"],
            )

        # Read-only journal check before all policy/stale/CAS guards (zero disk mutation on refusal).
        journal_state = read_and_verify_committed_history_v61(dest)
        if not journal_state["ok"]:
            raise StoreFormatError(
                f"Corrupted committed_history.jsonl: {journal_state['errors']}",
                error_code="INCONSISTENT_STORE",
                field_path="committed_history.jsonl",
            )

        # Step 2: Historical key reuse (bounded ledger + unbounded chronological journal) / epoch / Bloom checks.
        if idempotency_key is not None and (
            idempotency_key in ledger or idempotency_key in journal_state["committed_idempotency_keys"]
        ):
            raise StaleVersionConflictError(f"idempotency_key_conflict:{idempotency_key}", prior_hash)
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
        if idempotency_key is not None and evicted_in_epoch > 0 and _bloom_may_contain(bloom_buf, idempotency_key):
            raise StaleVersionConflictError(
                f"idempotency_key_evicted_bloom_reject:{idempotency_key}",
                prior_hash,
            )

        # Step 3: Load & verify active committed mapper, then enforce policy & stale-review guards.
        active_mapper = _load_snapshot_bytes_readonly(
            dest,
            existing_commit["active_state_file"],
            existing_commit["active_state_file_sha256"],
            existing_commit["active_state_hash"],
            override_evaluator_version=existing_commit.get("effective_evaluator_version"),
        )
        verify_advertised_evaluator_claim_v55(existing_commit, active_mapper)

        # Policy refusal for unsupported old revisions (must be strict 54.0.0).
        if (
            active_mapper.evaluator_version != REQUIRED_EVALUATOR_VERSION_V58
            or active_mapper.evaluator_semantics != REQUIRED_EVALUATOR_SEMANTICS_V58
        ):
            raise PolicyCorrectionError(
                f"Policy refusal: reviewed-correction publication requires active evaluator "
                f"{REQUIRED_EVALUATOR_VERSION_V58} ({REQUIRED_EVALUATOR_SEMANTICS_V58}); "
                f"store is on unsupported older evaluator {active_mapper.evaluator_version} "
                f"({active_mapper.evaluator_semantics}). Opt into 54.0.0 first.",
                error_code="UNSUPPORTED_EVALUATOR_FOR_REVIEWED_CORRECTION",
                field_path="effective_evaluator_version",
            )

        # Stale review evaluator check.
        if (
            proposal.expected_evaluator_version != active_mapper.evaluator_version
            or proposal.expected_evaluator_semantics != active_mapper.evaluator_semantics
        ):
            raise PolicyCorrectionError(
                f"Stale review evaluator mismatch: proposal expects "
                f"{proposal.expected_evaluator_version} ({proposal.expected_evaluator_semantics}), "
                f"active store uses {active_mapper.evaluator_version} ({active_mapper.evaluator_semantics}).",
                error_code="STALE_REVIEW_EVALUATOR_MISMATCH",
                field_path="expected_evaluator_version",
            )

        # Stale review scope check (active_config_hash).
        if proposal.expected_scope_config_hash != existing_commit["active_config_hash"]:
            raise PolicyCorrectionError(
                f"Stale review scope mismatch: proposal expects config_hash={proposal.expected_scope_config_hash[:12]}, "
                f"active store config_hash={existing_commit['active_config_hash'][:12]}.",
                error_code="STALE_REVIEW_SCOPE_MISMATCH",
                field_path="expected_scope_config_hash",
            )

        # Step 4: Optimistic CAS guards (exact revision required because active_state_hash is invariant across corrections).
        if not expected_prior_hash:
            raise StaleVersionConflictError(None, prior_hash)
        if expected_prior_revision is None:
            raise InputValidationError(
                "expected_prior_revision is required for publish-reviewed-correction because active_state_hash is invariant across reviewed corrections.",
                field_path="expected_prior_revision",
            )
        if expected_prior_hash != prior_hash:
            raise StaleVersionConflictError(expected_prior_hash, prior_hash)
        if expected_prior_revision != prior_rev:
            raise StaleVersionConflictError(f"revision={expected_prior_revision}", f"revision={prior_rev}")
        if expected_prior_commit_sha256 is not None and expected_prior_commit_sha256 != existing_commit_sha256:
            raise StaleVersionConflictError(
                f"commit_sha256={expected_prior_commit_sha256}",
                f"commit_sha256={existing_commit_sha256}",
            )

        # Step 5: Execute before/after mapping and enforce strict 1-to-1 cardinality BEFORE staging any file.
        eval_mapper = mapper_factory(active_mapper) if mapper_factory is not None else active_mapper
        before_results = eval_mapper.map_batch(specs)
        if len(before_results) != len(specs):
            raise InputValidationError(
                f"INCOMPLETE_PREDICTION_COUNT: before-batch emitted {len(before_results)} predictions "
                f"for {len(specs)} input fields; refusing publication.",
                field_path="predictions",
            )

        corrected_spec = UnlabeledFieldSpec(
            source_key=proposal.corrected_source_key,
            value_type=orig_spec.value_type,
            unit=orig_spec.unit,
            nullable=orig_spec.nullable,
            schema_version=orig_spec.schema_version,
            sample_value_pattern=orig_spec.sample_value_pattern,
        )
        after_specs = list(specs)
        after_specs[proposal.target_index] = corrected_spec
        after_results = eval_mapper.map_batch(after_specs)
        if len(after_results) != len(specs):
            raise InputValidationError(
                f"INCOMPLETE_PREDICTION_COUNT: after-batch emitted {len(after_results)} predictions "
                f"for {len(specs)} input fields; refusing publication.",
                field_path="predictions",
            )

        before_res = before_results[proposal.target_index]
        after_res = after_results[proposal.target_index]

        # Heal/sync immutable chronological journal up to existing_commit, then quarantine any uncommitted staging
        sync_committed_history_for_existing_v61(dest, existing_commit, existing_commit_sha256)
        _quarantine_uncommitted_staging_v60(dest, existing_commit)

        # Build immutable correction receipt
        next_rev = prior_rev + 1
        nbsp_present = "\u00a0" in orig_spec.source_key
        orig_keys = compute_comparison_keys_v56(orig_spec)
        receipt: Dict[str, Any] = {
            "receipt_schema_version": "tck_reviewed_correction_receipt_v58",
            "policy_version": POLICY_VERSION_V58,
            "published_revision": next_rev,
            "prior_revision": prior_rev,
            "correction_payload_sha256": payload_sha256,
            "review_scope": {
                "active_state_hash": existing_commit["active_state_hash"],
                "active_config_hash": existing_commit["active_config_hash"],
                "active_config_version": existing_commit["active_config_version"],
                "effective_evaluator_version": active_mapper.evaluator_version,
                "effective_evaluator_semantics": active_mapper.evaluator_semantics,
            },
            "batch_cardinality": {
                "input_count": len(specs),
                "before_count": len(before_results),
                "after_count": len(after_results),
                "target_index": proposal.target_index,
            },
            "provenance": {
                "reviewer_id": proposal.reviewer_id.strip(),
                "audit_ticket": proposal.audit_ticket.strip(),
                "rationale": proposal.rationale.strip(),
                "original_source_key": orig_spec.source_key,
                "original_source_key_repr": repr(orig_spec.source_key),
                "original_spec_sha256": actual_orig_sha,
                "original_decision_equivalent_key_id": orig_keys["decision_equivalent_key_id"],
                "corrected_source_key": corrected_spec.source_key,
                "corrected_source_key_repr": repr(corrected_spec.source_key),
                "corrected_spec_sha256": spec_sha256_v56(corrected_spec),
            },
            "before": {
                "status": before_res.status,
                "target": before_res.target,
                "reasons": list(before_res.reasons),
            },
            "after": {
                "status": after_res.status,
                "target": after_res.target,
                "reasons": list(after_res.reasons),
            },
            "after_batch_results": [
                {"status": r.status, "target": r.target, "reasons": list(r.reasons)}
                for r in after_results
            ],
            "nbsp_conflict_explanation": NBSP_CONFLICT_EXPLANATION_V58 if nbsp_present else None,
        }

        receipt_bytes = json.dumps(receipt, indent=2, sort_keys=True).encode("utf-8")
        receipt_sha256 = hashlib.sha256(receipt_bytes).hexdigest()
        rev_dir = dest / REVISIONS_DIRNAME
        receipt_rel = f"{REVISIONS_DIRNAME}/correction_rev_{next_rev:04d}_{receipt_sha256[:12]}.json"
        receipt_final = dest / receipt_rel
        receipt_tmp = _write_all_fsync_temp(
            rev_dir,
            f"correction_rev_{next_rev:04d}",
            receipt_bytes,
            stage="correction_receipt",
        )
        _atomic_replace_cross_platform(receipt_tmp, receipt_final)
        _fsync_dir(rev_dir)

        _maybe_inject_fault_v20(
            "after_stage_before_replace",
            after_replace=False,
            attempted_state_hash=existing_commit["active_state_hash"],
            dest=dest,
        )

        rollback_history = _extract_rollback_stack(existing_commit)
        rollback_history.append(_commit_pointer_entry_v58(existing_commit, existing_commit_sha256))
        if len(rollback_history) > MAX_ROLLBACK_HISTORY:
            rollback_history = rollback_history[-MAX_ROLLBACK_HISTORY:]

        active_corr_summary: Dict[str, Any] = {
            "policy_version": POLICY_VERSION_V58,
            "receipt_file": receipt_rel,
            "receipt_sha256": receipt_sha256,
            "correction_payload_sha256": payload_sha256,
            "reviewer_id": proposal.reviewer_id.strip(),
            "audit_ticket": proposal.audit_ticket.strip(),
            "original_source_key_repr": repr(orig_spec.source_key),
            "corrected_source_key_repr": repr(corrected_spec.source_key),
            "before_status": before_res.status,
            "after_status": after_res.status,
            "after_target": after_res.target,
        }

        commit_id = uuid.uuid4().hex
        if idempotency_key is not None:
            ledger[idempotency_key] = {
                "commit_id": commit_id,
                "revision": next_rev,
                "operation_kind": OP_KIND_PUBLISH_REVIEWED_CORRECTION,
                "request_fingerprint_sha256": payload_sha256,
                "active_state_hash": existing_commit["active_state_hash"],
                "active_config_hash": existing_commit["active_config_hash"],
                "effective_evaluator_version": active_mapper.evaluator_version,
                "effective_evaluator_semantics": active_mapper.evaluator_semantics,
                "correction_payload_sha256": payload_sha256,
                "receipt_file": receipt_rel,
                "receipt_sha256": receipt_sha256,
                "prior_state_hash": prior_hash,
                "prior_revision": prior_rev,
            }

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
            "operation_kind": OP_KIND_PUBLISH_REVIEWED_CORRECTION,
            "request_fingerprint_sha256": payload_sha256,
            "commit_id": commit_id,
            "idempotency_key": idempotency_key,
            "idempotency_ledger": ledger,
            "idempotency_retention": new_retention,
            "prior_state_hash": prior_hash,
            "prior_revision": prior_rev,
            "prior_commit_sha256": existing_commit_sha256,
            "revision": next_rev,
            "active_state_hash": existing_commit["active_state_hash"],
            "active_config_hash": existing_commit["active_config_hash"],
            "active_config_version": existing_commit["active_config_version"],
            "active_persisted_code_version": existing_commit["active_persisted_code_version"],
            "effective_evaluator_version": active_mapper.evaluator_version,
            "effective_evaluator_semantics": active_mapper.evaluator_semantics,
            "active_contract_id": existing_commit["active_contract_id"],
            "active_state_file": existing_commit["active_state_file"],
            "active_state_file_sha256": existing_commit["active_state_file_sha256"],
            "active_reviewed_correction": active_corr_summary,
            "previous_commit": rollback_history[-1] if rollback_history else None,
            "rollback_history": rollback_history,
        }
        commit_bytes = json.dumps(new_commit, indent=2, sort_keys=True).encode("utf-8")
        commit_sha256 = hashlib.sha256(commit_bytes).hexdigest()
        commit_tmp = _write_all_fsync_temp(dest, "commit", commit_bytes, stage="commit_pointer")
        _atomic_replace_cross_platform(commit_tmp, commit_path)
        _fsync_dir(dest)
        append_committed_history_entry_v61(
            dest,
            new_commit,
            commit_sha256,
            event_type="publish_reviewed_correction",
        )

        _maybe_inject_fault_v20(
            "after_replace",
            after_replace=True,
            attempted_state_hash=existing_commit["active_state_hash"],
            dest=dest,
        )

    return {
        "ok": True,
        "cli_version": CLI_VERSION_V58,
        "policy_version": POLICY_VERSION_V58,
        "protocol_version": PROTOCOL_VERSION,
        "commit_outcome": "COMMITTED",
        "idempotent_replay": False,
        "idempotency_key": idempotency_key,
        "commit_id": commit_id,
        "commit_sha256": commit_sha256,
        "revision": next_rev,
        "rollback_history_depth": len(rollback_history),
        "active_state_hash": existing_commit["active_state_hash"],
        "active_config_hash": existing_commit["active_config_hash"],
        "effective_evaluator_version": active_mapper.evaluator_version,
        "effective_evaluator_semantics": active_mapper.evaluator_semantics,
        "active_reviewed_correction": active_corr_summary,
        "lock_backend": _lock_backend_name(),
    }



def publish_v62_internal(
    registry_path: Path,
    dest: Path,
    *,
    evaluator_version: str = DEFAULT_EVALUATOR_VERSION,
    expected_prior_hash: Optional[str] = None,
    expected_prior_revision: Optional[int] = None,
    expected_prior_commit_sha256: Optional[str] = None,
    idempotency_key: Optional[str] = None,
    lock_timeout: float = 5.0,
    on_before_commit_replace: Optional[Callable[[], None]] = None,
    on_after_commit_replace: Optional[Callable[[], None]] = None,
) -> Dict[str, Any]:
    """Transactional registry publish v62: cross-kind idempotency identity, rollback-safe correction history & journal sync."""
    semantics_for_evaluator_version(evaluator_version)
    parsed_key_epoch: Optional[int] = None
    if idempotency_key is not None:
        parsed_key_epoch = _parse_key_epoch(idempotency_key)

    mapper, _meta = load_and_validate_registry_v49(registry_path, evaluator_version=evaluator_version)
    req_fp = _registry_publish_fingerprint_v62(mapper)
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

        # Step 1: Exact lost-ACK replay check (enforces operation_kind == publish_registry + canonical fingerprint).
        if (
            existing_commit is not None
            and idempotency_key is not None
            and existing_commit.get("idempotency_key") == idempotency_key
        ):
            existing_op_kind = _infer_operation_kind_v62(existing_commit)
            existing_fp = existing_commit.get("request_fingerprint_sha256")
            same_op_kind = (
                existing_op_kind == OP_KIND_PUBLISH_REGISTRY
                and existing_commit.get("active_reviewed_correction") is None
            )
            same_eval = (
                existing_commit.get("effective_evaluator_version") == mapper.evaluator_version
                and existing_commit.get("effective_evaluator_semantics") == mapper.evaluator_semantics
            )
            same_payload = (
                same_op_kind
                and same_eval
                and existing_commit.get("active_state_hash") == mapper.state_hash
                and existing_commit.get("active_config_hash") == mapper.config_hash
                and (existing_fp is None or existing_fp == req_fp)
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
                    "cli_version": CLI_VERSION_V58,
                    "protocol_version": PROTOCOL_VERSION,
                    "operation_kind": OP_KIND_PUBLISH_REGISTRY,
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

        # Read-only journal check before all refusal guards (zero durable bytes mutated on refusal).
        journal_state = read_and_verify_committed_history_v61(dest)
        if not journal_state["ok"]:
            raise StoreFormatError(
                f"Corrupted committed_history.jsonl: {journal_state['errors']}",
                error_code="INCONSISTENT_STORE",
                field_path="committed_history.jsonl",
            )

        # Step 2: Historical key reuse (bounded ledger + unbounded chronological journal) / epoch / Bloom checks.
        if idempotency_key is not None and (
            idempotency_key in ledger or idempotency_key in journal_state["committed_idempotency_keys"]
        ):
            raise StaleVersionConflictError(f"idempotency_key_conflict:{idempotency_key}", prior_hash)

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

        # Step 4: Heal chronological journal & quarantine uncommitted staging ONLY after all guards pass.
        if existing_commit is not None and existing_commit_sha256 is not None:
            sync_committed_history_for_existing_v61(dest, existing_commit, existing_commit_sha256)
            _quarantine_uncommitted_staging_v60(dest, existing_commit)

        next_rev = prior_rev + 1
        with tempfile.TemporaryDirectory(prefix=".tck_v62_stage_") as sd_str:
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
        if existing_commit is not None and existing_commit_sha256 is not None:
            rollback_history = _extract_rollback_stack(existing_commit)
            rollback_history.append(_commit_pointer_entry_v58(existing_commit, existing_commit_sha256))
            if len(rollback_history) > MAX_ROLLBACK_HISTORY:
                rollback_history = rollback_history[-MAX_ROLLBACK_HISTORY:]

        commit_id = uuid.uuid4().hex
        if idempotency_key is not None:
            ledger[idempotency_key] = {
                "commit_id": commit_id,
                "revision": next_rev,
                "operation_kind": OP_KIND_PUBLISH_REGISTRY,
                "request_fingerprint_sha256": req_fp,
                "active_state_hash": mapper.state_hash,
                "active_config_hash": mapper.config_hash,
                "effective_evaluator_version": mapper.evaluator_version,
                "effective_evaluator_semantics": mapper.evaluator_semantics,
                "prior_state_hash": prior_hash,
                "prior_revision": prior_rev,
            }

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
            "operation_kind": OP_KIND_PUBLISH_REGISTRY,
            "request_fingerprint_sha256": req_fp,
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
            "active_contract_id": _canonical_contract_id(mapper.state_hash),
            "active_state_file": rev_rel,
            "active_state_file_sha256": state_sha,
            "active_reviewed_correction": None,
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
        append_committed_history_entry_v61(
            dest,
            new_commit,
            commit_sha256,
            event_type="publish_registry",
        )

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
        "cli_version": CLI_VERSION_V58,
        "protocol_version": PROTOCOL_VERSION,
        "operation_kind": OP_KIND_PUBLISH_REGISTRY,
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
        "active_contract_id": new_commit["active_contract_id"],
        "idempotency_retention": new_retention,
        "lock_backend": _lock_backend_name(),
    }


def cmd_publish_v62(args: argparse.Namespace) -> int:
    out = publish_v62_internal(
        Path(args.registry),
        Path(args.dest),
        evaluator_version=args.evaluator_version,
        expected_prior_hash=args.expected_prior_hash,
        expected_prior_revision=args.expected_prior_revision,
        expected_prior_commit_sha256=args.expected_prior_commit_sha256,
        idempotency_key=args.idempotency_key,
        lock_timeout=args.lock_timeout,
    )
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0


def cmd_preflight_v58(_args: argparse.Namespace) -> int:
    backend = _lock_backend_name()
    print(
        json.dumps(
            {
                "ok": True,
                "cli_version": CLI_VERSION_V58,
                "policy_version": POLICY_VERSION_V58,
                "protocol_version": PROTOCOL_VERSION,
                "default_evaluator_version": DEFAULT_EVALUATOR_VERSION,
                "supported_evaluator_versions": dict(sorted(EVALUATOR_SEMANTICS_BY_VERSION.items())),
                "reviewed_correction_required_evaluator": REQUIRED_EVALUATOR_VERSION_V58,
                "durable_reviewed_correction_supported": True,
                "platform": sys.platform,
                "stdlib_only": True,
                "numpy_loaded": "numpy" in sys.modules,
                "lock_backend": backend,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


def cmd_publish_reviewed_correction_v58(args: argparse.Namespace) -> int:
    proposal = _load_review_proposal_v58(Path(args.review))
    out = publish_reviewed_correction_v58_internal(
        Path(args.dest),
        Path(args.input),
        proposal,
        expected_prior_hash=args.expected_prior_hash,
        expected_prior_revision=args.expected_prior_revision,
        expected_prior_commit_sha256=args.expected_prior_commit_sha256,
        idempotency_key=args.idempotency_key,
        lock_timeout=args.lock_timeout,
    )
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0


def cmd_explain_active_v58(args: argparse.Namespace) -> int:
    dest = Path(args.dest)
    fmt_info = detect_and_validate_store_format_v50(
        dest,
        native_protocol_version=PROTOCOL_VERSION,
        require_canonical_keys=False,
    )
    mapper, meta, rev, commit, commit_sha = load_committed_mapper_v28_readonly(
        dest,
        expected_evaluator_version=args.expected_evaluator_version,
        expected_evaluator_semantics=args.expected_evaluator_semantics,
        expected_revision=args.expected_revision,
        expected_commit_sha256=args.expected_commit_sha256,
    )
    verify_advertised_evaluator_claim_v55(commit, mapper)
    _validate_and_load_retention(commit)

    active_corr_ref = commit.get("active_reviewed_correction")
    receipt_detail: Optional[Dict[str, Any]] = None
    if active_corr_ref is not None:
        rec_path = (dest / active_corr_ref["receipt_file"]).resolve()
        rec_path.relative_to(dest.resolve())
        if not rec_path.exists():
            raise StoreFormatError(
                f"Missing active reviewed-correction receipt: {active_corr_ref['receipt_file']!r}",
                error_code="INCONSISTENT_STORE",
                field_path="active_reviewed_correction.receipt_file",
            )
        raw_rec = rec_path.read_bytes()
        actual_sha = hashlib.sha256(raw_rec).hexdigest()
        if actual_sha != active_corr_ref["receipt_sha256"]:
            raise StoreFormatError(
                "Active reviewed-correction receipt SHA-256 mismatch.",
                error_code="INCONSISTENT_STORE",
                field_path="active_reviewed_correction.receipt_sha256",
            )
        receipt_detail = json.loads(raw_rec.decode("utf-8"))
        rec_scope = receipt_detail.get("review_scope") or {}
        if (
            meta["evaluator_version"] != REQUIRED_EVALUATOR_VERSION_V58
            or meta["evaluator_semantics"] != REQUIRED_EVALUATOR_SEMANTICS_V58
            or rec_scope.get("effective_evaluator_version") != meta["evaluator_version"]
            or rec_scope.get("effective_evaluator_semantics") != meta["evaluator_semantics"]
            or rec_scope.get("active_config_hash") != meta["config_hash"]
        ):
            raise StoreFormatError(
                f"Active reviewed-correction receipt scope ({rec_scope.get('effective_evaluator_version')}/"
                f"{rec_scope.get('effective_evaluator_semantics')}) disagrees with active store evaluator "
                f"{meta['evaluator_version']} ({meta['evaluator_semantics']}) or config_hash.",
                error_code="INCONSISTENT_STORE",
                field_path="active_reviewed_correction",
            )

    rev_dir = dest / REVISIONS_DIRNAME
    intact_state_receipts = sorted(p.name for p in rev_dir.glob("rev_*.json")) if rev_dir.exists() else []
    intact_corr_receipts = sorted(p.name for p in rev_dir.glob("correction_rev_*.json")) if rev_dir.exists() else []

    explanation_text = (
        f"Active revision {rev} uses evaluator {meta['evaluator_version']} ({meta['evaluator_semantics']}) "
        f"with NO active reviewed correction."
    )
    if receipt_detail is not None:
        prov = receipt_detail["provenance"]
        explanation_text = (
            f"Active revision {rev} applies reviewed correction {prov['audit_ticket']} by {prov['reviewer_id']}: "
            f"replaced {prov['original_source_key_repr']} ({receipt_detail['before']['status']}) "
            f"with {prov['corrected_source_key_repr']} ({receipt_detail['after']['status']} -> "
            f"{receipt_detail['after']['target']}) under strict {meta['evaluator_version']}."
        )

    print(
        json.dumps(
            {
                "ok": True,
                "cli_version": CLI_VERSION_V58,
                "format_status": fmt_info["format_status"],
                "revision": rev,
                "commit_id": commit.get("commit_id"),
                "commit_sha256": commit_sha,
                "active_state_hash": commit["active_state_hash"],
                "active_config_hash": meta["config_hash"],
                "effective_evaluator_version": meta["evaluator_version"],
                "effective_evaluator_semantics": meta["evaluator_semantics"],
                "rolled_back_from_revision": commit.get("rolled_back_from_revision"),
                "restored_revision": commit.get("restored_revision"),
                "has_active_reviewed_correction": receipt_detail is not None,
                "active_reviewed_correction_summary": active_corr_ref,
                "active_reviewed_correction_receipt": receipt_detail,
                "explanation": explanation_text,
                "intact_state_receipts": intact_state_receipts,
                "intact_correction_receipts": intact_corr_receipts,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


def cmd_rollback_v58(args: argparse.Namespace) -> int:
    """Rollback preserving `active_reviewed_correction` restoration & all immutable receipts intact."""
    dest = Path(args.dest)
    policy = args.evaluator_policy
    if policy not in VALID_EVALUATOR_POLICIES:
        raise InputValidationError(f"Unsupported --evaluator-policy: {policy!r}", field_path="evaluator_policy")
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
                f"Refusing in-place rollback on prior-version store ({fmt['detected_schema']}).",
                error_code="MIGRATION_REQUIRED",
                field_path="schema_version",
            )
        current = json.loads(raw_current.decode("utf-8"))
        ret, _ = _validate_and_load_retention(current)
        ledger = _extract_ledger(current)

        if args.expected_active_revision is None and args.expected_active_commit_sha256 is None:
            raise InputValidationError(
                "rollback requires --expected-active-revision or --expected-active-commit-sha256 so a stale rollback cannot overwrite a newer revision with the same active_state_hash.",
                field_path="expected_active_revision",
            )
        if args.expected_active_hash and args.expected_active_hash != current["active_state_hash"]:
            raise StaleVersionConflictError(args.expected_active_hash, current["active_state_hash"])
        if args.expected_active_revision is not None and args.expected_active_revision != int(current["revision"]):
            raise StaleVersionConflictError(f"revision={args.expected_active_revision}", f"revision={current['revision']}")
        if args.expected_active_commit_sha256 is not None and args.expected_active_commit_sha256 != current_sha:
            raise StaleVersionConflictError(
                f"commit_sha256={args.expected_active_commit_sha256}", f"commit_sha256={current_sha}"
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
        verify_advertised_evaluator_claim_v55(current, active_mapper)
        target_mapper = _load_snapshot_bytes_readonly(
            dest,
            prev["active_state_file"],
            prev["active_state_file_sha256"],
            prev["active_state_hash"],
            override_evaluator_version=prev.get("effective_evaluator_version"),
        )
        verify_advertised_evaluator_claim_v55(prev, target_mapper)

        semantics_differ = active_mapper.evaluator_semantics != target_mapper.evaluator_semantics
        if semantics_differ and policy == "refuse-ambiguous":
            raise AmbiguousEvaluatorRestoreError(
                f"Refusing ambiguous cross-evaluator rollback: active={active_mapper.evaluator_version}, "
                f"target={target_mapper.evaluator_version}.",
                active_evaluator=active_mapper.evaluator_version,
                target_evaluator=target_mapper.evaluator_version,
            )

        chosen_eval_ver = DEFAULT_EVALUATOR_VERSION if policy == "upgrade-evaluator" else target_mapper.evaluator_version
        chosen_eval_sem = semantics_for_evaluator_version(chosen_eval_ver)
        restored_corr = prev.get("active_reviewed_correction")

        # TCK v63: Refuse incompatible reviewed-correction restore BEFORE any journal sync, quarantine, or staging.
        if restored_corr is not None:
            if not isinstance(restored_corr, dict):
                raise StoreFormatError(
                    "Invalid active_reviewed_correction entry in rollback target.",
                    error_code="INCONSISTENT_STORE",
                    field_path="rollback_history.active_reviewed_correction",
                )
            if (
                chosen_eval_ver != REQUIRED_EVALUATOR_VERSION_V58
                or chosen_eval_sem != REQUIRED_EVALUATOR_SEMANTICS_V58
            ):
                raise PolicyCorrectionError(
                    f"Refusing rollback under --evaluator-policy {policy!r}: target revision {prev['revision']} "
                    f"carries an active reviewed correction bound to strict {REQUIRED_EVALUATOR_VERSION_V58} "
                    f"({REQUIRED_EVALUATOR_SEMANTICS_V58}), but policy selected {chosen_eval_ver} ({chosen_eval_sem}). "
                    f"Use --evaluator-policy pin-persisted to preserve strict {REQUIRED_EVALUATOR_VERSION_V58}.",
                    error_code="INCOMPATIBLE_EVALUATOR_FOR_REVIEWED_RESTORE",
                    field_path="evaluator_policy",
                )
            rec_rel = str(restored_corr.get("receipt_file", ""))
            rec_sha = str(restored_corr.get("receipt_sha256", ""))
            rec_path = (dest / rec_rel).resolve()
            rec_path.relative_to(dest.resolve())
            if not rec_path.exists() or not rec_path.is_file():
                raise StoreFormatError(
                    f"Missing target reviewed-correction receipt: {rec_rel!r}",
                    error_code="INCONSISTENT_STORE",
                    field_path="rollback_history.active_reviewed_correction.receipt_file",
                )
            raw_rec = rec_path.read_bytes()
            if hashlib.sha256(raw_rec).hexdigest() != rec_sha:
                raise StoreFormatError(
                    f"Target reviewed-correction receipt SHA-256 mismatch: {rec_rel!r}",
                    error_code="INCONSISTENT_STORE",
                    field_path="rollback_history.active_reviewed_correction.receipt_sha256",
                )
            rec_scope = (json.loads(raw_rec.decode("utf-8")).get("review_scope") or {})
            if (
                rec_scope.get("effective_evaluator_version") != chosen_eval_ver
                or rec_scope.get("effective_evaluator_semantics") != chosen_eval_sem
                or rec_scope.get("active_config_hash") != target_mapper.config_hash
            ):
                raise PolicyCorrectionError(
                    f"Refusing rollback: target reviewed-correction receipt scope "
                    f"({rec_scope.get('effective_evaluator_version')}/{rec_scope.get('effective_evaluator_semantics')}) "
                    f"is incompatible with restored evaluator {chosen_eval_ver} ({chosen_eval_sem}) or config_hash.",
                    error_code="INCOMPATIBLE_EVALUATOR_FOR_REVIEWED_RESTORE",
                    field_path="evaluator_policy",
                )

        next_rev = int(current["revision"]) + 1
        commit_id = uuid.uuid4().hex
        rolled: Dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "protocol_version": PROTOCOL_VERSION,
            "operation_kind": OP_KIND_ROLLBACK,
            "request_fingerprint_sha256": None,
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
            "active_reviewed_correction": restored_corr,
            "previous_commit": remaining_history[-1] if remaining_history else None,
            "rollback_history": remaining_history,
        }
        commit_bytes = json.dumps(rolled, indent=2, sort_keys=True).encode("utf-8")
        commit_sha256 = hashlib.sha256(commit_bytes).hexdigest()
        sync_committed_history_for_existing_v61(dest, current, current_sha)
        _quarantine_uncommitted_staging_v60(dest, current)
        commit_tmp = _write_all_fsync_temp(dest, "rollback_commit", commit_bytes, stage="commit_pointer")
        _atomic_replace_cross_platform(commit_tmp, commit_path)
        _fsync_dir(dest)
        append_committed_history_entry_v61(
            dest,
            rolled,
            commit_sha256,
            event_type="rollback",
        )

    print(
        json.dumps(
            {
                "ok": True,
                "cli_version": CLI_VERSION_V58,
                "protocol_version": PROTOCOL_VERSION,
                "commit_outcome": "COMMITTED",
                "commit_id": commit_id,
                "commit_sha256": commit_sha256,
                "revision": next_rev,
                "rolled_back_from_revision": current["revision"],
                "restored_revision": prev["revision"],
                "rollback_history_depth": len(remaining_history),
                "active_state_hash": prev["active_state_hash"],
                "active_config_hash": target_mapper.config_hash,
                "effective_evaluator_version": chosen_eval_ver,
                "effective_evaluator_semantics": chosen_eval_sem,
                "active_reviewed_correction": restored_corr,
                "evaluator_policy_applied": policy,
                "lock_backend": _lock_backend_name(),
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


def cmd_recover_history_v64(args: argparse.Namespace) -> int:
    out = recover_history_to_fresh_copy_v64(Path(args.source), Path(args.dest))
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0


def build_parser_v58() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="tck-onboard-v58")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("preflight").set_defaults(func=cmd_preflight_v58)

    pv = sub.add_parser("validate")
    pv.add_argument("--registry", required=True)
    pv.add_argument("--evaluator-version", default=DEFAULT_EVALUATOR_VERSION)
    pv.set_defaults(func=cmd_validate_v55)

    pd = sub.add_parser("dry-run")
    pd.add_argument("--registry", default=None)
    pd.add_argument("--dest", default=None)
    pd.add_argument("--input", required=True)
    pd.add_argument("--evaluator-version", default=None)
    pd.add_argument("--cache-file", default=None)
    pd.add_argument("--write-cache", default=None)
    pd.add_argument("--expected-evaluator-version", default=None)
    pd.add_argument("--expected-evaluator-semantics", default=None)
    pd.add_argument("--expected-revision", type=int, default=None)
    pd.add_argument("--expected-commit-sha256", default=None)
    pd.add_argument("--fail-on-reject", action="store_true")
    pd.set_defaults(func=cmd_dry_run_v55)

    pp = sub.add_parser("publish")
    pp.add_argument("--registry", required=True)
    pp.add_argument("--dest", required=True)
    pp.add_argument("--evaluator-version", default=DEFAULT_EVALUATOR_VERSION)
    pp.add_argument("--expected-prior-hash", default=None)
    pp.add_argument("--expected-prior-revision", type=int, default=None)
    pp.add_argument("--expected-prior-commit-sha256", default=None)
    pp.add_argument("--idempotency-key", default=None)
    pp.add_argument("--lock-timeout", type=float, default=5.0)
    pp.set_defaults(func=cmd_publish_v62)

    pc = sub.add_parser("publish-reviewed-correction")
    pc.add_argument("--dest", required=True)
    pc.add_argument("--input", required=True)
    pc.add_argument("--review", required=True)
    pc.add_argument("--expected-prior-hash", required=True)
    pc.add_argument("--expected-prior-revision", type=int, required=True)
    pc.add_argument("--expected-prior-commit-sha256", default=None)
    pc.add_argument("--idempotency-key", default=None)
    pc.add_argument("--lock-timeout", type=float, default=5.0)
    pc.set_defaults(func=cmd_publish_reviewed_correction_v58)

    pe = sub.add_parser("explain-active")
    pe.add_argument("--dest", required=True)
    pe.add_argument("--expected-evaluator-version", default=None)
    pe.add_argument("--expected-evaluator-semantics", default=None)
    pe.add_argument("--expected-revision", type=int, default=None)
    pe.add_argument("--expected-commit-sha256", default=None)
    pe.set_defaults(func=cmd_explain_active_v58)

    pr = sub.add_parser("rollback")
    pr.add_argument("--dest", required=True)
    pr.add_argument("--expected-active-hash", default=None)
    pr.add_argument("--expected-active-revision", type=int, default=None)
    pr.add_argument("--expected-active-commit-sha256", default=None)
    pr.add_argument("--evaluator-policy", default="refuse-ambiguous", choices=VALID_EVALUATOR_POLICIES)
    pr.add_argument("--lock-timeout", type=float, default=5.0)
    pr.set_defaults(func=cmd_rollback_v58)

    pdf = sub.add_parser("detect-format")
    pdf.add_argument("--dest", required=True)
    pdf.add_argument("--require-canonical-keys", action="store_true")
    pdf.set_defaults(func=cmd_detect_format_v49)

    pm = sub.add_parser("migrate")
    pm.add_argument("--source", required=True)
    pm.add_argument("--dest", required=True)
    pm.add_argument("--target-version", type=int, default=PROTOCOL_VERSION)
    pm.set_defaults(func=cmd_migrate_v49)

    prh = sub.add_parser("recover-history")
    prh.add_argument("--source", required=True)
    prh.add_argument("--dest", required=True)
    prh.set_defaults(func=cmd_recover_history_v64)
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser_v58()
    try:
        args = parser.parse_args(argv)
        return int(args.func(args))
    except PolicyCorrectionError as exc:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error_code": exc.error_code,
                    "commit_outcome": "DEFINITELY_UNCOMMITTED",
                    "field_path": exc.field_path,
                    "error": str(exc)[:MAX_ERROR_CHARS],
                },
                indent=2,
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 2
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
    except HistoryRecoveryRefusedError as exc:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error_code": exc.error_code,
                    "commit_outcome": "DEFINITELY_UNCOMMITTED",
                    "details": exc.details,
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
