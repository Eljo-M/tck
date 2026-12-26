"""TCK v56 Policy Conflict Audit & Explicit Reviewed Correction Workflow (100% stdlib).

Turns cross-dataset contradictions between lenient Unicode normalization (`v52`) and
strict pre-normalization Unicode rejection (`v54`) into an explicit, reproducible
audit report without memorizing digits or splitting policy by family.

Defines three explicit comparison keys:
1. `full_input_key`: exact raw tuple `(source_key, schema_version, value_type, unit, nullable, sample_value_pattern)`.
2. `decision_equivalent_key`: `(canonical_schema_identity, schema_version, value_type, unit, nullable, range_class, invalid_codepoint_classes)`.
3. `lossy_policy_key`: `(canonical_schema_identity, schema_version, value_type, unit, nullable, range_class)`
   — exposes when two frozen datasets assign conflicting expected decisions to the same
   logical schema identity/unit/type/nullability/range class.

Also implements an explicit, audited correction workflow (`apply_reviewed_correction_v56`)
that preserves full before/after provenance and NEVER bypasses the v54 hard guard.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import unicodedata
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from tck_v0.semantic_benchmark_v52 import FIXTURES_DIR as FIXTURES_DIR_V52
from tck_v0.semantic_benchmark_v53 import FIXTURES_DIR_V53
from tck_v0.semantic_benchmark_v54 import (
    FIXTURES_DIR_V54,
    run_v54_differential_benchmark,
)
from tck_v0.semantic_contract_v4 import UnlabeledFieldSpec, tokenize_key_strict
from tck_v0.semantic_contract_v52 import normalize_unicode_header_v52
from tck_v0.semantic_contract_v54 import find_invalid_unicode_codepoints_v54
from tck_v0.static_mapper_v25 import SafeStaticMapperV25

POLICY_VERSION_V56 = "56.0.0"
REQUIRED_EVALUATOR_VERSION_V56 = "54.0.0"


class PolicyCorrectionError(ValueError):
    """Fail-closed error raised by the explicit v56 correction workflow."""

    def __init__(self, message: str, *, error_code: str, field_path: Optional[str] = None) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.field_path = field_path


def classify_admissible_range_class_v56(sample_value_pattern: str, value_type: str) -> str:
    """Map raw sample string to a prespecified admissible range class without memorizing digits."""
    if not isinstance(sample_value_pattern, str) or not sample_value_pattern.strip():
        return "empty_or_blank"
    raw = sample_value_pattern.strip()
    if value_type in ("float", "int", "timestamp"):
        try:
            val = float(raw)
        except ValueError:
            return "non_numeric_symbolic"
        if not math.isfinite(val):
            return "non_finite"
        if val < -273.15:
            return "below_temp_abs_zero"
        if val < 0.0:
            return "negative_numeric"
        if val == 0.0:
            return "zero"
        return "positive_numeric"
    if value_type == "bool":
        return "bool_literal" if raw.lower() in ("true", "false") else "invalid_bool_literal"
    if value_type == "id_str":
        if re.fullmatch(r"\ADEV-[0-9]+\Z", raw):
            return "id_dev_pattern"
        if re.fullmatch(r"\ABAT-[0-9]+\Z", raw):
            return "id_bat_pattern"
        return "id_other_pattern"
    if value_type == "slug":
        return "slug_pattern" if re.fullmatch(r"\A[a-z0-9]+(?:-[a-z0-9]+)*\Z", raw) else "slug_other"
    return "other_type_literal"


def _canonical_schema_identity_lossy_v56(source_key: str) -> str:
    """Canonicalize identity across case, benign Unicode, and separator/control/format characters."""
    if not isinstance(source_key, str) or not source_key:
        return ""
    cleaned: List[str] = []
    for ch in source_key:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            cleaned.append("_")
            continue
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Zl", "Zp") or (cat == "Zs" and ch != " "):
            cleaned.append("_")
            continue
        if cat in ("Cf", "Cs"):
            continue
        cleaned.append(ch)
    norm = normalize_unicode_header_v52("".join(cleaned)).strip()
    if not norm:
        return ""
    segs = norm.split(".")
    out_segs: List[str] = []
    for seg in segs:
        toks = tokenize_key_strict(seg)
        out_segs.append("_".join(toks) if toks else seg.strip().lower())
    return ".".join(out_segs)


def compute_comparison_keys_v56(spec: UnlabeledFieldSpec) -> Dict[str, Any]:
    """Compute full_input_key, decision_equivalent_key, and lossy_policy_key for a spec."""
    inv_classes = tuple(
        sorted(
            set(find_invalid_unicode_codepoints_v54(spec.source_key, field_label="source_key"))
            | set(find_invalid_unicode_codepoints_v54(spec.unit, field_label="unit"))
            | set(find_invalid_unicode_codepoints_v54(spec.sample_value_pattern, field_label="sample_value_pattern"))
        )
    )
    range_class = classify_admissible_range_class_v56(spec.sample_value_pattern, spec.value_type)
    canon_id = _canonical_schema_identity_lossy_v56(spec.source_key)

    full_input_key = {
        "source_key": spec.source_key,
        "schema_version": spec.schema_version,
        "value_type": spec.value_type,
        "unit": spec.unit,
        "nullable": spec.nullable,
        "sample_value_pattern": spec.sample_value_pattern,
    }
    decision_equivalent_key = {
        "canonical_schema_identity": canon_id,
        "schema_version": spec.schema_version,
        "value_type": spec.value_type,
        "unit": spec.unit,
        "nullable": spec.nullable,
        "range_class": range_class,
        "invalid_codepoint_classes": list(inv_classes),
    }
    lossy_policy_key = {
        "canonical_schema_identity": canon_id,
        "schema_version": spec.schema_version,
        "value_type": spec.value_type,
        "unit": spec.unit,
        "nullable": spec.nullable,
        "range_class": range_class,
    }
    return {
        "full_input_key": full_input_key,
        "full_input_key_sha256": hashlib.sha256(
            json.dumps(full_input_key, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest(),
        "decision_equivalent_key": decision_equivalent_key,
        "decision_equivalent_key_id": json.dumps(decision_equivalent_key, sort_keys=True, separators=(",", ":")),
        "lossy_policy_key": lossy_policy_key,
        "lossy_policy_key_id": json.dumps(lossy_policy_key, sort_keys=True, separators=(",", ":")),
    }


def spec_sha256_v56(spec: UnlabeledFieldSpec) -> str:
    return hashlib.sha256(
        json.dumps(asdict(spec), sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def audit_frozen_policy_conflicts_v56() -> Dict[str, Any]:
    """Audit all 5 frozen datasets and report every differing expected decision with row refs."""
    frozen_sources = [
        ("v52_dev", FIXTURES_DIR_V52 / "dev_families_v52.json"),
        ("v52_holdout", FIXTURES_DIR_V52 / "holdout_families_v52.json"),
        ("v53_split_a", FIXTURES_DIR_V53 / "unseen_split_a_v53.json"),
        ("v53_split_b", FIXTURES_DIR_V53 / "unseen_split_b_v53.json"),
        ("v54_strict_probes", FIXTURES_DIR_V54 / "strict_unicode_probes_v54.json"),
    ]

    mapper_v54 = SafeStaticMapperV25(evaluator_version=REQUIRED_EVALUATOR_VERSION_V56)
    all_rows: List[Dict[str, Any]] = []
    by_full_key: Dict[str, List[Dict[str, Any]]] = {}
    by_decision_key: Dict[str, List[Dict[str, Any]]] = {}
    by_lossy_key: Dict[str, List[Dict[str, Any]]] = {}

    for ds_name, fpath in frozen_sources:
        data = json.loads(fpath.read_text(encoding="utf-8"))
        for batch in data["batches"]:
            specs = [
                UnlabeledFieldSpec(
                    source_key=str(c["source_key"]),
                    value_type=str(c["value_type"]),
                    unit=str(c["unit"]),
                    nullable=bool(c["nullable"]),
                    schema_version=str(c["schema_version"]),
                    sample_value_pattern=str(c["sample_value_pattern"]),
                )
                for c in batch["cases"]
            ]
            # Evaluate using v54 strict mapper with zero family branching
            v54_results = mapper_v54.map_batch(specs)
            if len(v54_results) != len(specs):
                raise RuntimeError("v54 batch cardinality mismatch during conflict audit")
            for idx, (c, spec, res) in enumerate(zip(batch["cases"], specs, v54_results, strict=True)):
                keys = compute_comparison_keys_v56(spec)
                row = {
                    "dataset": ds_name,
                    "file": fpath.name,
                    "batch_id": batch["batch_id"],
                    "batch_size": len(specs),
                    "family": batch["family"],
                    "case_index": idx,
                    "source_key_repr": repr(spec.source_key),
                    "unit": spec.unit,
                    "value_type": spec.value_type,
                    "nullable": spec.nullable,
                    "schema_version": spec.schema_version,
                    "expected_status": c["expected_status"],
                    "expected_target": c["expected_target"],
                    "v54_predicted_status": res.status,
                    "v54_predicted_target": res.target,
                    "v54_reasons": list(res.reasons),
                    "range_class": keys["decision_equivalent_key"]["range_class"],
                    "invalid_codepoint_classes": keys["decision_equivalent_key"]["invalid_codepoint_classes"],
                }
                all_rows.append(row)
                by_full_key.setdefault(keys["full_input_key_sha256"], []).append(row)
                by_decision_key.setdefault(keys["decision_equivalent_key_id"], []).append(row)
                by_lossy_key.setdefault(keys["lossy_policy_key_id"], []).append(row)

    def _collect_conflicts(grouped: Dict[str, List[Dict[str, Any]]], key_kind: str) -> List[Dict[str, Any]]:
        conflicts: List[Dict[str, Any]] = []
        for k_id, rows in sorted(grouped.items()):
            outcomes = {(r["expected_status"], r["expected_target"]) for r in rows}
            if len(outcomes) > 1:
                conflicts.append({
                    "key_kind": key_kind,
                    "key_id": k_id,
                    "distinct_expected_outcomes": [
                        {"expected_status": s, "expected_target": t} for s, t in sorted(outcomes, key=lambda x: (x[0], str(x[1])))
                    ],
                    "rows": rows,
                })
        return conflicts

    # Keep all prior raw scores and eligibility denominators verbatim
    prior_bench = run_v54_differential_benchmark()
    prior_scores = {
        ds_name: {
            ver: {
                "total_cases": info["summary"]["total_cases"],
                "exact_match_count": info["summary"]["exact_match_count"],
                "expected_mapped": info["summary"]["expected_mapped"],
                "auto_map_numerator_false": info["summary"]["auto_map_numerator_false"],
                "auto_map_denominator_total": info["summary"]["auto_map_denominator_total"],
                "true_auto_mappings": info["summary"]["true_auto_mappings"],
                "selective_coverage": info["summary"]["selective_coverage"],
            }
            for ver, info in vers.items()
        }
        for ds_name, vers in prior_bench["datasets"].items()
    }

    return {
        "audit_version": "tck_v56_policy_conflict_audit",
        "policy_version": POLICY_VERSION_V56,
        "total_frozen_rows_audited": len(all_rows),
        "prior_raw_scores_preserved": prior_scores,
        "conflicts_by_full_input_key": _collect_conflicts(by_full_key, "full_input_key"),
        "conflicts_by_decision_equivalent_key": _collect_conflicts(by_decision_key, "decision_equivalent_key"),
        "conflicts_by_lossy_policy_key": _collect_conflicts(by_lossy_key, "lossy_policy_key"),
    }


@dataclass(frozen=True)
class ReviewedCorrectionRecordV56:
    """Explicit, audited header correction record required before replacing a rejected raw header."""

    policy_version: str
    reviewer_id: str
    audit_ticket: str
    rationale: str
    original_source_key: str
    original_spec_sha256: str
    corrected_source_key: str


def apply_reviewed_correction_v56(
    specs: Sequence[UnlabeledFieldSpec],
    *,
    target_index: int,
    correction: ReviewedCorrectionRecordV56,
    evaluator_version: str = REQUIRED_EVALUATOR_VERSION_V56,
) -> Dict[str, Any]:
    """Apply an explicit reviewed header correction WITHOUT bypassing the v54 hard guard.

    Returns before/after provenance and never mutates the caller's original `specs` sequence.
    """
    if correction.policy_version != POLICY_VERSION_V56:
        raise PolicyCorrectionError(
            f"Unsupported policy_version {correction.policy_version!r}; expected {POLICY_VERSION_V56!r}.",
            error_code="WRONG_POLICY_VERSION",
            field_path="policy_version",
        )
    if evaluator_version != REQUIRED_EVALUATOR_VERSION_V56:
        raise PolicyCorrectionError(
            f"Correction workflow requires strict evaluator {REQUIRED_EVALUATOR_VERSION_V56!r}, got {evaluator_version!r}.",
            error_code="WRONG_EVALUATOR_VERSION",
            field_path="evaluator_version",
        )
    if not correction.reviewer_id or not correction.reviewer_id.strip():
        raise PolicyCorrectionError(
            "Missing reviewer_id in reviewed correction record.",
            error_code="MISSING_AUDIT_METADATA",
            field_path="reviewer_id",
        )
    if not correction.audit_ticket or not correction.audit_ticket.strip():
        raise PolicyCorrectionError(
            "Missing audit_ticket in reviewed correction record.",
            error_code="MISSING_AUDIT_METADATA",
            field_path="audit_ticket",
        )
    if not correction.rationale or not correction.rationale.strip():
        raise PolicyCorrectionError(
            "Missing rationale in reviewed correction record.",
            error_code="MISSING_AUDIT_METADATA",
            field_path="rationale",
        )
    if not (0 <= target_index < len(specs)):
        raise PolicyCorrectionError(
            f"target_index {target_index} out of range for batch size {len(specs)}.",
            error_code="INVALID_TARGET_INDEX",
            field_path="target_index",
        )

    orig_spec = specs[target_index]
    actual_orig_sha = spec_sha256_v56(orig_spec)
    if correction.original_source_key != orig_spec.source_key:
        raise PolicyCorrectionError(
            "Correction original_source_key does not match target spec.",
            error_code="ORIGINAL_SPEC_MISMATCH",
            field_path="original_source_key",
        )
    if correction.original_spec_sha256 != actual_orig_sha:
        raise PolicyCorrectionError(
            "Correction original_spec_sha256 does not match target spec digest.",
            error_code="ORIGINAL_SPEC_MISMATCH",
            field_path="original_spec_sha256",
        )

    # Replacement header MUST itself pass the strict v54 Unicode guard (no bypass allowed).
    new_unicode_errs = find_invalid_unicode_codepoints_v54(
        correction.corrected_source_key, field_label="corrected_source_key"
    )
    if new_unicode_errs:
        raise PolicyCorrectionError(
            f"Corrected header fails strict v54 Unicode guard: {list(new_unicode_errs)}",
            error_code="CORRECTION_BYPASS_REFUSED",
            field_path="corrected_source_key",
        )

    mapper = SafeStaticMapperV25(evaluator_version=REQUIRED_EVALUATOR_VERSION_V56)
    before_results = mapper.map_batch(specs)
    before_res = before_results[target_index]

    corrected_spec = UnlabeledFieldSpec(
        source_key=correction.corrected_source_key,
        value_type=orig_spec.value_type,
        unit=orig_spec.unit,
        nullable=orig_spec.nullable,
        schema_version=orig_spec.schema_version,
        sample_value_pattern=orig_spec.sample_value_pattern,
    )
    after_specs = list(specs)
    after_specs[target_index] = corrected_spec
    after_results = mapper.map_batch(after_specs)
    after_res = after_results[target_index]

    if len(before_results) != len(specs) or len(after_results) != len(specs):
        raise RuntimeError("Cardinality mismatch in v56 correction workflow")

    return {
        "policy_version": POLICY_VERSION_V56,
        "evaluator_version": REQUIRED_EVALUATOR_VERSION_V56,
        "target_index": target_index,
        "original_preserved_immutable": True,
        "provenance": {
            "reviewer_id": correction.reviewer_id.strip(),
            "audit_ticket": correction.audit_ticket.strip(),
            "rationale": correction.rationale.strip(),
            "original_source_key_repr": repr(orig_spec.source_key),
            "original_spec_sha256": actual_orig_sha,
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
    }


def main() -> int:
    report = audit_frozen_policy_conflicts_v56()
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
