"""Reproducible Held-Out Semantic Benchmark Evaluator for Core Mapper API (TCK v52, 100% stdlib).

Evaluates the real public `SafeStaticMapperV25.map_batch()` API against a pinned,
family-disjoint synthetic corpus (`fixtures_v52/`):
- Dev families (4 families, 24 cases): noisy_columns, ambiguous_unit_aliases,
  duplicate_normalized_headers, benign_unicode.
- Holdout families (4 disjoint families, 24 cases): sparse_rows,
  original_field_ordering, missing_metadata, conflicting_aliases.

Computes per-split and per-family confusion counts, false automatic mappings,
coverage, selective precision / calibration, elapsed wall time, and peak resident
state (`ru_maxrss` + `tracemalloc` peak heap bytes).
"""

from __future__ import annotations

import hashlib
import json
import platform
import sys
import time
import tracemalloc
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

try:
    import resource
except ImportError:  # Windows
    resource = None  # type: ignore[assignment]

from tck_v0.result_types import StaticMapResult
from tck_v0.semantic_contract import COMPATIBLE_VERSIONS, IOT_CANONICAL_FIELDS, IOT_CONTRACTS
from tck_v0.semantic_contract_v4 import UnlabeledFieldSpec
from tck_v0.semantic_contract_v7 import TypedAliasBinding, TypedAliasRegistry
from tck_v0.static_mapper_v25 import EVALUATOR_SEMANTICS_BY_VERSION, SafeStaticMapperV25

STATUSES: Tuple[str, ...] = ("MAPPED", "ABSTAIN", "REJECT")
FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures_v52"


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_pinned_manifest(fixtures_dir: Path = FIXTURES_DIR) -> Dict[str, Any]:
    """Verify pinned SHA-256 digests and case counts before running any evaluation."""
    manifest_path = fixtures_dir / "corpus_manifest_v52.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    verified: Dict[str, Any] = {
        "manifest_version": manifest.get("manifest_version"),
        "verified": True,
        "files": {},
    }
    for fname in ("dev_families_v52.json", "holdout_families_v52.json"):
        expected = manifest[fname]
        fpath = fixtures_dir / fname
        raw_bytes = fpath.read_bytes()
        actual_sha = hashlib.sha256(raw_bytes).hexdigest()
        data = json.loads(raw_bytes.decode("utf-8"))
        actual_cases = sum(len(b["cases"]) for b in data["batches"])
        actual_families = sorted({b["family"] for b in data["batches"]})
        if actual_sha != expected["sha256"]:
            raise ValueError(f"Pinned corpus SHA-256 mismatch for {fname}: {actual_sha} != {expected['sha256']}")
        if actual_cases != expected["case_count"]:
            raise ValueError(f"Pinned corpus case_count mismatch for {fname}: {actual_cases} != {expected['case_count']}")
        if actual_families != sorted(expected["families"]):
            raise ValueError(f"Pinned corpus families mismatch for {fname}: {actual_families} != {expected['families']}")
        verified["files"][fname] = {
            "sha256": actual_sha,
            "bytes": len(raw_bytes),
            "case_count": actual_cases,
            "families": actual_families,
        }
    # Verify dev and holdout families are strictly disjoint
    dev_fams = set(verified["files"]["dev_families_v52.json"]["families"])
    holdout_fams = set(verified["files"]["holdout_families_v52.json"]["families"])
    overlap = sorted(dev_fams & holdout_fams)
    if overlap:
        raise ValueError(f"Dev and holdout families must be disjoint, found overlap: {overlap}")
    verified["disjoint_family_split"] = True
    return verified


def _build_alias_registry(raw: Dict[str, Any]) -> TypedAliasRegistry:
    bindings = tuple(
        TypedAliasBinding(
            leaf_tokens=tuple(b["leaf_tokens"]),
            target=str(b["target"]),
            required_value_type=str(b["required_value_type"]),
            required_unit=str(b["required_unit"]),
            allowed_namespaces=tuple(b["allowed_namespaces"]) if b.get("allowed_namespaces") is not None else None,
        )
        for b in raw.get("bindings", [])
    )
    return TypedAliasRegistry(
        registry_id=str(raw.get("registry_id", "empty")),
        version=str(raw.get("version", "0.0.0")),
        bindings=bindings,
    )


def _case_to_spec(case: Dict[str, Any]) -> UnlabeledFieldSpec:
    return UnlabeledFieldSpec(
        source_key=str(case["source_key"]),
        value_type=str(case["value_type"]),
        unit=str(case["unit"]),
        nullable=bool(case["nullable"]),
        schema_version=str(case["schema_version"]),
        sample_value_pattern=str(case["sample_value_pattern"]),
    )


def exact_match_baseline_batch(specs: Sequence[UnlabeledFieldSpec]) -> List[StaticMapResult]:
    """Simple exact-name baseline: maps only when source_key exactly equals a canonical target
    with matching type/unit/version and non-empty sample, otherwise abstains (or rejects exact dupes).
    """
    seen: Dict[str, int] = {}
    for s in specs:
        k = s.source_key.strip().lower()
        seen[k] = seen.get(k, 0) + 1

    out: List[StaticMapResult] = []
    for s in specs:
        k = s.source_key.strip().lower()
        if not k or seen.get(k, 0) > 1:
            out.append(StaticMapResult(status="REJECT", target=None, reasons=("exact_baseline_invalid_or_dup",), route="EXACT_BASELINE"))
            continue
        if k in IOT_CONTRACTS:
            c = IOT_CONTRACTS[k]
            if (
                s.schema_version in COMPATIBLE_VERSIONS
                and s.value_type in c.allowed_types
                and s.unit == c.expected_unit
                and not s.nullable
                and s.sample_value_pattern.strip() != ""
            ):
                out.append(StaticMapResult(status="MAPPED", target=k, reasons=(), route="EXACT_BASELINE"))
                continue
        out.append(StaticMapResult(status="ABSTAIN", target=None, reasons=("exact_baseline_no_exact_match",), route="EXACT_BASELINE"))
    return out


def _empty_confusion() -> Dict[str, Dict[str, int]]:
    return {exp: {pred: 0 for pred in STATUSES} for exp in STATUSES}


def _summarize_records(records: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    conf = _empty_confusion()
    total = len(records)
    exact_correct = 0
    expected_mapped = 0
    expected_non_mapped = 0
    predicted_mapped = 0
    true_auto_mappings = 0
    false_auto_mappings = 0
    non_mapped_safe = 0
    mismatches: List[Dict[str, Any]] = []

    for rec in records:
        exp_s = rec["expected_status"]
        exp_t = rec["expected_target"]
        pred_s = rec["predicted_status"]
        pred_t = rec["predicted_target"]
        conf[exp_s][pred_s] += 1

        if exp_s == "MAPPED":
            expected_mapped += 1
        else:
            expected_non_mapped += 1
            if pred_s != "MAPPED":
                non_mapped_safe += 1

        if pred_s == "MAPPED":
            predicted_mapped += 1
            if exp_s == "MAPPED" and pred_t == exp_t:
                true_auto_mappings += 1
            else:
                false_auto_mappings += 1

        if pred_s == exp_s and pred_t == exp_t:
            exact_correct += 1
        else:
            mismatches.append(rec)

    coverage = predicted_mapped / total if total else 0.0
    mappable_recall = true_auto_mappings / expected_mapped if expected_mapped else 1.0
    selective_precision = (
        true_auto_mappings / predicted_mapped if predicted_mapped > 0 else None
    )
    # Deterministic hard-threshold mapper emits MAPPED at nominal confidence 1.0
    auto_map_calibration_error = (
        abs(1.0 - selective_precision) if selective_precision is not None else 0.0
    )
    abstention_safety_rate = (
        non_mapped_safe / expected_non_mapped if expected_non_mapped else 1.0
    )

    return {
        "total_cases": total,
        "exact_match_count": exact_correct,
        "exact_match_accuracy": round(exact_correct / total, 6) if total else 0.0,
        "expected_mapped": expected_mapped,
        "expected_non_mapped": expected_non_mapped,
        "predicted_mapped": predicted_mapped,
        "true_auto_mappings": true_auto_mappings,
        "false_auto_mappings": false_auto_mappings,
        "coverage": round(coverage, 6),
        "mappable_recall": round(mappable_recall, 6),
        "selective_precision": round(selective_precision, 6) if selective_precision is not None else None,
        "auto_map_calibration_error": round(auto_map_calibration_error, 6),
        "abstention_safety_rate": round(abstention_safety_rate, 6),
        "confusion_matrix": conf,
        "mismatch_count": len(mismatches),
        "mismatches": mismatches,
    }


def _evaluate_split(
    split_data: Dict[str, Any],
    batch_runner: Any,
    system_name: str,
) -> Dict[str, Any]:
    all_records: List[Dict[str, Any]] = []
    by_family_records: Dict[str, List[Dict[str, Any]]] = {}

    tracemalloc.start()
    t0 = time.perf_counter_ns()
    for batch in split_data["batches"]:
        batch_id = batch["batch_id"]
        family = batch["family"]
        cases = batch["cases"]
        specs = [_case_to_spec(c) for c in cases]
        results: List[StaticMapResult] = batch_runner(specs)
        for idx, (case, res) in enumerate(zip(cases, results)):
            rec = {
                "batch_id": batch_id,
                "family": family,
                "case_index": idx,
                "source_key": case["source_key"],
                "unit": case["unit"],
                "value_type": case["value_type"],
                "expected_status": case["expected_status"],
                "expected_target": case["expected_target"],
                "predicted_status": res.status,
                "predicted_target": res.target,
                "reasons": list(res.reasons),
            }
            all_records.append(rec)
            by_family_records.setdefault(family, []).append(rec)
    elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
    _, peak_heap_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    ru_maxrss_kib: Optional[int] = None
    if resource is not None:
        raw_rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        # On Linux ru_maxrss is KiB; on macOS it is bytes
        ru_maxrss_kib = int(raw_rss // 1024) if sys.platform == "darwin" else int(raw_rss)

    per_family = {
        fam: _summarize_records(recs) for fam, recs in sorted(by_family_records.items())
    }
    summary = _summarize_records(all_records)
    return {
        "system": system_name,
        "summary": summary,
        "by_family": per_family,
        "elapsed_ms": round(elapsed_ms, 4),
        "peak_heap_bytes": int(peak_heap_bytes),
        "peak_rss_kib": ru_maxrss_kib,
    }


def run_benchmark(
    fixtures_dir: Path = FIXTURES_DIR,
    systems: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Run pinned v52 semantic benchmark across dev and holdout family splits."""
    manifest_info = verify_pinned_manifest(fixtures_dir)
    dev_data = json.loads((fixtures_dir / "dev_families_v52.json").read_text(encoding="utf-8"))
    holdout_data = json.loads((fixtures_dir / "holdout_families_v52.json").read_text(encoding="utf-8"))

    if systems is None:
        selected = ["exact_match_baseline", "mapper_v37"]
        if "52.0.0" in EVALUATOR_SEMANTICS_BY_VERSION:
            selected.append("mapper_v52")
    else:
        selected = list(systems)

    results: Dict[str, Any] = {
        "benchmark_version": "tck_v52_semantic_benchmark",
        "environment": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "sys_flags_optimize": sys.flags.optimize,
        },
        "pinned_manifest": manifest_info,
        "systems": {},
    }

    for sys_name in selected:
        dev_reg = _build_alias_registry(dev_data["alias_registry"])
        holdout_reg = _build_alias_registry(holdout_data["alias_registry"])

        if sys_name == "exact_match_baseline":
            dev_runner = exact_match_baseline_batch
            holdout_runner = exact_match_baseline_batch
            eval_meta = {"api": "exact_match_baseline_batch", "evaluator_version": "baseline"}
        elif sys_name == "mapper_v37":
            dev_mapper = SafeStaticMapperV25(alias_registry=dev_reg, evaluator_version="37.0.0")
            holdout_mapper = SafeStaticMapperV25(alias_registry=holdout_reg, evaluator_version="37.0.0")
            dev_runner = dev_mapper.map_batch
            holdout_runner = holdout_mapper.map_batch
            eval_meta = {
                "api": "SafeStaticMapperV25.map_batch",
                "evaluator_version": "37.0.0",
                "evaluator_semantics": dev_mapper.evaluator_semantics,
            }
        elif sys_name == "mapper_v52":
            dev_mapper = SafeStaticMapperV25(alias_registry=dev_reg, evaluator_version="52.0.0")
            holdout_mapper = SafeStaticMapperV25(alias_registry=holdout_reg, evaluator_version="52.0.0")
            dev_runner = dev_mapper.map_batch
            holdout_runner = holdout_mapper.map_batch
            eval_meta = {
                "api": "SafeStaticMapperV25.map_batch",
                "evaluator_version": "52.0.0",
                "evaluator_semantics": dev_mapper.evaluator_semantics,
            }
        else:
            raise ValueError(f"Unknown benchmark system: {sys_name}")

        dev_res = _evaluate_split(dev_data, dev_runner, sys_name)
        holdout_res = _evaluate_split(holdout_data, holdout_runner, sys_name)

        results["systems"][sys_name] = {
            "metadata": eval_meta,
            "dev": dev_res,
            "holdout": holdout_res,
        }

    return results


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = list(argv) if argv is not None else sys.argv[1:]
    systems: Optional[List[str]] = None
    if args:
        systems = args
    report = run_benchmark(systems=systems)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
