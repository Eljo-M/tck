"""TCK v54 Strict Differential Semantic Benchmark Evaluator (100% stdlib).

Fixes silent row truncation in benchmark zipping by enforcing strict 1-to-1
result-to-case cardinality (`len(results) == len(cases)`), verifies byte-stability
of v52 (`52.0.0`) and v53 (`53.0.0`) baselines, and differentially evaluates
`52.0.0`, `53.0.0`, and `54.0.0` across:
- Frozen v54 strict Unicode / C0-C1 / separator / malformed-sibling corpus (`fixtures_v54/`),
- Programmatic lone UTF-16 surrogate probes (non-UTF-8-serializable code points),
- Frozen v53 unseen Split A and Split B (`fixtures_v53/`),
- Frozen v52 dev and holdout families (`fixtures_v52/`).
"""

from __future__ import annotations

import hashlib
import json
import platform
import sys
import time
import tracemalloc
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

try:
    import resource
except ImportError:  # Windows
    resource = None  # type: ignore[assignment]

from tck_v0.result_types import StaticMapResult
from tck_v0.semantic_benchmark_v52 import FIXTURES_DIR as FIXTURES_DIR_V52
from tck_v0.semantic_benchmark_v52 import verify_pinned_manifest as verify_manifest_v52
from tck_v0.semantic_benchmark_v53 import (
    FIXTURES_DIR_V53,
    V52_BASELINE_SHA256,
    V52_CONTRACT_PATH,
    binomial_one_sided_upper_bound,
    verify_pinned_manifest_v53,
)
from tck_v0.semantic_contract_v4 import UnlabeledFieldSpec
from tck_v0.semantic_contract_v7 import TypedAliasBinding, TypedAliasRegistry
from tck_v0.static_mapper_v25 import SafeStaticMapperV25

FIXTURES_DIR_V54 = Path(__file__).resolve().parent / "fixtures_v54"
V53_CONTRACT_PATH = Path(__file__).resolve().parent / "semantic_contract_v53.py"
V53_BASELINE_SHA256 = "6ec2562e3d0bc9321c067c78b48a96bfb14026bf0a5449e058e2b15254c570d2"


def verify_prior_baselines_byte_stable() -> Dict[str, Any]:
    v52_sha = hashlib.sha256(V52_CONTRACT_PATH.read_bytes()).hexdigest()
    v53_sha = hashlib.sha256(V53_CONTRACT_PATH.read_bytes()).hexdigest()
    if v52_sha != V52_BASELINE_SHA256:
        raise ValueError(f"v52 baseline drift: {v52_sha} != {V52_BASELINE_SHA256}")
    if v53_sha != V53_BASELINE_SHA256:
        raise ValueError(f"v53 baseline drift: {v53_sha} != {V53_BASELINE_SHA256}")
    return {
        "v52_sha256": v52_sha,
        "v52_byte_stable": True,
        "v53_sha256": v53_sha,
        "v53_byte_stable": True,
    }


def verify_pinned_manifest_v54(fixtures_dir: Path = FIXTURES_DIR_V54) -> Dict[str, Any]:
    manifest = json.loads((fixtures_dir / "corpus_manifest_v54.json").read_text(encoding="utf-8"))
    fname = "strict_unicode_probes_v54.json"
    expected = manifest[fname]
    raw = (fixtures_dir / fname).read_bytes()
    actual_sha = hashlib.sha256(raw).hexdigest()
    data = json.loads(raw.decode("utf-8"))
    actual_cases = sum(len(b["cases"]) for b in data["batches"])
    actual_fams = sorted({b["family"] for b in data["batches"]})
    if actual_sha != expected["sha256"]:
        raise ValueError(f"Pinned SHA-256 mismatch for {fname}: {actual_sha} != {expected['sha256']}")
    if actual_cases != expected["case_count"]:
        raise ValueError(f"Pinned case_count mismatch for {fname}: {actual_cases} != {expected['case_count']}")
    if actual_fams != sorted(expected["families"]):
        raise ValueError(f"Pinned families mismatch for {fname}: {actual_fams} != {expected['families']}")
    return {
        "manifest_version": manifest.get("manifest_version"),
        "verified": True,
        "file": fname,
        "sha256": actual_sha,
        "bytes": len(raw),
        "case_count": actual_cases,
        "families": actual_fams,
    }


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


def evaluate_batches_strict_v54(
    split_data: Dict[str, Any],
    batch_runner: Callable[[Sequence[UnlabeledFieldSpec]], List[StaticMapResult]],
    *,
    label: str,
) -> Dict[str, Any]:
    """Evaluate split with strict 1-to-1 cardinality enforcement (never silently drops rows)."""
    records: List[Dict[str, Any]] = []
    by_family: Dict[str, List[Dict[str, Any]]] = {}

    tracemalloc.start()
    t0 = time.perf_counter_ns()
    for batch in split_data["batches"]:
        batch_id = batch["batch_id"]
        family = batch["family"]
        cases = batch["cases"]
        specs = [_case_to_spec(c) for c in cases]
        results = batch_runner(specs)
        if len(results) != len(cases):
            raise ValueError(
                f"Batch {batch_id!r} result cardinality mismatch for {label}: "
                f"expected {len(cases)}, got {len(results)}"
            )
        for idx, (case, res) in enumerate(zip(cases, results, strict=True)):
            rec = {
                "batch_id": batch_id,
                "source_family": family,
                "case_index": idx,
                "source_key_repr": repr(case["source_key"]),
                "expected_status": case["expected_status"],
                "expected_target": case["expected_target"],
                "predicted_status": res.status,
                "predicted_target": res.target,
                "reasons": list(res.reasons),
            }
            records.append(rec)
            by_family.setdefault(family, []).append(rec)
    elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
    _, peak_heap_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    ru_maxrss_kib: Optional[int] = None
    if resource is not None:
        raw_rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        ru_maxrss_kib = int(raw_rss // 1024) if sys.platform == "darwin" else int(raw_rss)

    def summarize(recs: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
        total = len(recs)
        exact = 0
        exp_mapped = 0
        exp_non = 0
        pred_mapped = 0
        true_auto = 0
        false_auto = 0
        safe_non = 0
        mismatches: List[Dict[str, Any]] = []
        for r in recs:
            es, et = r["expected_status"], r["expected_target"]
            ps, pt = r["predicted_status"], r["predicted_target"]
            if es == "MAPPED":
                exp_mapped += 1
            else:
                exp_non += 1
                if ps != "MAPPED":
                    safe_non += 1
            if ps == "MAPPED":
                pred_mapped += 1
                if es == "MAPPED" and pt == et:
                    true_auto += 1
                else:
                    false_auto += 1
            if ps == es and pt == et:
                exact += 1
            else:
                mismatches.append(r)
        upper95 = binomial_one_sided_upper_bound(false_auto, pred_mapped, alpha=0.05)
        return {
            "total_cases": total,
            "exact_match_count": exact,
            "expected_mapped": exp_mapped,
            "auto_map_numerator_false": false_auto,
            "auto_map_denominator_total": pred_mapped,
            "true_auto_mappings": true_auto,
            "binomial_one_sided_upper_error_bound_95": round(upper95, 6) if upper95 is not None else None,
            "selective_coverage": round(pred_mapped / total, 6) if total else 0.0,
            "mappable_recall": round(true_auto / exp_mapped, 6) if exp_mapped else 1.0,
            "selective_precision": round(true_auto / pred_mapped, 6) if pred_mapped else None,
            "abstention_safety_rate": round(safe_non / exp_non, 6) if exp_non else 1.0,
            "remaining_mismatch_count": len(mismatches),
            "remaining_mismatches": mismatches,
        }

    return {
        "label": label,
        "summary": summarize(records),
        "by_family": {fam: summarize(recs) for fam, recs in sorted(by_family.items())},
        "elapsed_ms": round(elapsed_ms, 4),
        "peak_heap_bytes": int(peak_heap_bytes),
        "peak_rss_kib": ru_maxrss_kib,
    }


def build_programmatic_surrogate_split() -> Dict[str, Any]:
    """Programmatic lone UTF-16 surrogate probes (cannot be stored in strict UTF-8 JSON)."""
    batches = []
    for name, ch in [("high_surrogate_ud800", "\ud800"), ("low_surrogate_udfff", "\udfff")]:
        for pos, key in [
            ("leading", ch + "temp_celsius"),
            ("trailing", "temp_celsius" + ch),
            ("replace_sep", "temp" + ch + "celsius"),
            ("after_sep", "temp_" + ch + "celsius"),
        ]:
            batches.append({
                "batch_id": f"surrogate_{name}_{pos}",
                "family": "lone_surrogates",
                "cases": [{
                    "source_key": key,
                    "value_type": "float",
                    "unit": "degC",
                    "nullable": False,
                    "schema_version": "v2",
                    "sample_value_pattern": "22.5",
                    "expected_status": "REJECT",
                    "expected_target": None,
                }],
            })
        batches.append({
            "batch_id": f"surrogate_sibling_{name}",
            "family": "lone_surrogate_sibling_duplicate",
            "cases": [
                {
                    "source_key": "temp_celsius",
                    "value_type": "float",
                    "unit": "degC",
                    "nullable": False,
                    "schema_version": "v2",
                    "sample_value_pattern": "22.5",
                    "expected_status": "REJECT",
                    "expected_target": None,
                },
                {
                    "source_key": "temp_celsius" + ch,
                    "value_type": "float",
                    "unit": "degC",
                    "nullable": False,
                    "schema_version": "v2",
                    "sample_value_pattern": "22.5",
                    "expected_status": "REJECT",
                    "expected_target": None,
                },
            ],
        })
    return {
        "split_id": "v54_programmatic_surrogates",
        "alias_registry": {"registry_id": "v54_empty", "version": "1.0.0", "bindings": []},
        "batches": batches,
    }


def run_v54_differential_benchmark() -> Dict[str, Any]:
    baselines = verify_prior_baselines_byte_stable()
    m52 = verify_manifest_v52(FIXTURES_DIR_V52)
    m53 = verify_pinned_manifest_v53(FIXTURES_DIR_V53)
    m54 = verify_pinned_manifest_v54(FIXTURES_DIR_V54)

    datasets: Dict[str, Dict[str, Any]] = {
        "v54_strict_probes": json.loads((FIXTURES_DIR_V54 / "strict_unicode_probes_v54.json").read_text(encoding="utf-8")),
        "v54_programmatic_surrogates": build_programmatic_surrogate_split(),
        "v53_split_a": json.loads((FIXTURES_DIR_V53 / "unseen_split_a_v53.json").read_text(encoding="utf-8")),
        "v53_split_b": json.loads((FIXTURES_DIR_V53 / "unseen_split_b_v53.json").read_text(encoding="utf-8")),
        "v52_dev": json.loads((FIXTURES_DIR_V52 / "dev_families_v52.json").read_text(encoding="utf-8")),
        "v52_holdout": json.loads((FIXTURES_DIR_V52 / "holdout_families_v52.json").read_text(encoding="utf-8")),
    }

    report: Dict[str, Any] = {
        "benchmark_version": "tck_v54_strict_unicode_differential_benchmark",
        "environment": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "sys_flags_optimize": sys.flags.optimize,
        },
        "baseline_byte_stability": baselines,
        "manifests": {"v52": m52, "v53": m53, "v54": m54},
        "datasets": {},
        "coverage_cost_v54_vs_v53": {},
    }

    for ds_name, ds_data in datasets.items():
        reg = _build_alias_registry(ds_data["alias_registry"])
        report["datasets"][ds_name] = {}
        for ver in ("52.0.0", "53.0.0", "54.0.0"):
            mapper = SafeStaticMapperV25(alias_registry=reg, evaluator_version=ver)
            report["datasets"][ds_name][ver] = evaluate_batches_strict_v54(
                ds_data,
                mapper.map_batch,
                label=f"{ds_name}@{ver}",
            )
        s53 = report["datasets"][ds_name]["53.0.0"]["summary"]
        s54 = report["datasets"][ds_name]["54.0.0"]["summary"]
        report["coverage_cost_v54_vs_v53"][ds_name] = {
            "false_auto_v53": s53["auto_map_numerator_false"],
            "false_auto_v54": s54["auto_map_numerator_false"],
            "total_auto_v53": s53["auto_map_denominator_total"],
            "total_auto_v54": s54["auto_map_denominator_total"],
            "true_auto_v53": s53["true_auto_mappings"],
            "true_auto_v54": s54["true_auto_mappings"],
            "true_auto_loss": s53["true_auto_mappings"] - s54["true_auto_mappings"],
            "selective_coverage_delta": round(s54["selective_coverage"] - s53["selective_coverage"], 6),
            "remaining_mismatches_v54": s54["remaining_mismatch_count"],
        }

    return report


def main() -> int:
    report = run_v54_differential_benchmark()
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
