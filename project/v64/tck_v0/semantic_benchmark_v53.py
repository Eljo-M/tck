"""TCK v53 Unseen Source-Family Semantic Benchmark & Clopper-Pearson Error Bound Evaluator (100% stdlib).

Evaluates the byte-stable v52 baseline (`SafeStaticMapperV25`, `evaluator_version="52.0.0"`)
and optional v53 revision (`evaluator_version="53.0.0"`) on two frozen, genuinely unseen
splits keyed by source family (`fixtures_v53/unseen_split_a_v53.json` and
`fixtures_v53/unseen_split_b_v53.json`).
"""

from __future__ import annotations

import hashlib
import json
import math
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
from tck_v0.semantic_contract_v4 import UnlabeledFieldSpec
from tck_v0.semantic_contract_v7 import TypedAliasBinding, TypedAliasRegistry
from tck_v0.static_mapper_v25 import EVALUATOR_SEMANTICS_BY_VERSION, SafeStaticMapperV25

STATUSES: Tuple[str, ...] = ("MAPPED", "ABSTAIN", "REJECT")
FIXTURES_DIR_V53 = Path(__file__).resolve().parent / "fixtures_v53"
V52_CONTRACT_PATH = Path(__file__).resolve().parent / "semantic_contract_v52.py"
V52_BASELINE_SHA256 = "412ef23c9e13af209afd71dd1fc3b762f92921fdbcca6abae19f3b966f2e5365"


def binomial_one_sided_upper_bound(
    errors: int,
    trials: int,
    alpha: float = 0.05,
) -> Optional[float]:
    """Exact Clopper-Pearson one-sided (1 - alpha) upper bound on error rate p.

    Solves sum_{i=0}^{errors} C(trials, i) * p^i * (1 - p)^(trials - i) = alpha.
    Returns None when trials == 0, 1.0 when errors >= trials.
    """
    if trials <= 0:
        return None
    if errors < 0:
        raise ValueError("errors must be >= 0")
    if errors >= trials:
        return 1.0
    if errors == 0:
        return 1.0 - (alpha ** (1.0 / trials))

    def lower_tail_cdf(p: float) -> float:
        q = 1.0 - p
        total = 0.0
        for i in range(errors + 1):
            total += math.comb(trials, i) * (p ** i) * (q ** (trials - i))
        return total

    lo = errors / trials
    hi = 1.0
    for _ in range(80):
        mid = 0.5 * (lo + hi)
        if lower_tail_cdf(mid) > alpha:
            lo = mid
        else:
            hi = mid
    return hi


def verify_v52_byte_stability() -> Dict[str, Any]:
    actual_sha = hashlib.sha256(V52_CONTRACT_PATH.read_bytes()).hexdigest()
    if actual_sha != V52_BASELINE_SHA256:
        raise ValueError(
            f"v52 baseline modified! expected {V52_BASELINE_SHA256}, got {actual_sha}"
        )
    return {
        "file": "tck_v0/semantic_contract_v52.py",
        "sha256": actual_sha,
        "byte_stable": True,
    }


def verify_pinned_manifest_v53(fixtures_dir: Path = FIXTURES_DIR_V53) -> Dict[str, Any]:
    manifest = json.loads((fixtures_dir / "corpus_manifest_v53.json").read_text(encoding="utf-8"))
    verified: Dict[str, Any] = {
        "manifest_version": manifest.get("manifest_version"),
        "verified": True,
        "files": {},
    }
    for fname in ("unseen_split_a_v53.json", "unseen_split_b_v53.json"):
        expected = manifest[fname]
        fpath = fixtures_dir / fname
        raw = fpath.read_bytes()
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
        verified["files"][fname] = {
            "sha256": actual_sha,
            "bytes": len(raw),
            "case_count": actual_cases,
            "families": actual_fams,
        }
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


def _empty_confusion() -> Dict[str, Dict[str, int]]:
    return {exp: {pred: 0 for pred in STATUSES} for exp in STATUSES}


def _summarize_records(records: Sequence[Dict[str, Any]], alpha: float = 0.05) -> Dict[str, Any]:
    conf = _empty_confusion()
    total = len(records)
    exact_correct = 0
    expected_mapped = 0
    expected_non_mapped = 0
    predicted_mapped = 0
    true_auto_mappings = 0
    false_auto_mappings = 0
    non_mapped_safe = 0
    false_auto_records: List[Dict[str, Any]] = []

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
                false_auto_records.append(rec)

        if pred_s == exp_s and pred_t == exp_t:
            exact_correct += 1

    upper_bound = binomial_one_sided_upper_bound(false_auto_mappings, predicted_mapped, alpha=alpha)
    selective_coverage = predicted_mapped / total if total else 0.0
    mappable_recall = true_auto_mappings / expected_mapped if expected_mapped else 1.0
    selective_precision = true_auto_mappings / predicted_mapped if predicted_mapped > 0 else None
    abstention_safety = non_mapped_safe / expected_non_mapped if expected_non_mapped else 1.0

    return {
        "total_cases": total,
        "exact_match_count": exact_correct,
        "exact_match_accuracy": round(exact_correct / total, 6) if total else 0.0,
        "expected_mapped": expected_mapped,
        "expected_non_mapped": expected_non_mapped,
        "auto_map_numerator_false": false_auto_mappings,
        "auto_map_denominator_total": predicted_mapped,
        "true_auto_mappings": true_auto_mappings,
        "observed_false_auto_rate": round(false_auto_mappings / predicted_mapped, 6) if predicted_mapped else None,
        "binomial_one_sided_upper_error_bound_95": round(upper_bound, 6) if upper_bound is not None else None,
        "binomial_bound_assumptions": {
            "method": "exact_clopper_pearson_one_sided_upper",
            "alpha": alpha,
            "confidence_level": 1.0 - alpha,
            "model": "i.i.d. Bernoulli auto-map error trials with fixed non-adaptive sample size n=auto_map_denominator_total",
            "caveat": "Fields within a batch share duplicate/1-to-1 coupling, so strict independence is an approximation; bound is a nominal reference.",
        },
        "selective_coverage": round(selective_coverage, 6),
        "mappable_recall": round(mappable_recall, 6),
        "selective_precision": round(selective_precision, 6) if selective_precision is not None else None,
        "abstention_safety_rate": round(abstention_safety, 6),
        "confusion_matrix": conf,
        "false_auto_records": false_auto_records,
    }


def evaluate_split_v53(
    split_data: Dict[str, Any],
    evaluator_version: str,
) -> Dict[str, Any]:
    reg = _build_alias_registry(split_data["alias_registry"])
    mapper = SafeStaticMapperV25(alias_registry=reg, evaluator_version=evaluator_version)

    records: List[Dict[str, Any]] = []
    by_family: Dict[str, List[Dict[str, Any]]] = {}

    tracemalloc.start()
    t0 = time.perf_counter_ns()
    for batch in split_data["batches"]:
        batch_id = batch["batch_id"]
        family = batch["family"]
        cases = batch["cases"]
        specs = [_case_to_spec(c) for c in cases]
        results: List[StaticMapResult] = mapper.map_batch(specs)
        for idx, (case, res) in enumerate(zip(cases, results)):
            rec = {
                "batch_id": batch_id,
                "source_family": family,
                "case_index": idx,
                "source_key": case["source_key"],
                "value_type": case["value_type"],
                "unit": case["unit"],
                "nullable": case["nullable"],
                "schema_version": case["schema_version"],
                "sample_value_pattern": case["sample_value_pattern"],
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

    per_family = {
        fam: _summarize_records(recs) for fam, recs in sorted(by_family.items())
    }
    return {
        "split_id": split_data["split_id"],
        "evaluator_version": evaluator_version,
        "evaluator_semantics": mapper.evaluator_semantics,
        "summary": _summarize_records(records),
        "by_family": per_family,
        "predictions": records,
        "elapsed_ms": round(elapsed_ms, 4),
        "peak_heap_bytes": int(peak_heap_bytes),
        "peak_rss_kib": ru_maxrss_kib,
    }


def _coverage_cost_delta(before: Dict[str, Any], after: Dict[str, Any]) -> Dict[str, Any]:
    b_sum = before["summary"]
    a_sum = after["summary"]
    by_family_delta: Dict[str, Any] = {}
    for fam in sorted(before["by_family"].keys()):
        bf = before["by_family"][fam]
        af = after["by_family"][fam]
        by_family_delta[fam] = {
            "false_auto_before": bf["auto_map_numerator_false"],
            "false_auto_after": af["auto_map_numerator_false"],
            "total_auto_before": bf["auto_map_denominator_total"],
            "total_auto_after": af["auto_map_denominator_total"],
            "true_auto_before": bf["true_auto_mappings"],
            "true_auto_after": af["true_auto_mappings"],
            "selective_coverage_delta": round(af["selective_coverage"] - bf["selective_coverage"], 6),
            "mappable_recall_delta": round(af["mappable_recall"] - bf["mappable_recall"], 6),
        }
    return {
        "false_auto_before": b_sum["auto_map_numerator_false"],
        "false_auto_after": a_sum["auto_map_numerator_false"],
        "total_auto_before": b_sum["auto_map_denominator_total"],
        "total_auto_after": a_sum["auto_map_denominator_total"],
        "true_auto_before": b_sum["true_auto_mappings"],
        "true_auto_after": a_sum["true_auto_mappings"],
        "true_auto_loss": b_sum["true_auto_mappings"] - a_sum["true_auto_mappings"],
        "selective_coverage_delta": round(a_sum["selective_coverage"] - b_sum["selective_coverage"], 6),
        "mappable_recall_delta": round(a_sum["mappable_recall"] - b_sum["mappable_recall"], 6),
        "by_family": by_family_delta,
    }


def run_v53_evaluation(
    fixtures_dir: Path = FIXTURES_DIR_V53,
    splits: Sequence[str] = ("split_a", "split_b"),
    versions: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    v52_check = verify_v52_byte_stability()
    manifest_info = verify_pinned_manifest_v53(fixtures_dir)

    split_files = {
        "split_a": fixtures_dir / "unseen_split_a_v53.json",
        "split_b": fixtures_dir / "unseen_split_b_v53.json",
    }
    selected_versions = list(versions) if versions is not None else (
        ["52.0.0", "53.0.0"] if "53.0.0" in EVALUATOR_SEMANTICS_BY_VERSION else ["52.0.0"]
    )

    report: Dict[str, Any] = {
        "benchmark_version": "tck_v53_unseen_source_family_evaluation",
        "environment": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "sys_flags_optimize": sys.flags.optimize,
        },
        "v52_byte_stability": v52_check,
        "pinned_manifest": manifest_info,
        "evaluations": {},
        "coverage_cost": {},
    }

    for sp_name in splits:
        sp_data = json.loads(split_files[sp_name].read_text(encoding="utf-8"))
        report["evaluations"][sp_name] = {}
        for ver in selected_versions:
            report["evaluations"][sp_name][ver] = evaluate_split_v53(sp_data, ver)
        if "52.0.0" in selected_versions and "53.0.0" in selected_versions:
            report["coverage_cost"][sp_name] = _coverage_cost_delta(
                report["evaluations"][sp_name]["52.0.0"],
                report["evaluations"][sp_name]["53.0.0"],
            )

    return report


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = list(argv) if argv is not None else sys.argv[1:]
    splits = tuple(args) if args else ("split_a", "split_b")
    report = run_v53_evaluation(splits=splits)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
