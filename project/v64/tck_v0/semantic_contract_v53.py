"""Hardened Semantic Contract v53 (Physical Domain Bound Guard, 100% stdlib).

Minimal, source-level extension of byte-stable v52 fixing unsafe false automatic mappings
discovered on frozen unseen Split A (`fixtures_v53/unseen_split_a_v53.json`) without
modifying v52 and without inspecting Split B prior to implementation:

- Enforces strict physical lower bounds when a candidate maps to a physical quantity
  with a numeric `sample_value_pattern`:
  * `temp_celsius`: must be finite and >= -273.15 (absolute zero in degC)
  * `pressure_kpa`: must be finite and >= 0.0 (non-negative absolute pressure in kPa)
  * `latency_ms`: must be finite and >= 0.0 (non-negative duration in ms)
  * `recorded_utc`: if numeric epoch seconds, must be finite and >= 0.0
- Violations emit a hard `REJECT` (`physical_bound_violation:...`) instead of `ALLOW`.

Zero fixture-string branching, zero `assert` statements (identical under `-B -S` and `-B -S -O`).
"""

from __future__ import annotations

import math
from typing import Any, Dict, List, Optional, Sequence, Tuple

from tck_v0.regex_evaluator_context import RegexEvaluator, resolve_regex_evaluator
from tck_v0.semantic_contract import IOT_CANONICAL_FIELDS, ContractDecision
from tck_v0.semantic_contract_v4 import UnlabeledFieldSpec
from tck_v0.semantic_contract_v6 import DEFAULT_STRUCTURAL_NAMESPACES
from tck_v0.semantic_contract_v7 import EMPTY_ALIAS_REGISTRY, TypedAliasRegistry
from tck_v0.semantic_contract_v17 import (
    validate_namespace_contracts_v17,
    validate_target_list_v17,
)
from tck_v0.semantic_contract_v24 import eval_target_regex_evidence_v24
from tck_v0.semantic_contract_v52 import (
    infer_static_contract_v52,
    normalize_source_identity_v52,
)

# Strict physical lower bounds for canonical numeric targets.
PHYSICAL_LOWER_BOUNDS_V53: Dict[str, Tuple[float, str]] = {
    "temp_celsius": (-273.15, "temp_celsius_below_absolute_zero"),
    "pressure_kpa": (0.0, "pressure_kpa_negative"),
    "latency_ms": (0.0, "latency_ms_negative"),
    "recorded_utc": (0.0, "recorded_utc_negative_epoch"),
}


def check_physical_domain_bound_v53(
    target: str,
    sample_value_pattern: str,
) -> Optional[str]:
    """Return a rejection reason if numeric sample violates target's physical lower bound."""
    bound_info = PHYSICAL_LOWER_BOUNDS_V53.get(target)
    if bound_info is None:
        return None
    if not isinstance(sample_value_pattern, str):
        return None
    raw = sample_value_pattern.strip()
    if not raw:
        return None
    try:
        val = float(raw)
    except ValueError:
        return None
    if not math.isfinite(val):
        return f"physical_bound_violation:{target}_non_finite"
    min_val, label = bound_info
    if val < min_val:
        return f"physical_bound_violation:{label}"
    return None


def infer_static_contract_v53(
    spec: UnlabeledFieldSpec,
    allowed_targets: Optional[Any] = None,
    namespace_contracts: Any = DEFAULT_STRUCTURAL_NAMESPACES,
    alias_registry: TypedAliasRegistry = EMPTY_ALIAS_REGISTRY,
    regex_evaluator: Optional[RegexEvaluator] = None,
) -> ContractDecision:
    """Infer static contract decision with physical lower-bound enforcement."""
    dec = infer_static_contract_v52(
        spec,
        allowed_targets=allowed_targets,
        namespace_contracts=namespace_contracts,
        alias_registry=alias_registry,
        regex_evaluator=regex_evaluator,
    )
    if dec.decision == "ALLOW" and dec.inferred_target is not None:
        bound_err = check_physical_domain_bound_v53(
            dec.inferred_target,
            spec.sample_value_pattern,
        )
        if bound_err is not None:
            return ContractDecision("REJECT", (bound_err,), inferred_target=None)
    return dec


def map_schema_batch_v53(
    specs: Sequence[UnlabeledFieldSpec],
    allowed_targets: Optional[Any] = None,
    namespace_contracts: Any = DEFAULT_STRUCTURAL_NAMESPACES,
    alias_registry: TypedAliasRegistry = EMPTY_ALIAS_REGISTRY,
    regex_evaluator: Optional[RegexEvaluator] = None,
) -> List[ContractDecision]:
    """Batch schema mapping preserving v52 normalized duplicate guard + v53 physical bounds."""
    validated_targets: Tuple[str, ...] = (
        validate_target_list_v17(allowed_targets, field_path="canonical_fields")
        if allowed_targets is not None
        else IOT_CANONICAL_FIELDS
    )
    validated_ns = validate_namespace_contracts_v17(namespace_contracts)
    _regex_eval = resolve_regex_evaluator(regex_evaluator, eval_target_regex_evidence_v24)

    source_to_indices: Dict[str, List[int]] = {}
    for idx, spec in enumerate(specs):
        norm_key = normalize_source_identity_v52(spec.source_key)
        if norm_key:
            source_to_indices.setdefault(norm_key, []).append(idx)

    duplicate_indices: Dict[int, str] = {}
    for norm_key, idxs in source_to_indices.items():
        if len(idxs) > 1:
            for i in idxs:
                duplicate_indices[i] = norm_key

    resolved: List[ContractDecision] = []
    for idx, spec in enumerate(specs):
        if idx in duplicate_indices:
            resolved.append(
                ContractDecision(
                    "REJECT",
                    (f"duplicate_source_identity:{duplicate_indices[idx]}",),
                    inferred_target=None,
                )
            )
        else:
            resolved.append(
                infer_static_contract_v53(
                    spec,
                    allowed_targets=validated_targets,
                    namespace_contracts=validated_ns,
                    alias_registry=alias_registry,
                    regex_evaluator=_regex_eval,
                )
            )

    target_to_indices: Dict[str, List[int]] = {}
    for idx, dec in enumerate(resolved):
        if dec.decision == "ALLOW" and dec.inferred_target is not None:
            if dec.inferred_target not in validated_targets:
                resolved[idx] = ContractDecision(
                    "REJECT",
                    (f"disallowed_target:{dec.inferred_target}",),
                    inferred_target=None,
                )
            else:
                target_to_indices.setdefault(dec.inferred_target, []).append(idx)

    for target, idxs in target_to_indices.items():
        if len(idxs) > 1:
            keys = ",".join(specs[i].source_key for i in idxs)
            for i in idxs:
                resolved[i] = ContractDecision(
                    "ABSTAIN",
                    (f"global_one_to_one_conflict:{target}:[{keys}]",),
                    inferred_target=None,
                )

    return resolved


__all__ = [
    "PHYSICAL_LOWER_BOUNDS_V53",
    "check_physical_domain_bound_v53",
    "infer_static_contract_v53",
    "map_schema_batch_v53",
]
