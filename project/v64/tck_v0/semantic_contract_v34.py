"""Hardened Semantic Contract v34 (Abstention vs Hard-Conflict Calibration, 100% stdlib).

Resolves the REJECT vs ABSTAIN discrepancy at the model source while preserving all
v0-v24 safety invariants (unit contradictions, duplicate identity rejection, optionality,
type/pattern contradictions, namespace scoping, and ContextVar/explicit evaluator isolation):

1. Global hard errors (blank identity, malformed namespace, incompatible version,
   invalid sample/type/calendar, ambiguous coexisting units, key-embedded unit conflicts)
   and batch-level duplicate source identities ALWAYS return `REJECT`.
2. When every candidate target rejects an unlabeled field with zero `ALLOW` and zero
   `ABSTAIN` candidates:
   - Priority key-unit / coexisting-unit conflicts ALWAYS return `REJECT`.
   - Single-target positive identity (primary stem, namespace+leaf alias identity, or
     positive sample regex) violating that target's hard contract ALWAYS returns `REJECT`
     with that target's exact hard-error reasons.
   - Multi-target positive identity overlap (`>= 2` canonical targets) without a hard
     key-unit conflict returns `ABSTAIN` (`ambiguous_multi_identity:<targets>`).
   - Zero positive identity evidence (`0` canonical targets) returns `ABSTAIN`
     (`unknown_unmatched_term:no_canonical_identity_for_<source_key>`), distinguishing
     absence of evidence from genuine hard conflicts.
   - Single-target identity whose target is narrowed out of `allowed_targets` returns
     `ABSTAIN` (`out_of_scope_target:<target>`).

Zero fixture-string branching, zero `assert` statements (identical under `-B -S` and `-B -S -O`).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence, Tuple

from tck_v0.regex_evaluator_context import RegexEvaluator, resolve_regex_evaluator
from tck_v0.semantic_contract import (
    COMPATIBLE_VERSIONS,
    IOT_CANONICAL_FIELDS,
    IOT_CONTRACTS,
    ContractDecision,
)
from tck_v0.semantic_contract_v4 import UnlabeledFieldSpec, tokenize_key_strict
from tck_v0.semantic_contract_v6 import (
    DEFAULT_STRUCTURAL_NAMESPACES,
    NamespaceContract,
    validate_sample_and_unit_v6,
)
from tck_v0.semantic_contract_v7 import (
    EMPTY_ALIAS_REGISTRY,
    TypedAliasBinding,
    TypedAliasRegistry,
    _has_primary_stem_v7,
    _normalize_source_identity,
    _parse_namespace_chain_and_leaf,
)
from tck_v0.semantic_contract_v9 import (
    UNIT_TO_DIMENSION_V9,
    check_mapping_contract_v9,
    find_key_unit_errors_v9,
)
from tck_v0.semantic_contract_v17 import (
    validate_namespace_contracts_v17,
    validate_target_list_v17,
)
from tck_v0.semantic_contract_v24 import eval_target_regex_evidence_v24


def _binding_matches_identity_v34(
    binding: TypedAliasBinding,
    ns_segs: Tuple[str, ...],
    leaf_tokens: Tuple[str, ...],
) -> bool:
    """Match an alias binding on structural identity (leaf tokens + namespace scope),
    independent of whether `value_type` or `unit` satisfies the contract.

    This ensures that a known registered alias carrying a contradictory unit or type
    is recognized as a single-target hard conflict (`REJECT`) rather than absence of evidence.
    """
    if binding.leaf_tokens != leaf_tokens:
        return False
    if binding.allowed_namespaces is not None:
        if not ns_segs or not all(seg in binding.allowed_namespaces for seg in ns_segs):
            return False
    return True


def infer_static_contract_v34(
    spec: UnlabeledFieldSpec,
    allowed_targets: Optional[Any] = None,
    namespace_contracts: Any = DEFAULT_STRUCTURAL_NAMESPACES,
    alias_registry: TypedAliasRegistry = EMPTY_ALIAS_REGISTRY,
    regex_evaluator: Optional[RegexEvaluator] = None,
) -> ContractDecision:
    """Infer static contract decision distinguishing absence of evidence / ambiguity from hard conflicts."""
    validated_targets: Tuple[str, ...] = (
        validate_target_list_v17(allowed_targets, field_path="canonical_fields")
        if allowed_targets is not None
        else IOT_CANONICAL_FIELDS
    )
    validated_ns = validate_namespace_contracts_v17(namespace_contracts)
    _regex_eval = resolve_regex_evaluator(regex_evaluator, eval_target_regex_evidence_v24)

    # 1. Global hard errors (always REJECT before per-target evaluation)
    global_hard: List[str] = []
    if not spec.source_key.strip() or not tokenize_key_strict(spec.source_key):
        global_hard.append("blank_source_identity")
    if spec.schema_version not in COMPATIBLE_VERSIONS:
        global_hard.append(f"incompatible_version:{spec.schema_version}")
    sample_err = validate_sample_and_unit_v6(spec.sample_value_pattern, spec.value_type, spec.unit)
    if sample_err is not None:
        global_hard.append(sample_err)

    ns_map = {nc.name.lower(): nc for nc in validated_ns}
    ns_segs, leaf_tokens, _, ns_err = _parse_namespace_chain_and_leaf(spec.source_key, ns_map)
    if not global_hard:
        if ns_err == "malformed_empty_namespace":
            global_hard.append("malformed_empty_namespace")
        elif not leaf_tokens:
            global_hard.append("blank_leaf_identity")
        elif spec.unit in UNIT_TO_DIMENSION_V9:
            global_hard.extend(find_key_unit_errors_v9(leaf_tokens, spec.unit, spec.source_key))

    if global_hard:
        return ContractDecision("REJECT", tuple(sorted(set(global_hard))))

    # 2. Per-target evaluation over validated candidate targets
    allowed: List[str] = []
    abstain_reasons: List[str] = []
    per_target_rejects: Dict[str, Tuple[str, ...]] = {}
    all_reject_reasons: List[str] = []

    for target_name in validated_targets:
        dec = check_mapping_contract_v9(
            spec,
            target_name,
            allowed_targets=validated_targets,
            namespace_contracts=validated_ns,
            alias_registry=alias_registry,
            regex_evaluator=_regex_eval,
        )
        if dec.decision == "ALLOW":
            allowed.append(target_name)
        elif dec.decision == "ABSTAIN":
            abstain_reasons.extend(dec.reasons)
        else:
            per_target_rejects[target_name] = dec.reasons
            all_reject_reasons.extend(dec.reasons)

    if len(allowed) == 1:
        return ContractDecision("ALLOW", (), inferred_target=allowed[0])
    if len(allowed) > 1:
        return ContractDecision(
            "ABSTAIN", (f"ambiguous_multiple_candidates:{','.join(sorted(allowed))}",)
        )
    if abstain_reasons:
        return ContractDecision("ABSTAIN", tuple(sorted(set(abstain_reasons))))

    # 3. Zero ALLOW and zero ABSTAIN: distinguish genuine hard conflicts from absence of evidence / ambiguity
    unique_rejects = sorted(set(all_reject_reasons))
    priority_rejects = [
        r
        for r in unique_rejects
        if r.startswith("ambiguous_coexisting_units:") or r.startswith("key_unit_conflict:")
    ]
    if priority_rejects:
        return ContractDecision("REJECT", tuple(priority_rejects))

    # Determine which canonical targets have positive identity evidence from key, alias, or sample regex
    identity_matched_targets: List[str] = []
    for target_name in IOT_CONTRACTS:
        primary_hit = _has_primary_stem_v7(leaf_tokens, target_name)
        alias_identity_hit = any(
            b.target == target_name and _binding_matches_identity_v34(b, ns_segs, leaf_tokens)
            for b in alias_registry.bindings
        )
        pos_regex, _ = _regex_eval(spec.sample_value_pattern, target_name)
        if primary_hit or alias_identity_hit or pos_regex:
            identity_matched_targets.append(target_name)

    identity_matched_targets = sorted(set(identity_matched_targets))

    if len(identity_matched_targets) >= 2:
        return ContractDecision(
            "ABSTAIN",
            (f"ambiguous_multi_identity:{','.join(identity_matched_targets)}",),
        )

    if len(identity_matched_targets) == 0:
        return ContractDecision(
            "ABSTAIN",
            (f"unknown_unmatched_term:no_canonical_identity_for_{spec.source_key}",),
        )

    # Single positive canonical target identified: check whether it is in scope and violated a hard contract
    single_target = identity_matched_targets[0]
    if single_target not in per_target_rejects:
        return ContractDecision("ABSTAIN", (f"out_of_scope_target:{single_target}",))

    return ContractDecision("REJECT", tuple(sorted(set(per_target_rejects[single_target]))))


def map_schema_batch_v34(
    specs: Sequence[UnlabeledFieldSpec],
    allowed_targets: Optional[Any] = None,
    namespace_contracts: Any = DEFAULT_STRUCTURAL_NAMESPACES,
    alias_registry: TypedAliasRegistry = EMPTY_ALIAS_REGISTRY,
    regex_evaluator: Optional[RegexEvaluator] = None,
) -> List[ContractDecision]:
    """Batch schema mapping preserving duplicate source identity rejection and 1-to-1 conflict abstention."""
    validated_targets: Tuple[str, ...] = (
        validate_target_list_v17(allowed_targets, field_path="canonical_fields")
        if allowed_targets is not None
        else IOT_CANONICAL_FIELDS
    )
    validated_ns = validate_namespace_contracts_v17(namespace_contracts)
    _regex_eval = resolve_regex_evaluator(regex_evaluator, eval_target_regex_evidence_v24)

    source_to_indices: Dict[str, List[int]] = {}
    for idx, spec in enumerate(specs):
        norm_key = _normalize_source_identity(spec.source_key)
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
                infer_static_contract_v34(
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
    "infer_static_contract_v34",
    "map_schema_batch_v34",
]
