"""Hardened Semantic Contract v35 (General-Logic Hardening for Blank Values, Scope, and External Units, 100% stdlib).

Extends v34 with three principled, general-logic fixes discovered on the independent
160-row building energy meter holdout while preserving all v0-v34 safety guarantees:

1. Blank sample value rejection (global hard error):
   - Empty (`""`) and whitespace-only (`"   "`) `sample_value_pattern` values are
     consistently rejected with `blank_sample_value` BEFORE candidate evaluation,
     closing the v6 `""` bypass that could confidently map blank-valued alias fields.
2. Namespace scope precedence over out-of-scope target rejection:
   - When a field inside a scoped namespace (`effective_ns_allowed is not None`) has
     single-target lexical identity match to a target disallowed by that namespace's
     contract, return `ABSTAIN` (`namespace_intersection_disallowed:...`) rather than
     falsely hard-rejecting against an out-of-scope target.
3. External/unregistered physical unit on non-alias derived quantities:
   - When a non-alias field has a single primary-stem lexical match whose ONLY error is
     `unit_mismatch` with an external unit outside `DIMENSION_UNIT_TABLE_V9` (not a known
     physical unit in time/temperature/pressure and not `"none"`) AND contains unsupported
     intent tokens outside that target's vocabulary, return `ABSTAIN`
     (`external_unit_derived_quantity:...`). Registered aliases and all known physical
     unit contradictions remain hard `REJECT`.

Zero fixture-string branching, zero `assert` statements (identical under `-B -S` and `-B -S -O`).
"""

from __future__ import annotations

from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Tuple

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
    NEUTRAL_STRUCTURAL_TOKENS_V6,
    QUALIFIER_STEMS_V6,
    NamespaceContract,
    validate_sample_and_unit_v6,
)
from tck_v0.semantic_contract_v7 import (
    EMPTY_ALIAS_REGISTRY,
    PRIMARY_IDENTITY_STEMS_V7,
    TypedAliasRegistry,
    _has_primary_stem_v7,
    _normalize_source_identity,
    _parse_namespace_chain_and_leaf,
)
from tck_v0.semantic_contract_v9 import (
    DIMENSION_UNIT_TABLE_V9,
    UNIT_TO_DIMENSION_V9,
    check_mapping_contract_v9,
    find_key_unit_errors_v9,
)
from tck_v0.semantic_contract_v17 import (
    validate_namespace_contracts_v17,
    validate_target_list_v17,
)
from tck_v0.semantic_contract_v24 import eval_target_regex_evidence_v24
from tck_v0.semantic_contract_v34 import _binding_matches_identity_v34

# Dynamically derived from DIMENSION_UNIT_TABLE_V9 + UNIT_TO_DIMENSION_V9 + "none"
KNOWN_PHYSICAL_UNITS_V35: FrozenSet[str] = frozenset(
    {"none"}
    | set(UNIT_TO_DIMENSION_V9.keys())
    | {u for dim_table in DIMENSION_UNIT_TABLE_V9.values() for u in dim_table.values()}
)


def infer_static_contract_v35(
    spec: UnlabeledFieldSpec,
    allowed_targets: Optional[Any] = None,
    namespace_contracts: Any = DEFAULT_STRUCTURAL_NAMESPACES,
    alias_registry: TypedAliasRegistry = EMPTY_ALIAS_REGISTRY,
    regex_evaluator: Optional[RegexEvaluator] = None,
) -> ContractDecision:
    """Infer static contract decision with hardened blank-value, namespace-scope, and external-unit logic."""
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
    if not isinstance(spec.sample_value_pattern, str) or not spec.sample_value_pattern.strip():
        global_hard.append("blank_sample_value")
    if spec.schema_version not in COMPATIBLE_VERSIONS:
        global_hard.append(f"incompatible_version:{spec.schema_version}")
    sample_err = validate_sample_and_unit_v6(spec.sample_value_pattern, spec.value_type, spec.unit)
    if sample_err is not None:
        global_hard.append(sample_err)

    ns_map = {nc.name.lower(): nc for nc in validated_ns}
    ns_segs, leaf_tokens, effective_ns_allowed, ns_err = _parse_namespace_chain_and_leaf(
        spec.source_key, ns_map
    )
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

    identity_matched_targets: List[str] = []
    alias_matched_targets: List[str] = []
    regex_matched_targets: List[str] = []
    for target_name in IOT_CONTRACTS:
        primary_hit = _has_primary_stem_v7(leaf_tokens, target_name)
        alias_identity_hit = any(
            b.target == target_name and _binding_matches_identity_v34(b, ns_segs, leaf_tokens)
            for b in alias_registry.bindings
        )
        pos_regex, _ = _regex_eval(spec.sample_value_pattern, target_name)
        if alias_identity_hit:
            alias_matched_targets.append(target_name)
        if pos_regex:
            regex_matched_targets.append(target_name)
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

    single_target = identity_matched_targets[0]
    if single_target not in per_target_rejects:
        return ContractDecision("ABSTAIN", (f"out_of_scope_target:{single_target}",))

    # Namespace scope check: if the active namespace explicitly disallows `single_target`,
    # treat as out-of-scope abstention rather than a hard contract violation on a disallowed target.
    if (
        single_target not in alias_matched_targets
        and effective_ns_allowed is not None
        and single_target not in effective_ns_allowed
    ):
        return ContractDecision(
            "ABSTAIN",
            (f"namespace_intersection_disallowed:{'.'.join(ns_segs)}_does_not_allow_{single_target}",),
        )

    target_reasons = tuple(sorted(set(per_target_rejects[single_target])))

    # External/unregistered unit on a non-alias derived key with unsupported intent tokens -> ABSTAIN
    if (
        single_target not in alias_matched_targets
        and single_target not in regex_matched_targets
        and target_reasons
        and all(r.startswith("unit_mismatch:") for r in target_reasons)
        and spec.unit not in KNOWN_PHYSICAL_UNITS_V35
    ):
        allowed_vocab = (
            set(PRIMARY_IDENTITY_STEMS_V7[single_target])
            | set(QUALIFIER_STEMS_V6[single_target])
            | set(NEUTRAL_STRUCTURAL_TOKENS_V6)
        )
        unsupported_tokens = [
            t for t in leaf_tokens if (t not in allowed_vocab) and (not t.isdigit())
        ]
        if unsupported_tokens:
            return ContractDecision(
                "ABSTAIN",
                (f"external_unit_derived_quantity:{spec.unit}_for_{single_target}",),
            )

    return ContractDecision("REJECT", target_reasons)


def map_schema_batch_v35(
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
                infer_static_contract_v35(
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
    "KNOWN_PHYSICAL_UNITS_V35",
    "infer_static_contract_v35",
    "map_schema_batch_v35",
]
