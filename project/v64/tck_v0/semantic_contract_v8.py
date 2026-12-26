"""Hardened Semantic Contract v8 (final acceptance pass over v7).

Fixes the two remaining v7 custom registry defects while preserving all v3-v7 guarantees:
1. Complete typed binding matching (`_binding_matches_complete`):
   - Both own-target alias lookup AND cross-target alias conflict/overlap detection match on the
     COMPLETE typed tuple: (namespace scope, leaf_tokens, required_value_type, required_unit).
   - Disjoint scoped/typed bindings (e.g. `room.probeReading` degC -> `temp_celsius` and
     `inlet.probeReading` kPa -> `pressure_kpa`) coexist cleanly and are invariant to
     declaration order or adding unrelated namespaces/bindings.
   - Overlapping bindings for the exact same (namespace, leaf_tokens, value_type, unit) pointing
     to distinct targets are evaluated symmetrically (order-invariant) and ABSTAIN when
     unambiguous sample evidence is absent.
2. Dimension-aware key-embedded unit conflict detection BEFORE alias resolution:
   - Covers short and long physical unit tokens (`us`, `usec`, `micros`, `ns`, `nsec`, `s`, `sec`,
     `min`, `hr`, `pa`, `pascal`, `hpa`, `mpa`, `bar`, `mbar`, `psi`, `mmhg`, `atm`, `torr`,
     `f`, `degf`, `fahrenheit`, `k`, `degk`, `kelvin`, etc.) scoped to targets with concrete
     physical units (`expected_unit != "none"`).
   - Runs strictly BEFORE alias resolution so `api.latency_us` with declared `ms` is always
     hard-rejected (`key_unit_conflict`), never silently mapped by an alias.
"""

from __future__ import annotations

from typing import Dict, List, Optional, Sequence, Tuple

from tck_v0.semantic_contract import (
    COMPATIBLE_VERSIONS,
    IOT_CANONICAL_FIELDS,
    IOT_CONTRACTS,
    CanonicalContract,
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
    TypedAliasBinding,
    TypedAliasRegistry,
    _eval_target_regex_evidence_v7,
    _has_primary_stem_v7,
    _normalize_source_identity,
    _parse_namespace_chain_and_leaf,
)

# Physical unit tokens keyed by target expected_unit dimension.
# Checked strictly for targets whose expected_unit != "none" so region tokens like "us"
# in `us_site_zone` (expected_unit="none") are never misclassified as microseconds.
DIMENSION_UNIT_TOKENS_V8: Dict[str, Dict[str, str]] = {
    "ms": {
        "ms": "ms",
        "msec": "ms",
        "millis": "ms",
        "milliseconds": "ms",
        "us": "us",
        "usec": "us",
        "micros": "us",
        "microseconds": "us",
        "ns": "ns",
        "nsec": "ns",
        "nanos": "ns",
        "nanoseconds": "ns",
        "s": "s",
        "sec": "s",
        "secs": "s",
        "second": "s",
        "seconds": "s",
        "min": "min",
        "mins": "min",
        "minute": "min",
        "minutes": "min",
        "hr": "hr",
        "hrs": "hr",
        "hour": "hr",
        "hours": "hr",
    },
    "epoch_s": {
        "ms": "ms",
        "msec": "ms",
        "millis": "ms",
        "us": "us",
        "usec": "us",
        "micros": "us",
        "ns": "ns",
        "nsec": "ns",
        "nanos": "ns",
    },
    "degC": {
        "degc": "degC",
        "celsius": "degC",
        "c": "degC",
        "degf": "degF",
        "fahrenheit": "degF",
        "f": "degF",
        "kelvin": "K",
        "degk": "K",
        "k": "K",
    },
    "kPa": {
        "kpa": "kPa",
        "pascal": "Pa",
        "pascals": "Pa",
        "pa": "Pa",
        "hpa": "hPa",
        "mpa": "MPa",
        "bar": "bar",
        "mbar": "mbar",
        "psi": "psi",
        "mmhg": "mmHg",
        "atm": "atm",
        "torr": "torr",
    },
}


def _find_key_unit_conflicts_v8(leaf_tokens: Tuple[str, ...], expected_unit: str) -> List[str]:
    """Detect contradictory embedded unit tokens for targets with a concrete physical unit."""
    dim_map = DIMENSION_UNIT_TOKENS_V8.get(expected_unit)
    if not dim_map:
        return []
    conflicts: List[str] = []
    for tok in leaf_tokens:
        implied = dim_map.get(tok)
        if implied is not None and implied != expected_unit:
            conflicts.append(f"key_unit_conflict:token_{tok}({implied})!=expected_{expected_unit}")
    return conflicts


def _binding_matches_complete(
    binding: TypedAliasBinding,
    ns_segs: Tuple[str, ...],
    leaf_tokens: Tuple[str, ...],
    spec: UnlabeledFieldSpec,
) -> bool:
    """Match a TypedAliasBinding ONLY when leaf_tokens, namespace scope, value_type, and unit ALL agree."""
    if binding.leaf_tokens != leaf_tokens:
        return False
    if binding.required_value_type != spec.value_type:
        return False
    if binding.required_unit != spec.unit:
        return False
    if binding.allowed_namespaces is not None:
        if not ns_segs or not all(seg in binding.allowed_namespaces for seg in ns_segs):
            return False
    return True


def check_mapping_contract_v8(
    spec: UnlabeledFieldSpec,
    proposed_target: str,
    allowed_targets: Optional[Sequence[str]] = None,
    namespace_contracts: Sequence[NamespaceContract] = DEFAULT_STRUCTURAL_NAMESPACES,
    alias_registry: TypedAliasRegistry = EMPTY_ALIAS_REGISTRY,
) -> ContractDecision:
    """Validate (unlabeled spec -> proposed_target) under v8 contract rules."""
    if proposed_target not in IOT_CONTRACTS:
        return ContractDecision("REJECT", (f"unknown_target:{proposed_target}",))
    if allowed_targets is not None and proposed_target not in allowed_targets:
        return ContractDecision("REJECT", (f"disallowed_target:{proposed_target}",))

    all_tokens = tokenize_key_strict(spec.source_key)
    if not spec.source_key.strip() or not all_tokens:
        return ContractDecision("REJECT", ("blank_source_identity",))

    ns_map = {nc.name.lower(): nc for nc in namespace_contracts}
    ns_segs, leaf_tokens, effective_ns_allowed, ns_err = _parse_namespace_chain_and_leaf(
        spec.source_key, ns_map
    )
    if ns_err == "malformed_empty_namespace":
        return ContractDecision("REJECT", ("malformed_empty_namespace",))
    if not leaf_tokens:
        return ContractDecision("REJECT", ("blank_leaf_identity",))

    contract: CanonicalContract = IOT_CONTRACTS[proposed_target]
    hard_errors: List[str] = []

    # 1. Version compatibility (hard error)
    if spec.schema_version not in COMPATIBLE_VERSIONS:
        hard_errors.append(f"incompatible_version:{spec.schema_version}")

    # 2. Value type compatibility (hard error)
    if spec.value_type not in contract.allowed_types:
        hard_errors.append(f"type_mismatch:{spec.value_type}!=({','.join(contract.allowed_types)})")

    # 3. Sample value type, calendar validity, and unit-format agreement (hard error)
    sample_err = validate_sample_and_unit_v6(spec.sample_value_pattern, spec.value_type, spec.unit)
    if sample_err is not None:
        hard_errors.append(sample_err)

    # 4. Optionality compatibility (hard error)
    if contract.required and spec.nullable:
        hard_errors.append(f"optionality_violation:nullable_into_required:{proposed_target}")

    # 5. Concrete unit mismatch (hard error)
    if spec.unit != "unknown" and spec.unit != contract.expected_unit:
        hard_errors.append(f"unit_mismatch:{spec.unit}!={contract.expected_unit}")

    # 6. Key-embedded unit-scale conflict BEFORE alias resolution (e.g. api.latency_us on ms, pressurePascal on kPa)
    hard_errors.extend(_find_key_unit_conflicts_v8(leaf_tokens, contract.expected_unit))

    # 7. Target-specific sample regex validation (hard error on mismatch or CR/LF)
    pos_regex, contra_regex = _eval_target_regex_evidence_v7(spec.sample_value_pattern, proposed_target)
    if contra_regex:
        hard_errors.append(
            f"identity_pattern_contradiction:{spec.sample_value_pattern!r}_for_{proposed_target}"
        )

    # 8. Complete typed alias & primary-stem identity check across ALL canonical contracts
    own_alias_hit = any(
        b.target == proposed_target and _binding_matches_complete(b, ns_segs, leaf_tokens, spec)
        for b in alias_registry.bindings
    )
    primary_match = _has_primary_stem_v7(leaf_tokens, proposed_target)

    other_primary_matches: List[str] = []
    other_alias_matches: List[str] = []
    other_pos_regex_matches: List[str] = []

    for other_name in IOT_CONTRACTS:
        if other_name == proposed_target:
            continue
        o_pos, _ = _eval_target_regex_evidence_v7(spec.sample_value_pattern, other_name)
        if o_pos:
            other_pos_regex_matches.append(other_name)
        if _has_primary_stem_v7(leaf_tokens, other_name):
            other_primary_matches.append(other_name)
        if any(
            b.target == other_name and _binding_matches_complete(b, ns_segs, leaf_tokens, spec)
            for b in alias_registry.bindings
        ):
            other_alias_matches.append(other_name)

    other_identity_matches = sorted(set(other_primary_matches + other_alias_matches))

    # Hard key identity conflict: neither primary stem nor complete alias matches proposed_target,
    # while another target's primary stem or complete typed alias DOES match!
    if not primary_match and not own_alias_hit and other_identity_matches:
        hard_errors.append(
            f"key_identity_conflict:source_matches_{','.join(other_identity_matches)}_not_{proposed_target}"
        )
    if not primary_match and not own_alias_hit and not pos_regex and other_pos_regex_matches:
        hard_errors.append(
            f"sample_identity_conflict:sample_matches_{','.join(sorted(other_pos_regex_matches))}_not_{proposed_target}"
        )

    # HARD ERRORS ALWAYS OVERRIDE ABSTENTION AND ALIASES
    if hard_errors:
        return ContractDecision("REJECT", tuple(hard_errors))

    # --- Zero hard contract errors: check namespace intersection, unit ambiguity, then alias/grammar ---

    if ns_err is not None:
        return ContractDecision("ABSTAIN", (ns_err,))
    if effective_ns_allowed is not None and proposed_target not in effective_ns_allowed:
        return ContractDecision(
            "ABSTAIN",
            (f"namespace_intersection_disallowed:{'.'.join(ns_segs)}_does_not_allow_{proposed_target}",),
        )

    if spec.unit == "unknown" and contract.expected_unit != "none":
        return ContractDecision("ABSTAIN", (f"ambiguous_unit:unknown_for_{proposed_target}",))

    # Overlapping same-scope complete typed aliases (symmetric & order-invariant):
    # require positive disambiguating regex evidence or ABSTAIN!
    if own_alias_hit:
        if other_alias_matches:
            if pos_regex and not other_pos_regex_matches:
                return ContractDecision("ALLOW", (), inferred_target=proposed_target)
            return ContractDecision(
                "ABSTAIN",
                (
                    f"ambiguous_overlapping_alias_bindings:{proposed_target}_vs_"
                    f"{','.join(sorted(other_alias_matches))}",
                ),
            )
        return ContractDecision("ALLOW", (), inferred_target=proposed_target)

    # Ambiguous multi-identity key (e.g. device_batch_id): require positive regex evidence
    if other_identity_matches:
        if pos_regex and not other_pos_regex_matches:
            pass
        else:
            return ContractDecision(
                "ABSTAIN",
                (
                    f"ambiguous_multi_identity:{proposed_target}_vs_"
                    f"{','.join(other_identity_matches)}_no_disambiguating_evidence",
                ),
            )

    if not primary_match and not pos_regex:
        return ContractDecision(
            "ABSTAIN",
            (f"missing_primary_semantic_stem:no_primary_stem_for_{proposed_target}_in_{spec.source_key}",),
        )

    allowed_vocab = (
        set(PRIMARY_IDENTITY_STEMS_V7[proposed_target])
        | set(QUALIFIER_STEMS_V6[proposed_target])
        | set(NEUTRAL_STRUCTURAL_TOKENS_V6)
    )
    if other_primary_matches and pos_regex and not other_pos_regex_matches:
        for other_name in other_primary_matches:
            allowed_vocab |= set(PRIMARY_IDENTITY_STEMS_V7[other_name])

    unsupported_tokens = [
        t for t in leaf_tokens if (t not in allowed_vocab) and (not t.isdigit())
    ]
    if unsupported_tokens:
        return ContractDecision(
            "ABSTAIN",
            (f"unsupported_intent_tokens:{','.join(unsupported_tokens)}_for_{proposed_target}",),
        )

    return ContractDecision("ALLOW", (), inferred_target=proposed_target)


def infer_static_contract_v8(
    spec: UnlabeledFieldSpec,
    allowed_targets: Optional[Sequence[str]] = None,
    namespace_contracts: Sequence[NamespaceContract] = DEFAULT_STRUCTURAL_NAMESPACES,
    alias_registry: TypedAliasRegistry = EMPTY_ALIAS_REGISTRY,
) -> ContractDecision:
    candidate_targets: Tuple[str, ...] = (
        tuple(allowed_targets) if allowed_targets is not None else IOT_CANONICAL_FIELDS
    )

    global_hard: List[str] = []
    if not spec.source_key.strip() or not tokenize_key_strict(spec.source_key):
        global_hard.append("blank_source_identity")
    if spec.schema_version not in COMPATIBLE_VERSIONS:
        global_hard.append(f"incompatible_version:{spec.schema_version}")
    sample_err = validate_sample_and_unit_v6(spec.sample_value_pattern, spec.value_type, spec.unit)
    if sample_err is not None:
        global_hard.append(sample_err)
    if global_hard:
        return ContractDecision("REJECT", tuple(global_hard))

    allowed: List[str] = []
    abstain_reasons: List[str] = []
    reject_reasons: List[str] = []

    for target_name in candidate_targets:
        dec = check_mapping_contract_v8(
            spec,
            target_name,
            allowed_targets=candidate_targets,
            namespace_contracts=namespace_contracts,
            alias_registry=alias_registry,
        )
        if dec.decision == "ALLOW":
            allowed.append(target_name)
        elif dec.decision == "ABSTAIN":
            abstain_reasons.extend(dec.reasons)
        else:
            reject_reasons.extend(dec.reasons)

    if len(allowed) == 1:
        return ContractDecision("ALLOW", (), inferred_target=allowed[0])
    if len(allowed) > 1:
        return ContractDecision("ABSTAIN", (f"ambiguous_multiple_candidates:{','.join(allowed)}",))
    if abstain_reasons:
        return ContractDecision("ABSTAIN", tuple(sorted(set(abstain_reasons))))
    priority_rejects = [r for r in reject_reasons if r.startswith("key_unit_conflict:")]
    if priority_rejects:
        return ContractDecision("REJECT", tuple(sorted(set(priority_rejects))))
    return ContractDecision("REJECT", tuple(sorted(set(reject_reasons[:4]))))


def map_schema_batch_v8(
    specs: Sequence[UnlabeledFieldSpec],
    allowed_targets: Optional[Sequence[str]] = None,
    namespace_contracts: Sequence[NamespaceContract] = DEFAULT_STRUCTURAL_NAMESPACES,
    alias_registry: TypedAliasRegistry = EMPTY_ALIAS_REGISTRY,
) -> List[ContractDecision]:
    candidate_targets: Tuple[str, ...] = (
        tuple(allowed_targets) if allowed_targets is not None else IOT_CANONICAL_FIELDS
    )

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
                infer_static_contract_v8(
                    spec,
                    allowed_targets=candidate_targets,
                    namespace_contracts=namespace_contracts,
                    alias_registry=alias_registry,
                )
            )

    target_to_indices: Dict[str, List[int]] = {}
    for idx, dec in enumerate(resolved):
        if dec.decision == "ALLOW" and dec.inferred_target is not None:
            if dec.inferred_target not in candidate_targets:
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
