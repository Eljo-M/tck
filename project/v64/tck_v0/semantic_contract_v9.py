"""Hardened Semantic Contract v9 (Neon review 9: unified dimension-aware unit normalization).

Fixes the Neon review 9 defects while preserving all v0-v8 guarantees:
1. Single dimension-aware unit normalization table (`DIMENSION_UNIT_TABLE_V9`):
   - Normalizes singular, plural, abbreviation, and camelCase/snake_case compound tokens
     (e.g. `microsecond`, `nanosecond`, `millisecond`, `MicroSec`, `NanoSec`, `MilliSec`,
     `usecs`, `nsecs`, `msecs`, `kilopascal`, `DegC`) via longest-match-first span scanning.
   - Runs strictly BEFORE alias evaluation (both in `check_mapping_contract_v9` and globally
     against `spec.unit` in `infer_static_contract_v9`).
   - Targets with `expected_unit == "none"` (e.g. `site_zone`, `device_id`, `batch_id`,
     `alert_active`) skip physical unit checks, preserving legitimate region names
     (`us`, `pa`, `ms`, `in`, `hr`).
   - Exact matching units (e.g. `api.latencyMillisecond` / `api.latencyMilliSec` with `ms`)
     are preserved.
2. Ambiguous coexisting units hard-rejected without silent conversion:
   - Keys embedding 2+ distinct physical units in the active dimension (e.g.
     `api.latency_ms_us`, `api.latencyMsMicrosecond`, `room.temp_c_f`, `inlet.pressure_kpa_psi`)
     immediately `REJECT` with `ambiguous_coexisting_units:<sorted_units>_in_<source_key>`
     BEFORE alias evaluation.
3. Full target-order and declaration-order invariance of decisions AND reason codes:
   - All multi-reason and multi-candidate tuples are canonically sorted before slicing.
"""

from __future__ import annotations

from typing import Dict, List, Optional, Sequence, Tuple

from tck_v0.regex_evaluator_context import RegexEvaluator, resolve_regex_evaluator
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
    TypedAliasRegistry,
    _eval_target_regex_evidence_v7,
    _has_primary_stem_v7,
    _normalize_source_identity,
    _parse_namespace_chain_and_leaf,
)
from tck_v0.semantic_contract_v8 import _binding_matches_complete

# Maps concrete canonical units to their physical dimension and canonical base label.
# Targets with unit "none" are absent, preserving region names (us, pa, ms, in, hr, ...).
UNIT_TO_DIMENSION_V9: Dict[str, Tuple[str, str]] = {
    "ms": ("time", "ms"),
    "epoch_s": ("time", "s"),
    "degC": ("temperature", "degC"),
    "kPa": ("pressure", "kPa"),
}

# Single dimension-aware normalization table covering singular, plural, abbreviations,
# and 2-token camelCase/snake_case compound spellings (scanned longest-match-first).
DIMENSION_UNIT_TABLE_V9: Dict[str, Dict[Tuple[str, ...], str]] = {
    "time": {
        # 2-token compound spellings (camelCase / snake_case splits)
        ("milli", "s"): "ms",
        ("milli", "sec"): "ms",
        ("milli", "secs"): "ms",
        ("milli", "second"): "ms",
        ("milli", "seconds"): "ms",
        ("micro", "s"): "us",
        ("micro", "sec"): "us",
        ("micro", "secs"): "us",
        ("micro", "second"): "us",
        ("micro", "seconds"): "us",
        ("nano", "s"): "ns",
        ("nano", "sec"): "ns",
        ("nano", "secs"): "ns",
        ("nano", "second"): "ns",
        ("nano", "seconds"): "ns",
        # 1-token singular, plural, and abbreviations
        ("ms",): "ms",
        ("msec",): "ms",
        ("msecs",): "ms",
        ("milli",): "ms",
        ("millis",): "ms",
        ("millisecond",): "ms",
        ("milliseconds",): "ms",
        ("us",): "us",
        ("usec",): "us",
        ("usecs",): "us",
        ("micro",): "us",
        ("micros",): "us",
        ("microsecond",): "us",
        ("microseconds",): "us",
        ("ns",): "ns",
        ("nsec",): "ns",
        ("nsecs",): "ns",
        ("nano",): "ns",
        ("nanos",): "ns",
        ("nanosecond",): "ns",
        ("nanoseconds",): "ns",
        ("s",): "s",
        ("sec",): "s",
        ("secs",): "s",
        ("second",): "s",
        ("seconds",): "s",
        ("min",): "min",
        ("mins",): "min",
        ("minute",): "min",
        ("minutes",): "min",
        ("hr",): "hr",
        ("hrs",): "hr",
        ("hour",): "hr",
        ("hours",): "hr",
        ("day",): "day",
        ("days",): "day",
    },
    "temperature": {
        ("deg", "c"): "degC",
        ("deg", "celsius"): "degC",
        ("degree", "c"): "degC",
        ("degrees", "c"): "degC",
        ("degree", "celsius"): "degC",
        ("degrees", "celsius"): "degC",
        ("deg", "f"): "degF",
        ("deg", "fahrenheit"): "degF",
        ("degree", "f"): "degF",
        ("degrees", "f"): "degF",
        ("degree", "fahrenheit"): "degF",
        ("degrees", "fahrenheit"): "degF",
        ("deg", "k"): "K",
        ("deg", "kelvin"): "K",
        ("degree", "k"): "K",
        ("degrees", "k"): "K",
        ("degree", "kelvin"): "K",
        ("degrees", "kelvin"): "K",
        ("c",): "degC",
        ("degc",): "degC",
        ("celsius",): "degC",
        ("f",): "degF",
        ("degf",): "degF",
        ("fahrenheit",): "degF",
        ("k",): "K",
        ("degk",): "K",
        ("kelvin",): "K",
        ("kelvins",): "K",
    },
    "pressure": {
        ("kilo", "pa"): "kPa",
        ("kilo", "pascal"): "kPa",
        ("kilo", "pascals"): "kPa",
        ("hecto", "pa"): "hPa",
        ("hecto", "pascal"): "hPa",
        ("hecto", "pascals"): "hPa",
        ("mega", "pa"): "MPa",
        ("mega", "pascal"): "MPa",
        ("mega", "pascals"): "MPa",
        ("milli", "bar"): "mbar",
        ("milli", "bars"): "mbar",
        ("mm", "hg"): "mmHg",
        ("kpa",): "kPa",
        ("kilopascal",): "kPa",
        ("kilopascals",): "kPa",
        ("pa",): "Pa",
        ("pascal",): "Pa",
        ("pascals",): "Pa",
        ("hpa",): "hPa",
        ("hectopascal",): "hPa",
        ("hectopascals",): "hPa",
        ("mpa",): "MPa",
        ("megapascal",): "MPa",
        ("megapascals",): "MPa",
        ("bar",): "bar",
        ("bars",): "bar",
        ("mbar",): "mbar",
        ("millibar",): "mbar",
        ("millibars",): "mbar",
        ("psi",): "psi",
        ("mmhg",): "mmHg",
        ("atm",): "atm",
        ("atmosphere",): "atm",
        ("atmospheres",): "atm",
        ("torr",): "torr",
    },
}


def extract_dimension_units_v9(
    leaf_tokens: Tuple[str, ...],
    expected_unit: str,
) -> List[Tuple[str, str]]:
    """Longest-match-first scan of normalized unit spans in the dimension of `expected_unit`.

    Returns list of `(matched_span_text, canonical_unit)` pairs.
    """
    dim_info = UNIT_TO_DIMENSION_V9.get(expected_unit)
    if dim_info is None:
        return []
    dim_name, _ = dim_info
    table = DIMENSION_UNIT_TABLE_V9[dim_name]

    found: List[Tuple[str, str]] = []
    i = 0
    n = len(leaf_tokens)
    while i < n:
        if i + 1 < n:
            bigram = (leaf_tokens[i], leaf_tokens[i + 1])
            if bigram in table:
                found.append(("_".join(bigram), table[bigram]))
                i += 2
                continue
        unigram = (leaf_tokens[i],)
        if unigram in table:
            found.append((leaf_tokens[i], table[unigram]))
        i += 1
    return found


def find_key_unit_errors_v9(
    leaf_tokens: Tuple[str, ...],
    expected_unit: str,
    source_key: str,
) -> List[str]:
    """Detect ambiguous coexisting units and contradictory embedded units BEFORE alias evaluation."""
    dim_info = UNIT_TO_DIMENSION_V9.get(expected_unit)
    if dim_info is None:
        return []
    _, canonical_expected = dim_info

    extracted = extract_dimension_units_v9(leaf_tokens, expected_unit)
    if not extracted:
        return []

    distinct_units = sorted({unit for _, unit in extracted})
    if len(distinct_units) > 1:
        return [f"ambiguous_coexisting_units:{','.join(distinct_units)}_in_{source_key}"]

    errors: List[str] = []
    for span_text, implied_unit in extracted:
        if implied_unit != canonical_expected:
            errors.append(
                f"key_unit_conflict:token_{span_text}({implied_unit})!=expected_{expected_unit}"
            )
    return sorted(set(errors))


def check_mapping_contract_v9(
    spec: UnlabeledFieldSpec,
    proposed_target: str,
    allowed_targets: Optional[Sequence[str]] = None,
    namespace_contracts: Sequence[NamespaceContract] = DEFAULT_STRUCTURAL_NAMESPACES,
    alias_registry: TypedAliasRegistry = EMPTY_ALIAS_REGISTRY,
    regex_evaluator: Optional[RegexEvaluator] = None,
) -> ContractDecision:
    """Validate (unlabeled spec -> proposed_target) under v9 contract rules."""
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

    # 6. Normalized dimension-aware key unit conflicts & coexisting units BEFORE alias evaluation
    hard_errors.extend(find_key_unit_errors_v9(leaf_tokens, contract.expected_unit, spec.source_key))

    # 7. Target-specific sample regex validation (hard error on mismatch or CR/LF)
    _regex_eval_v9 = resolve_regex_evaluator(regex_evaluator, _eval_target_regex_evidence_v7)
    pos_regex, contra_regex = _regex_eval_v9(spec.sample_value_pattern, proposed_target)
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
        o_pos, _ = _regex_eval_v9(spec.sample_value_pattern, other_name)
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
        return ContractDecision("REJECT", tuple(sorted(set(hard_errors))))

    # --- Zero hard contract errors: namespace intersection, unit ambiguity, then alias/grammar ---

    if ns_err is not None:
        return ContractDecision("ABSTAIN", (ns_err,))
    if effective_ns_allowed is not None and proposed_target not in effective_ns_allowed:
        return ContractDecision(
            "ABSTAIN",
            (f"namespace_intersection_disallowed:{'.'.join(ns_segs)}_does_not_allow_{proposed_target}",),
        )

    if spec.unit == "unknown" and contract.expected_unit != "none":
        return ContractDecision("ABSTAIN", (f"ambiguous_unit:unknown_for_{proposed_target}",))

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


def infer_static_contract_v9(
    spec: UnlabeledFieldSpec,
    allowed_targets: Optional[Sequence[str]] = None,
    namespace_contracts: Sequence[NamespaceContract] = DEFAULT_STRUCTURAL_NAMESPACES,
    alias_registry: TypedAliasRegistry = EMPTY_ALIAS_REGISTRY,
    regex_evaluator: Optional[RegexEvaluator] = None,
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

    # Check key-embedded unit conflicts / coexisting units against declared `spec.unit`
    # globally BEFORE iterating targets or evaluating aliases (prevents cross-target reason leaks
    # and guarantees invariance to `allowed_targets` permutation).
    if not global_hard and spec.unit in UNIT_TO_DIMENSION_V9:
        ns_map = {nc.name.lower(): nc for nc in namespace_contracts}
        _, leaf_tokens, _, ns_err = _parse_namespace_chain_and_leaf(spec.source_key, ns_map)
        if ns_err == "malformed_empty_namespace":
            global_hard.append("malformed_empty_namespace")
        elif leaf_tokens:
            global_hard.extend(find_key_unit_errors_v9(leaf_tokens, spec.unit, spec.source_key))

    if global_hard:
        return ContractDecision("REJECT", tuple(sorted(set(global_hard))))

    allowed: List[str] = []
    abstain_reasons: List[str] = []
    reject_reasons: List[str] = []

    for target_name in candidate_targets:
        dec = check_mapping_contract_v9(
            spec,
            target_name,
            allowed_targets=candidate_targets,
            namespace_contracts=namespace_contracts,
            alias_registry=alias_registry,
            regex_evaluator=regex_evaluator,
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
        return ContractDecision(
            "ABSTAIN", (f"ambiguous_multiple_candidates:{','.join(sorted(allowed))}",)
        )
    if abstain_reasons:
        return ContractDecision("ABSTAIN", tuple(sorted(set(abstain_reasons))))

    unique_rejects = sorted(set(reject_reasons))
    priority_rejects = [
        r
        for r in unique_rejects
        if r.startswith("ambiguous_coexisting_units:") or r.startswith("key_unit_conflict:")
    ]
    if priority_rejects:
        return ContractDecision("REJECT", tuple(priority_rejects))
    return ContractDecision("REJECT", tuple(unique_rejects[:4]))


def map_schema_batch_v9(
    specs: Sequence[UnlabeledFieldSpec],
    allowed_targets: Optional[Sequence[str]] = None,
    namespace_contracts: Sequence[NamespaceContract] = DEFAULT_STRUCTURAL_NAMESPACES,
    alias_registry: TypedAliasRegistry = EMPTY_ALIAS_REGISTRY,
    regex_evaluator: Optional[RegexEvaluator] = None,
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
                infer_static_contract_v9(
                    spec,
                    allowed_targets=candidate_targets,
                    namespace_contracts=namespace_contracts,
                    alias_registry=alias_registry,
                    regex_evaluator=regex_evaluator,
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
