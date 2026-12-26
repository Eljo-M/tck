"""Hardened Semantic Contract v7 for structured API schema mapping.

Resolves all TCK v6 independent evidence findings without hardcoding examples:
1. Full Namespace Intersection Enforcement:
   - Every dotted namespace segment's `allowed_targets` is intersected along the entire
     path (`effective_allowed = ⋂ ns.allowed_targets`).
   - If `room` is restricted to `('temp_celsius',)` and `telemetry` allows all 8 targets,
     `room.telemetry.pressure` has effective allowed targets `{'temp_celsius'}` and CANNOT
     map to `pressure_kpa`.
2. Key-Embedded Unit-Scale Conflict Rejection:
   - Removes `"pascal"` from `pressure_kpa` primary stems and explicitly detects unit tokens
     embedded in the leaf key (e.g. `pascal`, `pa`, `bar`, `psi`, `mmhg`, `degf`, `fahrenheit`,
     `kelvin`, `seconds`, `sec`, `micros`, `us`, `nanos`) that contradict the target's
     `expected_unit` (`kPa`, `degC`, `ms`, `epoch_s`) -> hard `REJECT` (`key_unit_conflict`).
3. Versioned Typed Alias Registry (`TypedAliasRegistry` / `TypedAliasBinding`):
   - Declarative, versioned, JSON-serializable registry of authorized typed leaf aliases.
   - Default registry is EMPTY (safe abstention on unonboarded domain vocabularies).
   - Authorized onboarding binds normalized leaf token sequences to a target WITH explicit
     `required_value_type`, `required_unit`, and optional `allowed_namespaces`.
   - Hard contract checks (version, type, sample type/calendar/unit, key-unit conflict,
     optionality, key-vs-sample contradiction, blank/malformed identity, duplicate source key)
     ALWAYS execute BEFORE alias resolution and can NEVER be bypassed by an alias.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from typing import Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

from tck_v0.semantic_contract import (
    COMPATIBLE_VERSIONS,
    IOT_CANONICAL_FIELDS,
    IOT_CONTRACTS,
    CanonicalContract,
    ContractDecision,
)
from tck_v0.semantic_contract_v4 import (
    STRICT_VALUE_REGEX,
    UnlabeledFieldSpec,
    tokenize_key_strict,
)
from tck_v0.semantic_contract_v6 import (
    DEFAULT_STRUCTURAL_NAMESPACES,
    NEUTRAL_STRUCTURAL_TOKENS_V6,
    QUALIFIER_STEMS_V6,
    NamespaceContract,
    validate_sample_and_unit_v6,
)

# Primary semantic stems (note: "pascal" REMOVED from pressure_kpa — Pa != kPa!).
PRIMARY_IDENTITY_STEMS_V7: Dict[str, FrozenSet[str]] = {
    "device_id": frozenset({"device", "dev", "node", "hw", "equipment"}),
    "batch_id": frozenset({"batch", "lot", "cohort", "mfg", "production"}),
    "temp_celsius": frozenset({"temp", "temperature", "thermal", "therm", "celsius", "degc"}),
    "pressure_kpa": frozenset({"pressure", "press", "kpa", "baro", "barometric", "manifold"}),
    "latency_ms": frozenset({"latency", "lat", "rtt"}),
    "site_zone": frozenset({"site", "zone", "plant", "bay", "sector", "facility", "campus"}),
    "recorded_utc": frozenset({"recorded", "timestamp", "ts", "captured"}),
    "alert_active": frozenset({"alert", "alarm", "fault", "warning"}),
}

# Explicit unit-scale tokens that imply a concrete physical unit; if present in the leaf key
# and incompatible with the target's expected_unit, trigger a hard key_unit_conflict REJECT.
EMBEDDED_UNIT_TOKEN_TO_UNIT: Dict[str, str] = {
    "pascal": "Pa",
    "pascals": "Pa",
    "pa": "Pa",
    "bar": "bar",
    "mbar": "mbar",
    "psi": "psi",
    "mmhg": "mmHg",
    "kpa": "kPa",
    "fahrenheit": "degF",
    "degf": "degF",
    "kelvin": "K",
    "celsius": "degC",
    "degc": "degC",
    "seconds": "s",
    "second": "s",
    "sec": "s",
    "micros": "us",
    "microseconds": "us",
    "nanos": "ns",
    "nanoseconds": "ns",
    "ms": "ms",
    "millis": "ms",
}


@dataclass(frozen=True)
class TypedAliasBinding:
    """Single authorized, typed leaf-key alias entry in a versioned registry."""

    leaf_tokens: Tuple[str, ...]  # normalized lowercase tokens of the leaf key, e.g. ('gateway', 'identifier')
    target: str
    required_value_type: str
    required_unit: str
    allowed_namespaces: Optional[Tuple[str, ...]] = None  # None = any registered namespace or flat key


@dataclass(frozen=True)
class TypedAliasRegistry:
    """Versioned, serializable typed alias registry for authorized domain onboarding."""

    registry_id: str
    version: str
    bindings: Tuple[TypedAliasBinding, ...] = ()

    def to_canonical_json(self) -> str:
        return json.dumps(asdict(self), sort_keys=True)

    @classmethod
    def from_dict(cls, data: Dict[str, object]) -> "TypedAliasRegistry":
        raw_bindings = data.get("bindings", [])
        bindings = tuple(
            TypedAliasBinding(
                leaf_tokens=tuple(b["leaf_tokens"]),
                target=str(b["target"]),
                required_value_type=str(b["required_value_type"]),
                required_unit=str(b["required_unit"]),
                allowed_namespaces=(
                    tuple(b["allowed_namespaces"]) if b.get("allowed_namespaces") is not None else None
                ),
            )
            for b in raw_bindings  # type: ignore[union-attr]
        )
        return cls(
            registry_id=str(data["registry_id"]),
            version=str(data["version"]),
            bindings=bindings,
        )


EMPTY_ALIAS_REGISTRY = TypedAliasRegistry(registry_id="default_empty", version="1.0.0", bindings=())


def _has_control_newline(val: str) -> bool:
    return ("\n" in val) or ("\r" in val)


def _eval_target_regex_evidence_v7(sample_val: str, target_name: str) -> Tuple[bool, bool]:
    if sample_val in ("", "ambiguous"):
        return False, False
    if _has_control_newline(sample_val):
        return False, True
    pat = STRICT_VALUE_REGEX.get(target_name)
    if pat is None:
        return False, False
    if re.fullmatch(pat, sample_val):
        return True, False
    return False, True


def _has_primary_stem_v7(tokens: Tuple[str, ...], target_name: str) -> bool:
    return any(t in PRIMARY_IDENTITY_STEMS_V7[target_name] for t in tokens)


def _find_key_unit_conflicts(leaf_tokens: Tuple[str, ...], expected_unit: str) -> List[str]:
    """Return hard errors if leaf_tokens contain an explicit unit token contradicting expected_unit."""
    conflicts: List[str] = []
    for tok in leaf_tokens:
        implied = EMBEDDED_UNIT_TOKEN_TO_UNIT.get(tok)
        if implied is not None and implied != expected_unit:
            conflicts.append(f"key_unit_conflict:token_{tok}({implied})!=expected_{expected_unit}")
    return conflicts


def _parse_namespace_chain_and_leaf(
    source_key: str,
    ns_map: Dict[str, NamespaceContract],
) -> Tuple[Tuple[str, ...], Tuple[str, ...], Optional[Set[str]], Optional[str]]:
    """Parse dotted namespace chain (or opted-in flat prefix) and compute the INTERSECTION
    of allowed_targets across EVERY namespace segment in the chain.

    Returns:
      (ns_segments, leaf_tokens, effective_allowed_targets_or_None, error_or_None)
    """
    stripped = source_key.strip()
    if "." in stripped:
        parts = stripped.split(".")
        if any(not p.strip() for p in parts[:-1]):
            return (), (), None, "malformed_empty_namespace"
        ns_raw = [p.strip().lower() for p in parts[:-1]]
        leaf_tokens = tokenize_key_strict(parts[-1])
        effective_allowed: Set[str] = set(IOT_CANONICAL_FIELDS)
        for seg in ns_raw:
            if seg not in ns_map:
                return tuple(ns_raw), leaf_tokens, None, f"unregistered_namespace:{seg}"
            effective_allowed &= set(ns_map[seg].allowed_targets)
        return tuple(ns_raw), leaf_tokens, effective_allowed, None

    all_tokens = tokenize_key_strict(stripped)
    if len(all_tokens) >= 2 and all_tokens[0] in ns_map and ns_map[all_tokens[0]].allow_flat_prefix:
        ns_contract = ns_map[all_tokens[0]]
        return (all_tokens[0],), all_tokens[1:], set(ns_contract.allowed_targets), None

    return (), all_tokens, None, None


def _match_typed_alias(
    ns_segs: Tuple[str, ...],
    leaf_tokens: Tuple[str, ...],
    spec: UnlabeledFieldSpec,
    proposed_target: str,
    alias_registry: TypedAliasRegistry,
) -> Optional[TypedAliasBinding]:
    """Return matching authorized TypedAliasBinding if leaf_tokens, target, type, unit,
    and namespace scope all agree exactly."""
    for b in alias_registry.bindings:
        if b.target != proposed_target:
            continue
        if b.leaf_tokens != leaf_tokens:
            continue
        if b.required_value_type != spec.value_type:
            continue
        if b.required_unit != spec.unit:
            continue
        if b.allowed_namespaces is not None:
            if not ns_segs or not all(seg in b.allowed_namespaces for seg in ns_segs):
                continue
        return b
    return None


def _normalize_source_identity(source_key: str) -> str:
    return source_key.strip().lower()


def check_mapping_contract_v7(
    spec: UnlabeledFieldSpec,
    proposed_target: str,
    allowed_targets: Optional[Sequence[str]] = None,
    namespace_contracts: Sequence[NamespaceContract] = DEFAULT_STRUCTURAL_NAMESPACES,
    alias_registry: TypedAliasRegistry = EMPTY_ALIAS_REGISTRY,
) -> ContractDecision:
    """Validate (unlabeled spec -> proposed_target) under v7 contract rules."""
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

    # 6. Key-embedded unit-scale conflict (e.g., pressurePascal with expected_unit='kPa') -> hard error
    hard_errors.extend(_find_key_unit_conflicts(leaf_tokens, contract.expected_unit))

    # 7. Target-specific sample regex validation (hard error on mismatch or CR/LF)
    pos_regex, contra_regex = _eval_target_regex_evidence_v7(spec.sample_value_pattern, proposed_target)
    if contra_regex:
        hard_errors.append(
            f"identity_pattern_contradiction:{spec.sample_value_pattern!r}_for_{proposed_target}"
        )

    # 8. Unconditional primary-stem & regex identity check across ALL canonical contracts
    primary_match = _has_primary_stem_v7(leaf_tokens, proposed_target)
    other_primary_matches: List[str] = []
    other_pos_regex_matches: List[str] = []
    for other_name in IOT_CONTRACTS:
        if other_name == proposed_target:
            continue
        o_pos, _ = _eval_target_regex_evidence_v7(spec.sample_value_pattern, other_name)
        if o_pos:
            other_pos_regex_matches.append(other_name)
        other_alias_hit = any(
            b.leaf_tokens == leaf_tokens and b.target == other_name
            for b in alias_registry.bindings
        )
        if _has_primary_stem_v7(leaf_tokens, other_name) or other_alias_hit:
            other_primary_matches.append(other_name)

    if not primary_match and other_primary_matches:
        hard_errors.append(
            f"key_identity_conflict:source_matches_{','.join(sorted(other_primary_matches))}_not_{proposed_target}"
        )
    if not primary_match and not pos_regex and other_pos_regex_matches:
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

    # Authorized versioned typed alias check (cannot override hard errors or namespace intersection!)
    alias_hit = _match_typed_alias(ns_segs, leaf_tokens, spec, proposed_target, alias_registry)
    if alias_hit is not None:
        return ContractDecision("ALLOW", (), inferred_target=proposed_target)

    # Ambiguous multi-identity key (e.g. device_batch_id): require positive regex evidence
    if other_primary_matches:
        if pos_regex and not other_pos_regex_matches:
            pass
        else:
            return ContractDecision(
                "ABSTAIN",
                (
                    f"ambiguous_multi_identity:{proposed_target}_vs_"
                    f"{','.join(sorted(other_primary_matches))}_no_disambiguating_evidence",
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


def infer_static_contract_v7(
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
        dec = check_mapping_contract_v7(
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
    return ContractDecision("REJECT", tuple(sorted(set(reject_reasons[:4]))))


def map_schema_batch_v7(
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
                infer_static_contract_v7(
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
