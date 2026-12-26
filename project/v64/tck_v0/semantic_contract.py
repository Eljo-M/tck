"""Narrowly scoped semantic contract for structured API schema mapping.

Checks:
1. Stable field identity (canonical identity token/prefix compatibility, catches same-type swaps)
2. Units (exact unit compatibility, catches degF/degC, psi/kPa, s/ms silent scale bugs)
3. Optionality (required target cannot accept nullable source without explicit default)
4. Version compatibility (declared schema_version compatibility matrix)
5. Explicit ABSTAIN when ambiguous (including cases where pure schema metadata cannot infer intent)
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple


@dataclass(frozen=True)
class RichFieldSpec:
    """Schema field with explicit semantic contract metadata."""

    source_key: str
    value_type: str
    unit: str  # e.g. "none", "degC", "degF", "kPa", "psi", "ms", "s", "epoch_s", "unknown"
    nullable: bool
    schema_version: str  # e.g. "v1", "v2", "v3_uncompat"
    sample_value_pattern: str  # e.g. "DEV-1042", "BAT-991", "22.5", "ambiguous"
    canonical_target: str
    family: str


@dataclass(frozen=True)
class CanonicalContract:
    field_name: str
    allowed_types: Tuple[str, ...]
    expected_unit: str
    required: bool  # If True, nullable source without default is rejected
    identity_stems: Tuple[str, ...]
    value_regex: Optional[str] = None


@dataclass(frozen=True)
class ContractDecision:
    decision: str  # "ALLOW", "REJECT", "ABSTAIN"
    reasons: Tuple[str, ...]
    inferred_target: Optional[str] = None


COMPATIBLE_VERSIONS = frozenset({"v1", "v2"})

IOT_CANONICAL_FIELDS: Tuple[str, ...] = (
    "device_id",
    "batch_id",
    "temp_celsius",
    "pressure_kpa",
    "latency_ms",
    "site_zone",
    "recorded_utc",
    "alert_active",
)

IOT_CONTRACTS: Dict[str, CanonicalContract] = {
    "device_id": CanonicalContract(
        field_name="device_id",
        allowed_types=("id_str",),
        expected_unit="none",
        required=True,
        identity_stems=("device", "dev", "node", "sensor", "unit_id", "hw"),
        value_regex=r"^DEV-[0-9]+$",
    ),
    "batch_id": CanonicalContract(
        field_name="batch_id",
        allowed_types=("id_str",),
        expected_unit="none",
        required=True,
        identity_stems=("batch", "lot", "run", "cohort", "mfg"),
        value_regex=r"^BAT-[0-9]+$",
    ),
    "temp_celsius": CanonicalContract(
        field_name="temp_celsius",
        allowed_types=("float",),
        expected_unit="degC",
        required=True,
        identity_stems=("temp", "thermal", "therm", "celsius", "degc"),
    ),
    "pressure_kpa": CanonicalContract(
        field_name="pressure_kpa",
        allowed_types=("float",),
        expected_unit="kPa",
        required=True,
        identity_stems=("press", "kpa", "baro", "psi", "pascal", "manifold"),
    ),
    "latency_ms": CanonicalContract(
        field_name="latency_ms",
        allowed_types=("int",),
        expected_unit="ms",
        required=False,
        identity_stems=("lat", "rtt", "delay", "duration", "elapsed"),
    ),
    "site_zone": CanonicalContract(
        field_name="site_zone",
        allowed_types=("slug",),
        expected_unit="none",
        required=True,
        identity_stems=("site", "zone", "plant", "bay", "sector", "facility"),
    ),
    "recorded_utc": CanonicalContract(
        field_name="recorded_utc",
        allowed_types=("timestamp",),
        expected_unit="epoch_s",
        required=True,
        identity_stems=("record", "utc", "ts", "time", "stamp", "clock", "captured"),
    ),
    "alert_active": CanonicalContract(
        field_name="alert_active",
        allowed_types=("bool",),
        expected_unit="none",
        required=False,
        identity_stems=("alert", "alarm", "fault", "active", "tripped"),
    ),
}


def _tokens_of(key: str) -> List[str]:
    return [t for t in key.lower().replace(".", "_").replace("-", "_").split("_") if t]


def _matches_identity(spec: RichFieldSpec, contract: CanonicalContract) -> Tuple[bool, bool]:
    """Returns (stem_match, regex_contradiction)."""
    toks = _tokens_of(spec.source_key)
    key_lower = spec.source_key.lower()
    stem_match = any(stem in toks or stem in key_lower for stem in contract.identity_stems)

    regex_contradiction = False
    if contract.value_regex and spec.sample_value_pattern not in ("", "ambiguous"):
        if not re.match(contract.value_regex, spec.sample_value_pattern):
            regex_contradiction = True
    return stem_match, regex_contradiction


def check_mapping_contract(spec: RichFieldSpec, proposed_target: str) -> ContractDecision:
    """Validate a proposed (source_spec -> proposed_target) mapping against the semantic contract."""
    if proposed_target not in IOT_CONTRACTS:
        return ContractDecision("REJECT", (f"unknown_target:{proposed_target}",))

    contract = IOT_CONTRACTS[proposed_target]
    reasons: List[str] = []

    # 1. Version compatibility
    if spec.schema_version not in COMPATIBLE_VERSIONS:
        reasons.append(f"incompatible_version:{spec.schema_version}")

    # 2. Value type check
    if spec.value_type not in contract.allowed_types:
        reasons.append(f"type_mismatch:{spec.value_type}!=({','.join(contract.allowed_types)})")

    # 3. Optionality check (required target cannot accept nullable source without coercion)
    if contract.required and spec.nullable:
        reasons.append(f"optionality_violation:nullable_into_required:{proposed_target}")

    # 4. Unit check (explicit unknown unit -> ABSTAIN; wrong concrete unit -> REJECT)
    if spec.unit == "unknown" and contract.expected_unit != "none":
        return ContractDecision("ABSTAIN", (f"ambiguous_unit:unknown_for_{proposed_target}",))
    if spec.unit != contract.expected_unit:
        reasons.append(f"unit_mismatch:{spec.unit}!={contract.expected_unit}")

    # 5. Stable field identity check (catches same-type swaps & pure-schema-cannot-infer-intent)
    stem_match, regex_contradiction = _matches_identity(spec, contract)
    if regex_contradiction:
        reasons.append(f"identity_pattern_contradiction:{spec.sample_value_pattern}_for_{proposed_target}")

    # Check if source explicitly matches a DIFFERENT canonical field's identity (same-type swap!)
    other_matches = []
    for other_name, other_c in IOT_CONTRACTS.items():
        if other_name == proposed_target:
            continue
        o_stem, o_contra = _matches_identity(spec, other_c)
        if o_stem and not o_contra and spec.value_type in other_c.allowed_types:
            other_matches.append(other_name)

    if reasons:
        return ContractDecision("REJECT", tuple(reasons))

    if not stem_match:
        if other_matches:
            return ContractDecision(
                "REJECT",
                (f"same_type_identity_swap:source_matches_{','.join(other_matches)}_not_{proposed_target}",),
            )
        # Pure schema metadata cannot infer intent (e.g., generic `ref_code` or `raw_metric`)
        return ContractDecision(
            "ABSTAIN",
            (f"ambiguous_intent:no_stable_identity_for_{spec.source_key}",),
        )

    if other_matches and not (contract.value_regex and not regex_contradiction):
        # Multiple canonical identities match with no disambiguating value pattern -> ABSTAIN
        return ContractDecision(
            "ABSTAIN",
            (f"ambiguous_multi_identity:{proposed_target}_vs_{','.join(other_matches)}",),
        )

    return ContractDecision("ALLOW", (), inferred_target=proposed_target)


def infer_static_contract_mapping(spec: RichFieldSpec) -> ContractDecision:
    """Simple typed + semantic contract static mapper (zero ML weights, abstains when ambiguous)."""
    if spec.schema_version not in COMPATIBLE_VERSIONS:
        return ContractDecision("REJECT", (f"incompatible_version:{spec.schema_version}",))

    allowed: List[str] = []
    abstained_reasons: List[str] = []
    reject_reasons: List[str] = []

    for target_name in IOT_CANONICAL_FIELDS:
        dec = check_mapping_contract(spec, target_name)
        if dec.decision == "ALLOW":
            allowed.append(target_name)
        elif dec.decision == "ABSTAIN":
            abstained_reasons.extend(dec.reasons)
        else:
            reject_reasons.extend(dec.reasons)

    if len(allowed) == 1:
        return ContractDecision("ALLOW", (), inferred_target=allowed[0])
    if len(allowed) > 1:
        return ContractDecision("ABSTAIN", (f"ambiguous_multiple_candidates:{','.join(allowed)}",))
    if abstained_reasons:
        return ContractDecision("ABSTAIN", tuple(sorted(set(abstained_reasons))))
    return ContractDecision("REJECT", tuple(sorted(set(reject_reasons[:3]))))
