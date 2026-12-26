"""Hardened Semantic Contract v4 for structured API schema mapping.

Fixes all v3 holdout failures while preserving untouched v3 files:
1. Explicit token boundaries only (no raw substring matching: inactive/template/platform/slot_id).
2. Full-string regex validation with \\A...\\Z and explicit CR/LF rejection (rejects 'DEV-19\\n').
3. Hard contract errors evaluated BEFORE abstention (unknown unit never masks hard conflicts).
4. Positive regex evidence required to disambiguate multi-identity fields (device_batch_id w/o sample -> ABSTAIN).
5. One-to-one global conflict detection across multi-field schema diffs.
6. UnlabeledFieldSpec structurally hides ground-truth labels from all mappers.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

from tck_v0.semantic_contract import (
    COMPATIBLE_VERSIONS,
    IOT_CANONICAL_FIELDS,
    IOT_CONTRACTS,
    CanonicalContract,
    ContractDecision,
)

# Strict full-string regexes using \A...\Z (never matches trailing newline).
STRICT_VALUE_REGEX: Dict[str, str] = {
    "device_id": r"\ADEV-[0-9]+\Z",
    "batch_id": r"\ABAT-[0-9]+\Z",
}

# Strict single-token identity stems (matched ONLY against exact tokenized words).
STRICT_IDENTITY_TOKENS: Dict[str, Tuple[str, ...]] = {
    "device_id": ("device", "dev", "node", "sensor", "hw", "equipment"),
    "batch_id": ("batch", "lot", "run", "cohort", "mfg", "production"),
    "temp_celsius": ("temp", "temperature", "thermal", "therm", "celsius", "degc"),
    "pressure_kpa": ("pressure", "press", "kpa", "baro", "barometric", "pascal", "manifold"),
    "latency_ms": ("latency", "lat", "rtt", "delay", "duration", "elapsed"),
    "site_zone": ("site", "zone", "plant", "bay", "sector", "facility", "campus"),
    "recorded_utc": ("recorded", "record", "utc", "ts", "timestamp", "time", "stamp", "clock", "captured"),
    "alert_active": ("alert", "alarm", "fault", "active", "tripped", "warning"),
}


@dataclass(frozen=True)
class UnlabeledFieldSpec:
    """Input visible to mappers — structurally omits ground-truth labels."""

    source_key: str
    value_type: str
    unit: str
    nullable: bool
    schema_version: str
    sample_value_pattern: str


def tokenize_key_strict(source_key: str) -> Tuple[str, ...]:
    """Split key on explicit separators (., _, -, /) and camelCase boundaries."""
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", source_key)
    parts = re.split(r"[._\-/\s]+", spaced.lower())
    return tuple(p for p in parts if p)


def _has_control_newline(val: str) -> bool:
    return ("\n" in val) or ("\r" in val)


def _eval_regex_evidence(sample_val: str, target_name: str) -> Tuple[bool, bool]:
    """Returns (positive_match, hard_contradiction).

    - Empty or 'ambiguous' sample provides NEITHER positive match NOR contradiction.
    - Any CR/LF in a non-empty sample is a hard contradiction.
    """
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


def _token_match(tokens: Tuple[str, ...], target_name: str) -> bool:
    stems = STRICT_IDENTITY_TOKENS[target_name]
    tok_set = set(tokens)
    return any(s in tok_set for s in stems)


def check_mapping_contract_v4(spec: UnlabeledFieldSpec, proposed_target: str) -> ContractDecision:
    """Validate (unlabeled spec -> proposed_target) with hard errors strictly before abstention."""
    if proposed_target not in IOT_CONTRACTS:
        return ContractDecision("REJECT", (f"unknown_target:{proposed_target}",))

    contract: CanonicalContract = IOT_CONTRACTS[proposed_target]
    tokens = tokenize_key_strict(spec.source_key)
    hard_errors: List[str] = []

    # 1. Version compatibility (hard error)
    if spec.schema_version not in COMPATIBLE_VERSIONS:
        hard_errors.append(f"incompatible_version:{spec.schema_version}")

    # 2. Value type compatibility (hard error)
    if spec.value_type not in contract.allowed_types:
        hard_errors.append(f"type_mismatch:{spec.value_type}!=({','.join(contract.allowed_types)})")

    # 3. Optionality compatibility (hard error)
    if contract.required and spec.nullable:
        hard_errors.append(f"optionality_violation:nullable_into_required:{proposed_target}")

    # 4. Concrete unit mismatch (hard error; unknown unit deferred until after all hard errors)
    if spec.unit != "unknown" and spec.unit != contract.expected_unit:
        hard_errors.append(f"unit_mismatch:{spec.unit}!={contract.expected_unit}")

    # 5. Strict full-string sample pattern validation (hard error on mismatch or CR/LF)
    pos_regex, contra_regex = _eval_regex_evidence(spec.sample_value_pattern, proposed_target)
    if contra_regex:
        hard_errors.append(
            f"identity_pattern_contradiction:{spec.sample_value_pattern!r}_for_{proposed_target}"
        )

    # 6. Check token/regex matches against proposed target and any other canonical target
    stem_match = _token_match(tokens, proposed_target)
    other_token_matches: List[str] = []
    other_pos_regex_matches: List[str] = []
    for other_name in IOT_CONTRACTS:
        if other_name == proposed_target:
            continue
        o_pos, o_contra = _eval_regex_evidence(spec.sample_value_pattern, other_name)
        if o_pos:
            other_pos_regex_matches.append(other_name)
        if _token_match(tokens, other_name) and not o_contra:
            other_token_matches.append(other_name)

    # Identity conflict: no match for proposed target, but explicit match for another canonical target
    if not stem_match and not pos_regex and (other_token_matches or other_pos_regex_matches):
        conflicting = sorted(set(other_token_matches + other_pos_regex_matches))
        hard_errors.append(
            f"identity_conflict:source_matches_{','.join(conflicting)}_not_{proposed_target}"
        )

    # HARD ERRORS ALWAYS OVERRIDE ABSTENTION
    if hard_errors:
        return ContractDecision("REJECT", tuple(hard_errors))

    # --- Only reachable if ZERO hard contract errors exist ---

    # Unknown unit when target requires a concrete unit -> ABSTAIN
    if spec.unit == "unknown" and contract.expected_unit != "none":
        return ContractDecision("ABSTAIN", (f"ambiguous_unit:unknown_for_{proposed_target}",))

    # Ambiguous multi-identity (e.g. device_batch_id): require positive regex evidence to disambiguate
    if other_token_matches:
        if pos_regex and not other_pos_regex_matches:
            return ContractDecision("ALLOW", (), inferred_target=proposed_target)
        return ContractDecision(
            "ABSTAIN",
            (f"ambiguous_multi_identity:{proposed_target}_vs_{','.join(other_token_matches)}_no_disambiguating_evidence",),
        )

    # No positive token identity and no positive regex evidence -> pure schema cannot infer intent -> ABSTAIN
    if not stem_match and not pos_regex:
        return ContractDecision(
            "ABSTAIN",
            (f"ambiguous_intent:no_token_or_pattern_evidence_for_{spec.source_key}",),
        )

    return ContractDecision("ALLOW", (), inferred_target=proposed_target)


def infer_static_contract_v4(spec: UnlabeledFieldSpec) -> ContractDecision:
    """Infer single canonical target from an unlabeled field spec (strict hard-error precedence)."""
    global_hard: List[str] = []
    if spec.schema_version not in COMPATIBLE_VERSIONS:
        global_hard.append(f"incompatible_version:{spec.schema_version}")
    if spec.sample_value_pattern not in ("", "ambiguous") and _has_control_newline(spec.sample_value_pattern):
        global_hard.append(f"invalid_control_char_in_sample:{spec.sample_value_pattern!r}")
    if global_hard:
        return ContractDecision("REJECT", tuple(global_hard))

    allowed: List[str] = []
    abstain_reasons: List[str] = []
    reject_reasons: List[str] = []

    for target_name in IOT_CANONICAL_FIELDS:
        dec = check_mapping_contract_v4(spec, target_name)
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


def map_schema_batch_v4(specs: Sequence[UnlabeledFieldSpec]) -> List[ContractDecision]:
    """Map a multi-field schema diff enforcing one-to-one global conflict detection.

    If two or more distinct source fields map to the same canonical target, ALL colliding
    entries are demoted to ABSTAIN with a global_one_to_one_conflict reason.
    """
    individual = [infer_static_contract_v4(s) for s in specs]
    target_to_indices: Dict[str, List[int]] = {}
    for idx, dec in enumerate(individual):
        if dec.decision == "ALLOW" and dec.inferred_target is not None:
            target_to_indices.setdefault(dec.inferred_target, []).append(idx)

    resolved = list(individual)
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
