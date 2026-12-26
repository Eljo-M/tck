"""Hardened Semantic Contract v6 for structured API schema mapping.

Resolves all v5 release-decision audit findings without blindly stripping unknown namespaces:
1. Explicit Namespace Contracts (`NamespaceContract`):
   - Dotted prefixes (`ns.leaf`) are NEVER blindly stripped.
   - Only explicitly registered namespaces are accepted, and ONLY for their declared `allowed_targets`.
   - Unregistered namespaces ALWAYS ABSTAIN (`unregistered_namespace:<ns>`).
   - Flat domain prefixes (e.g., `subsea_temp_c`) require explicit opt-in (`allow_flat_prefix=True`)
     in the domain's NamespaceContract; otherwise unregistered prefixes ABSTAIN.
2. Calendar & Unit-Representation Validation:
   - ISO-8601 timestamps are parsed via `datetime.fromisoformat` (rejects impossible dates like Feb 30).
   - `unit == "epoch_s"` strictly requires integer epoch seconds (rejects ISO-8601 strings for `epoch_s`).
3. Nonblank Source Identity:
   - Blank, whitespace-only, or punctuation-only source keys are hard-rejected (`blank_source_identity`),
     even when a valid sample like `DEV-125` is provided.
4. Semantic Qualifier Agreement (Primary Stem Requirement):
   - Separates `primary_stems` from `qualifier_stems` per target.
   - Generic qualifiers like `active` or `tripped` CANNOT map to `alert_active` without a primary
     alert/alarm/fault/warning stem (`sensorActive`, `inverterActive`, `deviceActive` -> ABSTAIN).
   - `sensor` is removed from neutral structural tokens so entity-scoped keys require explicit contracts.
5. Real Batch-Boundary Enforcement:
   - Duplicate normalized source identities -> REJECT all occurrences.
   - One-to-one target uniqueness -> ABSTAIN colliding distinct source keys.
   - `allowed_targets` strictly enforced across all paths.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Tuple

from tck_v0.regex_evaluator_context import RegexEvaluator, resolve_regex_evaluator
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


class _OmittedAllowedTargetsType:
    """Sentinel indicating `allowed_targets` was omitted at `NamespaceContract` construction."""

    def __repr__(self) -> str:
        return "<OMITTED_ALLOWED_TARGETS>"


OMITTED_ALLOWED_TARGETS = _OmittedAllowedTargetsType()


@dataclass(frozen=True)
class NamespaceContract:
    """Explicit declarative contract for a single namespace prefix."""

    name: str  # lowercase token, e.g. "telemetry" or "subsea"
    mode: str  # "STRUCTURAL_ENVELOPE" or "SCOPED_ENTITY"
    allowed_targets: Any = OMITTED_ALLOWED_TARGETS
    allow_flat_prefix: bool = False  # if True, permits leading flat prefix e.g. subsea_temp_c

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip():
            raise ValueError(
                f"NamespaceContract.name must be a non-empty string, got {type(self.name).__name__}."
            )
        if not isinstance(self.mode, str):
            raise TypeError(
                f"NamespaceContract.mode must be a string, got {type(self.mode).__name__}."
            )
        if self.mode not in ("STRUCTURAL_ENVELOPE", "SCOPED_ENTITY"):
            preview = self.mode if len(self.mode) <= 48 else self.mode[:45] + "..."
            raise ValueError(
                "NamespaceContract.mode must be one of ['SCOPED_ENTITY', 'STRUCTURAL_ENVELOPE'], "
                f"got {preview!r}."
            )
        if not isinstance(self.allow_flat_prefix, bool):
            raise TypeError(
                f"NamespaceContract.allow_flat_prefix must be bool, got {type(self.allow_flat_prefix).__name__}."
            )
        if self.allowed_targets is OMITTED_ALLOWED_TARGETS:
            if self.mode == "STRUCTURAL_ENVELOPE":
                object.__setattr__(self, "allowed_targets", IOT_CANONICAL_FIELDS)
            else:
                name_prev = self.name if len(self.name) <= 48 else self.name[:45] + "..."
                raise ValueError(
                    f"NamespaceContract({name_prev!r}, mode={self.mode!r}) requires explicit "
                    "allowed_targets at construction; omitting allowed_targets is forbidden "
                    "(scope is never widened implicitly)."
                )


# Default structural transport envelopes (pure wire/container wrappers that do not alter semantics).
DEFAULT_STRUCTURAL_NAMESPACES: Tuple[NamespaceContract, ...] = (
    NamespaceContract("telemetry", "STRUCTURAL_ENVELOPE", IOT_CANONICAL_FIELDS, allow_flat_prefix=False),
    NamespaceContract("payload", "STRUCTURAL_ENVELOPE", IOT_CANONICAL_FIELDS, allow_flat_prefix=False),
    NamespaceContract("data", "STRUCTURAL_ENVELOPE", IOT_CANONICAL_FIELDS, allow_flat_prefix=False),
    NamespaceContract("meta", "STRUCTURAL_ENVELOPE", IOT_CANONICAL_FIELDS, allow_flat_prefix=False),
    NamespaceContract("core", "STRUCTURAL_ENVELOPE", IOT_CANONICAL_FIELDS, allow_flat_prefix=False),
    NamespaceContract("metric", "STRUCTURAL_ENVELOPE", IOT_CANONICAL_FIELDS, allow_flat_prefix=False),
)


# Primary semantic stems (at least one REQUIRED for key-based mapping) vs compatible qualifier stems.
PRIMARY_IDENTITY_STEMS_V6: Dict[str, FrozenSet[str]] = {
    "device_id": frozenset({"device", "dev", "node", "hw", "equipment"}),
    "batch_id": frozenset({"batch", "lot", "cohort", "mfg", "production"}),
    "temp_celsius": frozenset({"temp", "temperature", "thermal", "therm", "celsius", "degc"}),
    "pressure_kpa": frozenset({"pressure", "press", "kpa", "baro", "barometric", "pascal", "manifold"}),
    "latency_ms": frozenset({"latency", "lat", "rtt"}),
    "site_zone": frozenset({"site", "zone", "plant", "bay", "sector", "facility", "campus"}),
    "recorded_utc": frozenset({"recorded", "timestamp", "ts", "captured"}),
    "alert_active": frozenset({"alert", "alarm", "fault", "warning"}),
}

QUALIFIER_STEMS_V6: Dict[str, FrozenSet[str]] = {
    "device_id": frozenset(),
    "batch_id": frozenset(),
    "temp_celsius": frozenset({"c"}),
    "pressure_kpa": frozenset(),
    "latency_ms": frozenset({"ms"}),
    "site_zone": frozenset(),
    "recorded_utc": frozenset({"utc"}),
    "alert_active": frozenset({"active", "tripped"}),
}

# Strictly neutral structural/measurement carrier tokens (NO entity nouns like 'sensor').
NEUTRAL_STRUCTURAL_TOKENS_V6: FrozenSet[str] = frozenset(
    {
        "id",
        "key",
        "code",
        "ref",
        "val",
        "value",
        "reading",
        "measured",
        "actual",
        "current",
        "flag",
        "is",
        "request",
        "v1",
        "v2",
        "net",
    }
)

SAMPLE_TYPE_REGEX_V6: Dict[str, str] = {
    "int": r"\A[+-]?[0-9]+\Z",
    "float": r"\A[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?\Z",
    "bool": r"\A(?:true|false|True|False)\Z",
    "slug": r"\A[a-z0-9]+(?:[-_][a-z0-9]+)*\Z",
    "id_str": r"\A[\x21-\x7E]+\Z",
}

_EPOCH_S_RE = re.compile(r"\A[0-9]{9,11}\Z")
_ISO_TS_RE = re.compile(
    r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})\Z"
)


def _has_control_newline(val: str) -> bool:
    return ("\n" in val) or ("\r" in val)


def validate_sample_and_unit_v6(sample_val: str, value_type: str, unit: str) -> Optional[str]:
    """Validate sample value against declared value_type, calendar validity, and unit format."""
    if sample_val in ("", "ambiguous"):
        return None
    if _has_control_newline(sample_val):
        return f"invalid_control_char_in_sample:{sample_val!r}"

    if value_type == "timestamp":
        if _EPOCH_S_RE.fullmatch(sample_val):
            # Valid integer epoch seconds; reject if unit explicitly says iso8601
            if unit == "iso8601_utc":
                return f"sample_unit_mismatch:epoch_int_for_{unit}"
            return None
        if _ISO_TS_RE.fullmatch(sample_val):
            # Validate real calendar date/time (rejects 2026-02-30T12:00:00Z, etc.)
            iso_norm = sample_val[:-1] + "+00:00" if sample_val.endswith("Z") else sample_val
            try:
                datetime.fromisoformat(iso_norm)
            except ValueError:
                return f"invalid_calendar_timestamp:{sample_val!r}"
            # Enforce unit-representation agreement: epoch_s cannot accept ISO-8601 string
            if unit == "epoch_s":
                return f"sample_unit_mismatch:iso8601_sample_for_epoch_s:{sample_val!r}"
            return None
        return f"sample_type_mismatch:{sample_val!r}_not_timestamp"

    pat = SAMPLE_TYPE_REGEX_V6.get(value_type)
    if pat is None:
        return f"unsupported_value_type:{value_type}"
    if not re.fullmatch(pat, sample_val):
        return f"sample_type_mismatch:{sample_val!r}_not_{value_type}"
    return None


def _eval_target_regex_evidence_v6(sample_val: str, target_name: str) -> Tuple[bool, bool]:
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


def _has_primary_stem(tokens: Tuple[str, ...], target_name: str) -> bool:
    stems = PRIMARY_IDENTITY_STEMS_V6[target_name]
    return any(t in stems for t in tokens)


def _split_namespace_and_leaf(
    source_key: str,
    ns_map: Dict[str, NamespaceContract],
) -> Tuple[Tuple[str, ...], Tuple[str, ...], Optional[NamespaceContract], Optional[str]]:
    """Parse dotted namespace segments or explicitly contracted flat prefix.

    Returns:
      (ns_segments, leaf_tokens, matched_contract, unregistered_ns_reason)
    """
    stripped = source_key.strip()
    if "." in stripped:
        parts = stripped.split(".")
        if any(not p.strip() for p in parts[:-1]):
            return (), (), None, "malformed_empty_namespace"
        ns_raw = [p.strip().lower() for p in parts[:-1]]
        leaf_raw = parts[-1]
        leaf_tokens = tokenize_key_strict(leaf_raw)
        # Require EVERY dotted namespace segment to be explicitly registered
        matched: Optional[NamespaceContract] = None
        for seg in ns_raw:
            if seg not in ns_map:
                return tuple(ns_raw), leaf_tokens, None, f"unregistered_namespace:{seg}"
            matched = ns_map[seg]
        return tuple(ns_raw), leaf_tokens, matched, None

    # Flat key (no dot): check if leading token is an explicitly registered flat-prefix namespace
    all_tokens = tokenize_key_strict(stripped)
    if len(all_tokens) >= 2 and all_tokens[0] in ns_map and ns_map[all_tokens[0]].allow_flat_prefix:
        ns_contract = ns_map[all_tokens[0]]
        return (all_tokens[0],), all_tokens[1:], ns_contract, None

    return (), all_tokens, None, None


def _normalize_source_identity(source_key: str) -> str:
    return source_key.strip().lower()


def check_mapping_contract_v6(
    spec: UnlabeledFieldSpec,
    proposed_target: str,
    allowed_targets: Optional[Sequence[str]] = None,
    namespace_contracts: Sequence[NamespaceContract] = DEFAULT_STRUCTURAL_NAMESPACES,
    regex_evaluator: Optional[RegexEvaluator] = None,
) -> ContractDecision:
    """Validate (unlabeled spec -> proposed_target) under v6 contract rules."""
    if proposed_target not in IOT_CONTRACTS:
        return ContractDecision("REJECT", (f"unknown_target:{proposed_target}",))

    if allowed_targets is not None and proposed_target not in allowed_targets:
        return ContractDecision("REJECT", (f"disallowed_target:{proposed_target}",))

    # 0. Nonblank source identity check (hard error before anything else)
    all_tokens = tokenize_key_strict(spec.source_key)
    if not spec.source_key.strip() or not all_tokens:
        return ContractDecision("REJECT", ("blank_source_identity",))

    ns_map = {nc.name.lower(): nc for nc in namespace_contracts}
    ns_segs, leaf_tokens, ns_contract, unreg_ns_err = _split_namespace_and_leaf(spec.source_key, ns_map)
    if unreg_ns_err == "malformed_empty_namespace":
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

    # 5. Concrete unit mismatch (hard error; unknown unit deferred until after hard errors)
    if spec.unit != "unknown" and spec.unit != contract.expected_unit:
        hard_errors.append(f"unit_mismatch:{spec.unit}!={contract.expected_unit}")

    # 6. Target-specific sample regex validation (hard error on mismatch or CR/LF)
    _regex_eval_v6 = resolve_regex_evaluator(regex_evaluator, _eval_target_regex_evidence_v6)
    pos_regex, contra_regex = _regex_eval_v6(spec.sample_value_pattern, proposed_target)
    if contra_regex:
        hard_errors.append(
            f"identity_pattern_contradiction:{spec.sample_value_pattern!r}_for_{proposed_target}"
        )

    # 7. Unconditional primary-stem & regex identity check across ALL canonical contracts
    primary_match = _has_primary_stem(leaf_tokens, proposed_target)
    other_primary_matches: List[str] = []
    other_pos_regex_matches: List[str] = []
    for other_name in IOT_CONTRACTS:
        if other_name == proposed_target:
            continue
        o_pos, _ = _regex_eval_v6(spec.sample_value_pattern, other_name)
        if o_pos:
            other_pos_regex_matches.append(other_name)
        if _has_primary_stem(leaf_tokens, other_name):
            other_primary_matches.append(other_name)

    # Hard key identity conflict: leaf key explicitly matches another target's primary stem
    if not primary_match and other_primary_matches:
        hard_errors.append(
            f"key_identity_conflict:source_matches_{','.join(sorted(other_primary_matches))}_not_{proposed_target}"
        )

    # Hard sample identity conflict: no match for proposed target, sample matches another target
    if not primary_match and not pos_regex and other_pos_regex_matches:
        hard_errors.append(
            f"sample_identity_conflict:sample_matches_{','.join(sorted(other_pos_regex_matches))}_not_{proposed_target}"
        )

    # HARD ERRORS ALWAYS OVERRIDE ABSTENTION
    if hard_errors:
        return ContractDecision("REJECT", tuple(hard_errors))

    # --- Only reachable when ZERO hard contract errors exist ---

    # Namespace contract check (never blindly strip unknown namespaces!)
    if unreg_ns_err is not None:
        return ContractDecision("ABSTAIN", (unreg_ns_err,))
    if ns_contract is not None and proposed_target not in ns_contract.allowed_targets:
        return ContractDecision(
            "ABSTAIN",
            (f"namespace_target_disallowed:{ns_contract.name}_does_not_allow_{proposed_target}",),
        )

    # Unknown unit when target requires a concrete unit -> ABSTAIN
    if spec.unit == "unknown" and contract.expected_unit != "none":
        return ContractDecision("ABSTAIN", (f"ambiguous_unit:unknown_for_{proposed_target}",))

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

    # Semantic qualifier agreement: require at least one primary stem (or positive ID regex on non-blank key)
    # Bare qualifiers like 'active' in 'sensorActive' NEVER satisfy alert_active!
    if not primary_match and not pos_regex:
        return ContractDecision(
            "ABSTAIN",
            (f"missing_primary_semantic_stem:no_primary_stem_for_{proposed_target}_in_{spec.source_key}",),
        )

    # Closed-world semantic intent check on leaf tokens
    allowed_vocab = (
        set(PRIMARY_IDENTITY_STEMS_V6[proposed_target])
        | set(QUALIFIER_STEMS_V6[proposed_target])
        | set(NEUTRAL_STRUCTURAL_TOKENS_V6)
    )
    if other_primary_matches and pos_regex and not other_pos_regex_matches:
        for other_name in other_primary_matches:
            allowed_vocab |= set(PRIMARY_IDENTITY_STEMS_V6[other_name])

    unsupported_tokens = [
        t for t in leaf_tokens if (t not in allowed_vocab) and (not t.isdigit())
    ]
    if unsupported_tokens:
        return ContractDecision(
            "ABSTAIN",
            (f"unsupported_intent_tokens:{','.join(unsupported_tokens)}_for_{proposed_target}",),
        )

    return ContractDecision("ALLOW", (), inferred_target=proposed_target)


def infer_static_contract_v6(
    spec: UnlabeledFieldSpec,
    allowed_targets: Optional[Sequence[str]] = None,
    namespace_contracts: Sequence[NamespaceContract] = DEFAULT_STRUCTURAL_NAMESPACES,
    regex_evaluator: Optional[RegexEvaluator] = None,
) -> ContractDecision:
    """Infer single canonical target within allowed_targets and namespace_contracts."""
    candidate_targets: Tuple[str, ...] = (
        tuple(allowed_targets) if allowed_targets is not None else IOT_CANONICAL_FIELDS
    )

    # Global hard errors independent of target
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
        dec = check_mapping_contract_v6(
            spec,
            target_name,
            allowed_targets=candidate_targets,
            namespace_contracts=namespace_contracts,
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
        return ContractDecision("ABSTAIN", (f"ambiguous_multiple_candidates:{','.join(allowed)}",))
    if abstain_reasons:
        return ContractDecision("ABSTAIN", tuple(sorted(set(abstain_reasons))))
    return ContractDecision("REJECT", tuple(sorted(set(reject_reasons[:4]))))


def map_schema_batch_v6(
    specs: Sequence[UnlabeledFieldSpec],
    allowed_targets: Optional[Sequence[str]] = None,
    namespace_contracts: Sequence[NamespaceContract] = DEFAULT_STRUCTURAL_NAMESPACES,
    regex_evaluator: Optional[RegexEvaluator] = None,
) -> List[ContractDecision]:
    """Map a multi-field schema batch with real batch-boundary enforcement."""
    candidate_targets: Tuple[str, ...] = (
        tuple(allowed_targets) if allowed_targets is not None else IOT_CANONICAL_FIELDS
    )

    # 1. Detect duplicate normalized source identities (ignoring blank keys, which are hard-rejected)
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

    # 2. Evaluate each field within allowed_targets and namespace_contracts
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
                infer_static_contract_v6(
                    spec,
                    allowed_targets=candidate_targets,
                    namespace_contracts=namespace_contracts,
                    regex_evaluator=regex_evaluator,
                )
            )

    # 3. Enforce one-to-one target uniqueness & allowed_targets at batch boundary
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
