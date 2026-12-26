"""Hardened Semantic Contract v52 (Benign Unicode Normalization & Normalized Duplicate Header Guard, 100% stdlib).

Minimal, abstention-preserving extension of v37 addressing drift demonstrated on the
pinned dev families (`fixtures_v52/dev_families_v52.json`) without tuning on holdout
families and without relaxing any abstention or hard-rejection rule:

1. Benign Unicode Header Normalization (`normalize_unicode_header_v52`):
   - Preserves CR/LF control characters untouched so hard control-char rejections never bypass.
   - Applies Unicode NFKC normalization (e.g. fullwidth ASCII `ｔｅｍｐ_ｃｅｌｓｉｕｓ` -> `temp_celsius`)
     while leaving non-Latin scripts untouched (e.g. `温度_センサー` still abstains).
   - Maps Unicode dash/hyphen punctuation (`\u2010`–`\u2015`, `\u2212`) to ASCII `-`.
   - Folds benign Latin diacritics (NFKD stripping combining marks `Mn` only when the base
     character is an ASCII letter, e.g. `température_degc` -> `temperature_degc`).

2. Normalized Duplicate Header Guard (`normalize_source_identity_v52`):
   - Computes separator- and case-canonicalized identity per namespace segment so
     separator-equivalent duplicates (e.g. `Temp_Celsius` and `temp-celsius`, or
     `device_temp_c` and `device-temp-c`) are unconditionally rejected as
     `duplicate_source_identity:<norm>` BEFORE per-field inference, eliminating false
     automatic mappings when one variant has valid metadata and the duplicate does not.

Zero fixture-string branching, zero `assert` statements (identical under `-B -S` and `-B -S -O`).
"""

from __future__ import annotations

import unicodedata
from dataclasses import replace
from typing import Any, Dict, List, Optional, Sequence, Tuple

from tck_v0.regex_evaluator_context import RegexEvaluator, resolve_regex_evaluator
from tck_v0.semantic_contract import IOT_CANONICAL_FIELDS, ContractDecision
from tck_v0.semantic_contract_v4 import UnlabeledFieldSpec, tokenize_key_strict
from tck_v0.semantic_contract_v6 import DEFAULT_STRUCTURAL_NAMESPACES
from tck_v0.semantic_contract_v7 import EMPTY_ALIAS_REGISTRY, TypedAliasRegistry
from tck_v0.semantic_contract_v17 import (
    validate_namespace_contracts_v17,
    validate_target_list_v17,
)
from tck_v0.semantic_contract_v24 import eval_target_regex_evidence_v24
from tck_v0.semantic_contract_v37 import infer_static_contract_v37

_UNICODE_HYPHENS = frozenset({
    "\u2010",  # HYPHEN
    "\u2011",  # NON-BREAKING HYPHEN
    "\u2012",  # FIGURE DASH
    "\u2013",  # EN DASH
    "\u2014",  # EM DASH
    "\u2015",  # HORIZONTAL BAR
    "\u2212",  # MINUS SIGN
})


def normalize_unicode_header_v52(source_key: str) -> str:
    """Normalize benign Unicode formatting in a header key without masking control chars."""
    if not isinstance(source_key, str) or not source_key:
        return source_key
    if ("\n" in source_key) or ("\r" in source_key):
        return source_key

    nfkc = unicodedata.normalize("NFKC", source_key)
    out_chars: List[str] = []
    for ch in nfkc:
        if ch in _UNICODE_HYPHENS:
            out_chars.append("-")
            continue
        if ord(ch) < 128:
            out_chars.append(ch)
            continue
        decomposed = unicodedata.normalize("NFKD", ch)
        stripped = "".join(c for c in decomposed if unicodedata.category(c) != "Mn")
        if stripped and all(c.isascii() and c.isalpha() for c in stripped):
            out_chars.append(stripped)
        else:
            out_chars.append(ch)
    return "".join(out_chars)


def normalize_source_identity_v52(source_key: str) -> str:
    """Canonicalize source header identity across case, Unicode, and token separators."""
    norm = normalize_unicode_header_v52(source_key).strip()
    if not norm:
        return ""
    segments = norm.split(".")
    if any(not seg.strip() for seg in segments):
        return norm.lower()
    canon_segs: List[str] = []
    for seg in segments:
        tokens = tokenize_key_strict(seg)
        if not tokens:
            return norm.lower()
        canon_segs.append("_".join(tokens))
    return ".".join(canon_segs)


def infer_static_contract_v52(
    spec: UnlabeledFieldSpec,
    allowed_targets: Optional[Any] = None,
    namespace_contracts: Any = DEFAULT_STRUCTURAL_NAMESPACES,
    alias_registry: TypedAliasRegistry = EMPTY_ALIAS_REGISTRY,
    regex_evaluator: Optional[RegexEvaluator] = None,
) -> ContractDecision:
    """Infer static contract decision with benign Unicode normalization, preserving v37 abstention."""
    if isinstance(spec.source_key, str) and (("\n" in spec.source_key) or ("\r" in spec.source_key)):
        return ContractDecision("REJECT", ("control_char_in_source_key",), inferred_target=None)
    norm_key = normalize_unicode_header_v52(spec.source_key)
    effective_spec = spec if norm_key == spec.source_key else replace(spec, source_key=norm_key)
    return infer_static_contract_v37(
        effective_spec,
        allowed_targets=allowed_targets,
        namespace_contracts=namespace_contracts,
        alias_registry=alias_registry,
        regex_evaluator=regex_evaluator,
    )


def map_schema_batch_v52(
    specs: Sequence[UnlabeledFieldSpec],
    allowed_targets: Optional[Any] = None,
    namespace_contracts: Any = DEFAULT_STRUCTURAL_NAMESPACES,
    alias_registry: TypedAliasRegistry = EMPTY_ALIAS_REGISTRY,
    regex_evaluator: Optional[RegexEvaluator] = None,
) -> List[ContractDecision]:
    """Batch schema mapping with normalized duplicate header rejection and 1-to-1 conflict abstention."""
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
                infer_static_contract_v52(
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
    "infer_static_contract_v52",
    "map_schema_batch_v52",
    "normalize_source_identity_v52",
    "normalize_unicode_header_v52",
]
