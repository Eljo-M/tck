"""Hardened Semantic Contract v54 (Strict Unicode Control/Format/Surrogate/Separator Guard, 100% stdlib).

Versioned strict evaluator extending byte-stable v53 (`physical_bounds_v53`) while
preserving v52 (`52.0.0`) and v53 (`53.0.0`) unchanged:

1. Pre-Normalization Invalid Code Point Rejection (`find_invalid_unicode_codepoints_v54`):
   - Inspects raw `source_key`, `unit`, and `sample_value_pattern` BEFORE any lossy
     normalization (`NFKC`, `NFKD`, `.strip()`, or `\\s+` tokenization).
   - Rejects all Unicode C0/C1 control characters (`Cc`, including `\\t`, `\\n`, `\\v`, `\\f`,
     `\\r`, U+001C..001F, U+007F..009F including NEL U+0085), formatting characters (`Cf`,
     including ZWSP/ZWNJ/ZWJ/BOM/bidi controls), lone surrogates (`Cs`, U+D800..DFFF),
     line/paragraph separators (`Zl` U+2028, `Zp` U+2029), and non-ASCII space separators
     (`Zs` other than ASCII space U+0020).
   - Preserves benign Unicode headers (fullwidth ASCII `Ll`, Unicode hyphens `Pd`, Latin
     diacritics) and non-Latin unknown-label abstention.

2. Malformed-Sibling Duplicate Protection (`_collision_identities_v54`):
   - Computes lossy collision keys (both separator-substituted and stripped forms) for
     every field in the batch—including malformed headers—so a malformed duplicate
     (e.g., `temp_celsius\\t`, `temp\\u2028celsius`, `temp_\\u200bcelsius`) can NEVER cause
     its valid duplicate sibling (`temp_celsius`) to gain an automatic mapping.

3. Strict 1-to-1 Output Cardinality Post-Condition:
   - Explicitly verifies `len(resolved) == len(specs)` before returning.

Zero fixture-string branching, zero `assert` statements (identical under `-B -S` and `-B -S -O`).
"""

from __future__ import annotations

import unicodedata
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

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
from tck_v0.semantic_contract_v52 import normalize_source_identity_v52
from tck_v0.semantic_contract_v53 import infer_static_contract_v53


def find_invalid_unicode_codepoints_v54(text: str, *, field_label: str = "source_key") -> Tuple[str, ...]:
    """Return sorted rejection reasons for invalid control/format/surrogate/separator code points."""
    if not isinstance(text, str) or not text:
        return ()
    reasons: Set[str] = set()
    for ch in text:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            reasons.add(f"invalid_unicode_surrogate:{field_label}")
            continue
        cat = unicodedata.category(ch)
        if cat == "Cc":
            reasons.add(f"invalid_unicode_control:{field_label}")
        elif cat == "Cf":
            reasons.add(f"invalid_unicode_format:{field_label}")
        elif cat == "Cs":
            reasons.add(f"invalid_unicode_surrogate:{field_label}")
        elif cat in ("Zl", "Zp"):
            reasons.add(f"invalid_unicode_separator:{field_label}")
        elif cat == "Zs" and ch != " ":
            reasons.add(f"invalid_unicode_space_separator:{field_label}")
    return tuple(sorted(reasons))


def _spec_unicode_errors_v54(spec: UnlabeledFieldSpec) -> Tuple[str, ...]:
    errs: List[str] = []
    errs.extend(find_invalid_unicode_codepoints_v54(spec.source_key, field_label="source_key"))
    errs.extend(find_invalid_unicode_codepoints_v54(spec.unit, field_label="unit"))
    errs.extend(find_invalid_unicode_codepoints_v54(spec.sample_value_pattern, field_label="sample_value_pattern"))
    return tuple(sorted(set(errs)))


def _collision_identities_v54(source_key: str) -> FrozenSet[str]:
    """Compute canonical collision keys even for malformed headers so valid siblings cannot map."""
    if not isinstance(source_key, str) or not source_key:
        return frozenset()

    sep_chars: List[str] = []
    strip_chars: List[str] = []
    for ch in source_key:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            sep_chars.append("_")
            continue
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Zl", "Zp") or (cat == "Zs" and ch != " "):
            sep_chars.append("_")
            continue
        if cat in ("Cf", "Cs"):
            continue
        sep_chars.append(ch)
        strip_chars.append(ch)

    ids: Set[str] = set()
    for candidate in ("".join(sep_chars), "".join(strip_chars)):
        norm = normalize_source_identity_v52(candidate)
        if norm:
            ids.add(norm)
    return frozenset(ids)


def infer_static_contract_v54(
    spec: UnlabeledFieldSpec,
    allowed_targets: Optional[Any] = None,
    namespace_contracts: Any = DEFAULT_STRUCTURAL_NAMESPACES,
    alias_registry: TypedAliasRegistry = EMPTY_ALIAS_REGISTRY,
    regex_evaluator: Optional[RegexEvaluator] = None,
) -> ContractDecision:
    """Infer static contract decision rejecting invalid Unicode code points before normalization."""
    unicode_errs = _spec_unicode_errors_v54(spec)
    if unicode_errs:
        return ContractDecision("REJECT", unicode_errs, inferred_target=None)
    return infer_static_contract_v53(
        spec,
        allowed_targets=allowed_targets,
        namespace_contracts=namespace_contracts,
        alias_registry=alias_registry,
        regex_evaluator=regex_evaluator,
    )


def map_schema_batch_v54(
    specs: Sequence[UnlabeledFieldSpec],
    allowed_targets: Optional[Any] = None,
    namespace_contracts: Any = DEFAULT_STRUCTURAL_NAMESPACES,
    alias_registry: TypedAliasRegistry = EMPTY_ALIAS_REGISTRY,
    regex_evaluator: Optional[RegexEvaluator] = None,
) -> List[ContractDecision]:
    """Batch schema mapping with pre-normalization Unicode rejection and sibling-safe duplicate guard."""
    validated_targets: Tuple[str, ...] = (
        validate_target_list_v17(allowed_targets, field_path="canonical_fields")
        if allowed_targets is not None
        else IOT_CANONICAL_FIELDS
    )
    validated_ns = validate_namespace_contracts_v17(namespace_contracts)
    _regex_eval = resolve_regex_evaluator(regex_evaluator, eval_target_regex_evidence_v24)

    collision_to_indices: Dict[str, List[int]] = {}
    for idx, spec in enumerate(specs):
        for cid in _collision_identities_v54(spec.source_key):
            collision_to_indices.setdefault(cid, []).append(idx)

    duplicate_reasons_by_idx: Dict[int, Set[str]] = {}
    for cid, idxs in collision_to_indices.items():
        if len(idxs) > 1:
            for i in idxs:
                duplicate_reasons_by_idx.setdefault(i, set()).add(f"duplicate_source_identity:{cid}")

    resolved: List[ContractDecision] = []
    for idx, spec in enumerate(specs):
        unicode_errs = _spec_unicode_errors_v54(spec)
        dup_errs = duplicate_reasons_by_idx.get(idx, set())
        if unicode_errs or dup_errs:
            combined = tuple(sorted(set(unicode_errs) | dup_errs))
            resolved.append(ContractDecision("REJECT", combined, inferred_target=None))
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

    if len(resolved) != len(specs):
        raise RuntimeError(
            f"map_schema_batch_v54 cardinality mismatch: expected {len(specs)}, got {len(resolved)}"
        )

    return resolved


__all__ = [
    "find_invalid_unicode_codepoints_v54",
    "infer_static_contract_v54",
    "map_schema_batch_v54",
]
