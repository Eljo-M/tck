"""Semantic Contract v24 (explicit evaluator injection + ContextVar isolation, zero global mutation).

Fixes v23 concurrency bug:
- v23 monkeypatched module globals (`_sc6._eval_target_regex_evidence_v6` and
  `_sc9._eval_target_regex_evidence_v7`), causing overlapping calls to see legacy behavior
  mid-flight and permanently leak v23 behavior to unrelated legacy callers.
- v24 passes `regex_evaluator=eval_target_regex_evidence_v24` explicitly down to the v6/v9
  evaluation call sites without touching any module global. Also exports
  `scoped_regex_evaluator` (ContextVar + token reset in finally) for legacy entry points.
"""

from __future__ import annotations

import re
from typing import Any, List, Sequence, Tuple

from tck_v0.regex_evaluator_context import RegexEvaluator, scoped_regex_evaluator
from tck_v0.semantic_contract import IOT_CANONICAL_FIELDS, ContractDecision
from tck_v0.semantic_contract_v4 import UnlabeledFieldSpec
from tck_v0.semantic_contract_v6 import DEFAULT_STRUCTURAL_NAMESPACES, NamespaceContract
from tck_v0.semantic_contract_v7 import EMPTY_ALIAS_REGISTRY, TypedAliasRegistry
from tck_v0.semantic_contract_v17 import (
    infer_static_contract_v17,
    map_schema_batch_v17,
)

DOMAIN_ID_REGEX_V24 = re.compile(r"\A[A-Za-z][A-Za-z0-9_-]{1,63}\Z")
_DEV_EXCLUSIVE_RE = re.compile(r"\ADEV-[0-9]+\Z")
_BAT_EXCLUSIVE_RE = re.compile(r"\ABAT-[0-9]+\Z")


def eval_target_regex_evidence_v24(sample_val: str, target_name: str) -> Tuple[bool, bool]:
    if sample_val in ("", "ambiguous"):
        return False, False
    if "\n" in sample_val or "\r" in sample_val:
        return False, True
    if target_name not in ("device_id", "batch_id"):
        return False, False
    if target_name == "device_id":
        if _DEV_EXCLUSIVE_RE.fullmatch(sample_val):
            return True, False
        if _BAT_EXCLUSIVE_RE.fullmatch(sample_val):
            return False, True
    elif target_name == "batch_id":
        if _BAT_EXCLUSIVE_RE.fullmatch(sample_val):
            return True, False
        if _DEV_EXCLUSIVE_RE.fullmatch(sample_val):
            return False, True
    if DOMAIN_ID_REGEX_V24.fullmatch(sample_val):
        return False, False
    return False, True


def infer_static_contract_v24(
    spec: UnlabeledFieldSpec,
    allowed_targets: Any = IOT_CANONICAL_FIELDS,
    namespace_contracts: Any = DEFAULT_STRUCTURAL_NAMESPACES,
    alias_registry: TypedAliasRegistry = EMPTY_ALIAS_REGISTRY,
    regex_evaluator: RegexEvaluator = eval_target_regex_evidence_v24,
) -> ContractDecision:
    return infer_static_contract_v17(
        spec,
        allowed_targets=allowed_targets,
        namespace_contracts=namespace_contracts,
        alias_registry=alias_registry,
        regex_evaluator=regex_evaluator,
    )


def map_schema_batch_v24(
    specs: Sequence[UnlabeledFieldSpec],
    allowed_targets: Any = IOT_CANONICAL_FIELDS,
    namespace_contracts: Any = DEFAULT_STRUCTURAL_NAMESPACES,
    alias_registry: TypedAliasRegistry = EMPTY_ALIAS_REGISTRY,
    regex_evaluator: RegexEvaluator = eval_target_regex_evidence_v24,
) -> List[ContractDecision]:
    return map_schema_batch_v17(
        specs,
        allowed_targets=allowed_targets,
        namespace_contracts=namespace_contracts,
        alias_registry=alias_registry,
        regex_evaluator=regex_evaluator,
    )


__all__ = [
    "DOMAIN_ID_REGEX_V24",
    "RegexEvaluator",
    "eval_target_regex_evidence_v24",
    "infer_static_contract_v24",
    "map_schema_batch_v24",
    "scoped_regex_evaluator",
]
