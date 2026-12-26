"""Hardened Semantic Contract v17 (Neon release fix: total validation contract with bounded field-path diagnostics).

Enforces a total validation contract over all malformed JSON-compatible and Python types
for `canonical_fields` and every `NamespaceContract` field (`name`, `mode`, `allowed_targets`,
`allow_flat_prefix`) BEFORE any membership test, hashing, mapping, or persistence:
- Never raises unhandled `TypeError: unhashable type` on lists/dicts/etc.
- Always emits exact `field_path` diagnostics (e.g. `namespace_contracts[1].mode`).
- Strictly bounds error previews so oversized hostile inputs are never echoed into diagnostics.
- Zero `assert` statements (identical behavior under `python -B -S` and `python -B -S -O`).
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any, List, Optional, Sequence, Tuple

from tck_v0.regex_evaluator_context import RegexEvaluator
from tck_v0.semantic_contract import IOT_CANONICAL_FIELDS, IOT_CONTRACTS, ContractDecision
from tck_v0.semantic_contract_v4 import UnlabeledFieldSpec
from tck_v0.semantic_contract_v6 import (
    DEFAULT_STRUCTURAL_NAMESPACES,
    OMITTED_ALLOWED_TARGETS,
    NamespaceContract,
)
from tck_v0.semantic_contract_v7 import EMPTY_ALIAS_REGISTRY, TypedAliasBinding, TypedAliasRegistry
from tck_v0.semantic_contract_v9 import infer_static_contract_v9, map_schema_batch_v9

VALID_NAMESPACE_MODES_V17 = frozenset({"STRUCTURAL_ENVELOPE", "SCOPED_ENTITY"})
MAX_PREVIEW_CHARS = 48
MAX_TARGET_LIST_ITEMS = 64


class ContractValidationError(ValueError):
    """Structured validation error carrying an exact `field_path` and bounded diagnostic message."""

    def __init__(self, message: str, field_path: str) -> None:
        self.field_path = field_path
        super().__init__(f"{field_path}: {message}")


def bounded_preview(value: Any, max_len: int = MAX_PREVIEW_CHARS) -> str:
    """Return a strictly bounded, safe description of `value` (never echoes oversized payloads)."""
    if isinstance(value, str):
        if len(value) <= max_len:
            return repr(value)
        return f"{value[: max_len - 3]!r}... (len={len(value)})"
    if isinstance(value, bool) or value is None or isinstance(value, (int, float)):
        return repr(value)
    if isinstance(value, (list, tuple, dict, set, frozenset)):
        return f"{type(value).__name__}(len={len(value)})"
    return type(value).__name__


def validate_target_list_v17(raw_targets: Any, field_path: str = "canonical_fields") -> Tuple[str, ...]:
    """Total validator for target lists (`canonical_fields` or `allowed_targets`)."""
    if raw_targets is None or raw_targets is OMITTED_ALLOWED_TARGETS:
        raise ContractValidationError(
            "requires explicit non-empty sequence of known canonical targets; omitted/null is forbidden.",
            field_path=field_path,
        )
    if isinstance(raw_targets, (str, bytes, bytearray, dict, set, frozenset, bool, int, float)) or not isinstance(
        raw_targets, Iterable
    ):
        raise ContractValidationError(
            f"must be a non-empty ordered sequence of target strings, got {type(raw_targets).__name__}.",
            field_path=field_path,
        )

    if isinstance(raw_targets, (list, tuple)) and len(raw_targets) > MAX_TARGET_LIST_ITEMS:
        raise ContractValidationError(
            f"exceeds maximum allowed target entries ({MAX_TARGET_LIST_ITEMS}, got {len(raw_targets)}).",
            field_path=field_path,
        )

    out: List[str] = []
    seen = set()
    for idx, item in enumerate(raw_targets):
        if idx >= MAX_TARGET_LIST_ITEMS:
            raise ContractValidationError(
                f"exceeds maximum allowed target entries ({MAX_TARGET_LIST_ITEMS}).",
                field_path=field_path,
            )
        elem_path = f"{field_path}[{idx}]"
        if not isinstance(item, str):
            raise ContractValidationError(
                f"must be a target string, got {type(item).__name__}.",
                field_path=elem_path,
            )
        if item not in IOT_CONTRACTS:
            raise ContractValidationError(
                f"unknown canonical target {bounded_preview(item)}.",
                field_path=elem_path,
            )
        if item in seen:
            raise ContractValidationError(
                f"duplicate canonical target {bounded_preview(item)}.",
                field_path=elem_path,
            )
        seen.add(item)
        out.append(item)

    if not out:
        raise ContractValidationError("must be non-empty.", field_path=field_path)
    return tuple(out)


def validate_namespace_contracts_v17(
    namespace_contracts: Any,
    field_path: str = "namespace_contracts",
) -> Tuple[NamespaceContract, ...]:
    """Total validator for `namespace_contracts` with exact field-path diagnostics."""
    if isinstance(
        namespace_contracts, (str, bytes, bytearray, dict, set, frozenset, bool, int, float)
    ) or not isinstance(namespace_contracts, Iterable):
        raise ContractValidationError(
            f"must be an ordered sequence of NamespaceContract, got {type(namespace_contracts).__name__}.",
            field_path=field_path,
        )

    materialized = tuple(namespace_contracts)
    seen_names = set()
    validated: List[NamespaceContract] = []

    for idx, nc in enumerate(materialized):
        item_path = f"{field_path}[{idx}]"
        if not isinstance(nc, NamespaceContract):
            raise ContractValidationError(
                f"must be NamespaceContract, got {type(nc).__name__}.",
                field_path=item_path,
            )
        if not isinstance(nc.name, str) or not nc.name.strip():
            raise ContractValidationError(
                f"must be a non-empty string, got {type(nc.name).__name__}.",
                field_path=f"{item_path}.name",
            )
        norm_name = nc.name.lower()
        if norm_name in seen_names:
            raise ContractValidationError(
                f"duplicate namespace contract name {bounded_preview(nc.name)}.",
                field_path=f"{item_path}.name",
            )
        if not isinstance(nc.mode, str):
            raise ContractValidationError(
                f"must be a string, got {type(nc.mode).__name__}.",
                field_path=f"{item_path}.mode",
            )
        if nc.mode not in VALID_NAMESPACE_MODES_V17:
            raise ContractValidationError(
                f"must be one of {sorted(VALID_NAMESPACE_MODES_V17)}, got {bounded_preview(nc.mode)}.",
                field_path=f"{item_path}.mode",
            )
        if not isinstance(nc.allow_flat_prefix, bool):
            raise ContractValidationError(
                f"must be a boolean, got {type(nc.allow_flat_prefix).__name__}.",
                field_path=f"{item_path}.allow_flat_prefix",
            )

        validated_targets = validate_target_list_v17(
            nc.allowed_targets, field_path=f"{item_path}.allowed_targets"
        )
        seen_names.add(norm_name)
        validated.append(
            NamespaceContract(
                name=nc.name,
                mode=nc.mode,
                allowed_targets=validated_targets,
                allow_flat_prefix=nc.allow_flat_prefix,
            )
        )

    return tuple(validated)


def infer_static_contract_v17(
    spec: UnlabeledFieldSpec,
    allowed_targets: Optional[Any] = None,
    namespace_contracts: Any = DEFAULT_STRUCTURAL_NAMESPACES,
    alias_registry: TypedAliasRegistry = EMPTY_ALIAS_REGISTRY,
    regex_evaluator: Optional[RegexEvaluator] = None,
) -> ContractDecision:
    validated_targets = (
        validate_target_list_v17(allowed_targets, field_path="canonical_fields")
        if allowed_targets is not None
        else IOT_CANONICAL_FIELDS
    )
    validated_ns = validate_namespace_contracts_v17(namespace_contracts)
    return infer_static_contract_v9(
        spec,
        allowed_targets=validated_targets,
        namespace_contracts=validated_ns,
        alias_registry=alias_registry,
        regex_evaluator=regex_evaluator,
    )


def map_schema_batch_v17(
    specs: Sequence[UnlabeledFieldSpec],
    allowed_targets: Optional[Any] = None,
    namespace_contracts: Any = DEFAULT_STRUCTURAL_NAMESPACES,
    alias_registry: TypedAliasRegistry = EMPTY_ALIAS_REGISTRY,
    regex_evaluator: Optional[RegexEvaluator] = None,
) -> List[ContractDecision]:
    validated_targets = (
        validate_target_list_v17(allowed_targets, field_path="canonical_fields")
        if allowed_targets is not None
        else IOT_CANONICAL_FIELDS
    )
    validated_ns = validate_namespace_contracts_v17(namespace_contracts)
    return map_schema_batch_v9(
        specs,
        allowed_targets=validated_targets,
        namespace_contracts=validated_ns,
        alias_registry=alias_registry,
        regex_evaluator=regex_evaluator,
    )


__all__ = [
    "DEFAULT_STRUCTURAL_NAMESPACES",
    "EMPTY_ALIAS_REGISTRY",
    "IOT_CANONICAL_FIELDS",
    "OMITTED_ALLOWED_TARGETS",
    "VALID_NAMESPACE_MODES_V17",
    "ContractDecision",
    "ContractValidationError",
    "NamespaceContract",
    "TypedAliasBinding",
    "TypedAliasRegistry",
    "UnlabeledFieldSpec",
    "bounded_preview",
    "infer_static_contract_v17",
    "map_schema_batch_v17",
    "validate_namespace_contracts_v17",
    "validate_target_list_v17",
]
