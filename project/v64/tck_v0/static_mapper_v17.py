"""Hardened SAFE_STATIC Schema Mapper v17 (100% stdlib, total validation contract).

Enforces the total validation contract across construction (`__init__`) and cold JSON
reload (`load_state`) with exact `field_path` diagnostics and strictly bounded error
messages (never echoes oversized payloads, never raises unhandled `TypeError: unhashable type`).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

from tck_v0.result_types import StaticMapResult
from tck_v0.semantic_contract import IOT_CANONICAL_FIELDS
from tck_v0.semantic_contract_v4 import UnlabeledFieldSpec
from tck_v0.semantic_contract_v6 import (
    DEFAULT_STRUCTURAL_NAMESPACES,
    OMITTED_ALLOWED_TARGETS,
    NamespaceContract,
)
from tck_v0.semantic_contract_v7 import EMPTY_ALIAS_REGISTRY, TypedAliasBinding, TypedAliasRegistry
from tck_v0.semantic_contract_v17 import (
    VALID_NAMESPACE_MODES_V17,
    ContractValidationError,
    bounded_preview,
    infer_static_contract_v17,
    map_schema_batch_v17,
    validate_namespace_contracts_v17,
    validate_target_list_v17,
)


class SafeStaticMapperV17:
    """Pure-stdlib SAFE_STATIC schema mapper v17 with total validation contract."""

    VERSION = "17.0.0"

    def __init__(
        self,
        domain: str = "iot_v17",
        canonical_fields: Any = IOT_CANONICAL_FIELDS,
        namespace_contracts: Any = DEFAULT_STRUCTURAL_NAMESPACES,
        alias_registry: TypedAliasRegistry = EMPTY_ALIAS_REGISTRY,
        online_learning_enabled: bool = False,
    ) -> None:
        if online_learning_enabled is not False:
            raise ContractValidationError(
                "Online learning is permanently disabled in SafeStaticMapperV17 (SAFE_STATIC).",
                field_path="online_learning_enabled",
            )
        if not isinstance(domain, str) or not domain.strip():
            raise ContractValidationError(
                f"must be a non-empty string, got {type(domain).__name__}.",
                field_path="domain",
            )
        self.canonical_fields: Tuple[str, ...] = validate_target_list_v17(
            canonical_fields, field_path="canonical_fields"
        )
        self.namespace_contracts: Tuple[NamespaceContract, ...] = validate_namespace_contracts_v17(
            namespace_contracts, field_path="namespace_contracts"
        )
        self.domain = domain
        self.alias_registry: TypedAliasRegistry = alias_registry
        self.route = "SAFE_STATIC"
        self.online_learning_enabled = False
        self.state_hash = self._compute_state_hash()

    def _state_payload(self) -> Dict[str, object]:
        return {
            "version": self.VERSION,
            "domain": self.domain,
            "route": self.route,
            "online_learning_enabled": self.online_learning_enabled,
            "canonical_fields": list(self.canonical_fields),
            "namespace_contracts": [asdict(nc) for nc in self.namespace_contracts],
            "alias_registry": {
                "registry_id": self.alias_registry.registry_id,
                "version": self.alias_registry.version,
                "bindings": [asdict(b) for b in self.alias_registry.bindings],
            },
        }

    def _compute_state_hash(self) -> str:
        blob = json.dumps(self._state_payload(), sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(blob).hexdigest()

    def map_one(self, spec: UnlabeledFieldSpec) -> StaticMapResult:
        dec = infer_static_contract_v17(
            spec,
            allowed_targets=self.canonical_fields,
            namespace_contracts=self.namespace_contracts,
            alias_registry=self.alias_registry,
        )
        status = "MAPPED" if dec.decision == "ALLOW" else dec.decision
        return StaticMapResult(
            status=status,
            target=dec.inferred_target if status == "MAPPED" else None,
            reasons=dec.reasons,
            route=self.route,
        )

    def map_batch(self, specs: Sequence[UnlabeledFieldSpec]) -> List[StaticMapResult]:
        decisions = map_schema_batch_v17(
            specs,
            allowed_targets=self.canonical_fields,
            namespace_contracts=self.namespace_contracts,
            alias_registry=self.alias_registry,
        )
        out: List[StaticMapResult] = []
        for dec in decisions:
            status = "MAPPED" if dec.decision == "ALLOW" else dec.decision
            out.append(
                StaticMapResult(
                    status=status,
                    target=dec.inferred_target if status == "MAPPED" else None,
                    reasons=dec.reasons,
                    route=self.route,
                )
            )
        return out

    def save_state(self, directory: Path) -> str:
        directory = Path(directory)
        directory.mkdir(parents=True, exist_ok=True)
        payload = self._state_payload()
        payload["state_hash"] = self.state_hash
        (directory / "mapper_v17_state.json").write_text(
            json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8", newline="\n"
        )
        return self.state_hash

    @classmethod
    def load_state(cls, directory: Path) -> "SafeStaticMapperV17":
        state_file = Path(directory) / "mapper_v17_state.json"
        try:
            raw = json.loads(state_file.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ContractValidationError(f"malformed JSON: {exc.msg}.", field_path="state") from exc
        if not isinstance(raw, dict):
            raise ContractValidationError(
                f"state root must be a JSON object, got {type(raw).__name__}.",
                field_path="state",
            )
        if raw.get("online_learning_enabled") is not False:
            raise ContractValidationError(
                "must be false (SAFE_STATIC enforced).",
                field_path="online_learning_enabled",
            )
        if "canonical_fields" not in raw:
            raise ContractValidationError("missing required field.", field_path="canonical_fields")
        validated_fields = validate_target_list_v17(raw["canonical_fields"], field_path="canonical_fields")

        ns_raw = raw.get("namespace_contracts")
        if not isinstance(ns_raw, list):
            raise ContractValidationError(
                f"must be a JSON array, got {type(ns_raw).__name__}.",
                field_path="namespace_contracts",
            )

        ns_list: List[NamespaceContract] = []
        seen_names = set()
        for idx, nc in enumerate(ns_raw):
            item_path = f"namespace_contracts[{idx}]"
            if not isinstance(nc, dict):
                raise ContractValidationError(
                    f"must be a JSON object, got {type(nc).__name__}.",
                    field_path=item_path,
                )
            name = nc.get("name")
            if not isinstance(name, str) or not name.strip():
                raise ContractValidationError(
                    f"must be a non-empty string, got {type(name).__name__}.",
                    field_path=f"{item_path}.name",
                )
            if name.lower() in seen_names:
                raise ContractValidationError(
                    f"duplicate namespace contract name {bounded_preview(name)}.",
                    field_path=f"{item_path}.name",
                )
            mode = nc.get("mode")
            if not isinstance(mode, str):
                raise ContractValidationError(
                    f"must be a string, got {type(mode).__name__}.",
                    field_path=f"{item_path}.mode",
                )
            if mode not in VALID_NAMESPACE_MODES_V17:
                raise ContractValidationError(
                    f"must be one of {sorted(VALID_NAMESPACE_MODES_V17)}, got {bounded_preview(mode)}.",
                    field_path=f"{item_path}.mode",
                )
            allow_flat = nc.get("allow_flat_prefix", False)
            if not isinstance(allow_flat, bool):
                raise ContractValidationError(
                    f"must be a boolean, got {type(allow_flat).__name__}.",
                    field_path=f"{item_path}.allow_flat_prefix",
                )

            if "allowed_targets" not in nc:
                if mode == "STRUCTURAL_ENVELOPE":
                    constructed = NamespaceContract(
                        name=name,
                        mode=mode,
                        allowed_targets=OMITTED_ALLOWED_TARGETS,
                        allow_flat_prefix=allow_flat,
                    )
                else:
                    raise ContractValidationError(
                        "SCOPED_ENTITY requires explicit non-empty allowed_targets; omitted is forbidden.",
                        field_path=f"{item_path}.allowed_targets",
                    )
            else:
                raw_targets = nc["allowed_targets"]
                if not isinstance(raw_targets, list):
                    raise ContractValidationError(
                        f"must be a non-empty JSON array of known targets, got {type(raw_targets).__name__}.",
                        field_path=f"{item_path}.allowed_targets",
                    )
                validated_ns_targets = validate_target_list_v17(
                    raw_targets, field_path=f"{item_path}.allowed_targets"
                )
                constructed = NamespaceContract(
                    name=name,
                    mode=mode,
                    allowed_targets=validated_ns_targets,
                    allow_flat_prefix=allow_flat,
                )
            seen_names.add(name.lower())
            ns_list.append(constructed)

        validated_ns = validate_namespace_contracts_v17(ns_list, field_path="namespace_contracts")

        ar = raw.get("alias_registry")
        if not isinstance(ar, dict):
            raise ContractValidationError(
                f"must be a JSON object, got {type(ar).__name__}.",
                field_path="alias_registry",
            )
        raw_bindings = ar.get("bindings", [])
        if not isinstance(raw_bindings, list):
            raise ContractValidationError(
                f"must be a JSON array, got {type(raw_bindings).__name__}.",
                field_path="alias_registry.bindings",
            )
        bindings = tuple(
            TypedAliasBinding(
                leaf_tokens=tuple(b["leaf_tokens"]),
                target=b["target"],
                required_value_type=b["required_value_type"],
                required_unit=b["required_unit"],
                allowed_namespaces=tuple(b["allowed_namespaces"]) if b["allowed_namespaces"] is not None else None,
            )
            for b in raw_bindings
        )
        mapper = cls(
            domain=raw.get("domain"),
            canonical_fields=validated_fields,
            namespace_contracts=validated_ns,
            alias_registry=TypedAliasRegistry(ar["registry_id"], ar["version"], bindings),
            online_learning_enabled=False,
        )
        if mapper.state_hash != raw.get("state_hash"):
            raise ContractValidationError(
                "Corrupted mapper_v17_state.json: state_hash mismatch on cold load.",
                field_path="state_hash",
            )
        return mapper
