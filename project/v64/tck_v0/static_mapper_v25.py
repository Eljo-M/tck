"""Hardened SAFE_STATIC Schema Mapper v25 (separates config_hash from code/evaluator version, 100% stdlib)."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from tck_v0.regex_evaluator_context import RegexEvaluator
from tck_v0.result_types import StaticMapResult
from tck_v0.semantic_contract import IOT_CANONICAL_FIELDS
from tck_v0.semantic_contract_v4 import UnlabeledFieldSpec
from tck_v0.semantic_contract_v6 import DEFAULT_STRUCTURAL_NAMESPACES, NamespaceContract
from tck_v0.semantic_contract_v7 import (
    EMPTY_ALIAS_REGISTRY,
    TypedAliasBinding,
    TypedAliasRegistry,
    _eval_target_regex_evidence_v7,
)
from tck_v0.semantic_contract_v17 import ContractValidationError
from tck_v0.semantic_contract_v24 import (
    eval_target_regex_evidence_v24,
    infer_static_contract_v24,
    map_schema_batch_v24,
)
from tck_v0.semantic_contract_v34 import (
    infer_static_contract_v34,
    map_schema_batch_v34,
)
from tck_v0.semantic_contract_v35 import (
    infer_static_contract_v35,
    map_schema_batch_v35,
)
from tck_v0.semantic_contract_v36 import (
    infer_static_contract_v36,
    map_schema_batch_v36,
)
from tck_v0.semantic_contract_v37 import (
    infer_static_contract_v37,
    map_schema_batch_v37,
)
from tck_v0.semantic_contract_v52 import (
    infer_static_contract_v52,
    map_schema_batch_v52,
)
from tck_v0.semantic_contract_v53 import (
    infer_static_contract_v53,
    map_schema_batch_v53,
)
from tck_v0.semantic_contract_v54 import (
    infer_static_contract_v54,
    map_schema_batch_v54,
)
from tck_v0.static_mapper_v17 import SafeStaticMapperV17

EVALUATOR_SEMANTICS_BY_VERSION: Dict[str, str] = {
    "17.0.0": "legacy_strict_regex_v7",
    "23.0.0": "domain_agnostic_id_v24",
    "24.0.0": "domain_agnostic_id_v24",
    "25.0.0": "domain_agnostic_id_v24",
    "26.0.0": "domain_agnostic_id_v24",
    "27.0.0": "domain_agnostic_id_v24",
    "28.0.0": "domain_agnostic_id_v24",
    "29.0.0": "domain_agnostic_id_v24",
    "34.0.0": "abstention_calibrated_v34",
    "35.0.0": "hardened_abstention_v35",
    "36.0.0": "hardened_abstention_v36",
    "37.0.0": "identity_precedent_v37",
    "39.0.0": "identity_precedent_v37",
    "42.0.0": "identity_precedent_v37",
    "44.0.0": "identity_precedent_v37",
    "45.0.0": "identity_precedent_v37",
    "46.0.0": "identity_precedent_v37",
    "47.0.0": "identity_precedent_v37",
    "48.0.0": "identity_precedent_v37",
    "49.0.0": "identity_precedent_v37",
    "50.0.0": "identity_precedent_v37",
    "51.0.0": "identity_precedent_v37",
    "52.0.0": "unicode_norm_dup_guard_v52",
    "53.0.0": "physical_bounds_v53",
    "54.0.0": "strict_unicode_control_v54",
}

_EVALUATOR_FN_BY_SEMANTICS: Dict[str, RegexEvaluator] = {
    "legacy_strict_regex_v7": _eval_target_regex_evidence_v7,
    "domain_agnostic_id_v24": eval_target_regex_evidence_v24,
    "abstention_calibrated_v34": eval_target_regex_evidence_v24,
    "hardened_abstention_v35": eval_target_regex_evidence_v24,
    "hardened_abstention_v36": eval_target_regex_evidence_v24,
    "identity_precedent_v37": eval_target_regex_evidence_v24,
    "unicode_norm_dup_guard_v52": eval_target_regex_evidence_v24,
    "physical_bounds_v53": eval_target_regex_evidence_v24,
    "strict_unicode_control_v54": eval_target_regex_evidence_v24,
}


def semantics_for_evaluator_version(version: str) -> str:
    if not isinstance(version, str) or version not in EVALUATOR_SEMANTICS_BY_VERSION:
        raise ContractValidationError(
            f"Unsupported or unknown evaluator/code version: {version!r}",
            field_path="evaluator_version",
        )
    return EVALUATOR_SEMANTICS_BY_VERSION[version]


class SafeStaticMapperV25(SafeStaticMapperV17):
    """Pure-stdlib SAFE_STATIC mapper v25 separating configuration hash from code/evaluator version."""

    VERSION = "25.0.0"

    def __init__(
        self,
        domain: str = "iot_telemetry",
        canonical_fields: Sequence[str] = IOT_CANONICAL_FIELDS,
        namespace_contracts: Sequence[NamespaceContract] = DEFAULT_STRUCTURAL_NAMESPACES,
        alias_registry: TypedAliasRegistry = EMPTY_ALIAS_REGISTRY,
        online_learning_enabled: bool = False,
        *,
        persisted_code_version: Optional[str] = None,
        evaluator_version: Optional[str] = None,
    ) -> None:
        self.persisted_code_version = persisted_code_version or self.VERSION
        self.evaluator_version = evaluator_version or self.persisted_code_version
        self.evaluator_semantics = semantics_for_evaluator_version(self.evaluator_version)
        # Validate persisted_code_version as well
        semantics_for_evaluator_version(self.persisted_code_version)
        super().__init__(
            domain=domain,
            canonical_fields=canonical_fields,
            namespace_contracts=namespace_contracts,
            alias_registry=alias_registry,
            online_learning_enabled=online_learning_enabled,
        )
        self.config_hash = self._compute_config_hash()

    def _config_payload(self) -> Dict[str, object]:
        """Pure configuration payload (invariant across code/evaluator versions)."""
        return {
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

    def _compute_config_hash(self) -> str:
        blob = json.dumps(self._config_payload(), sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(blob).hexdigest()

    def _state_payload(self) -> Dict[str, object]:
        payload = self._config_payload()
        payload["version"] = self.persisted_code_version
        return payload

    def _resolve_evaluator(self) -> RegexEvaluator:
        return _EVALUATOR_FN_BY_SEMANTICS[self.evaluator_semantics]

    def map_one(self, spec: UnlabeledFieldSpec) -> StaticMapResult:
        if self.evaluator_semantics == "strict_unicode_control_v54":
            infer_fn = infer_static_contract_v54
        elif self.evaluator_semantics == "physical_bounds_v53":
            infer_fn = infer_static_contract_v53
        elif self.evaluator_semantics == "unicode_norm_dup_guard_v52":
            infer_fn = infer_static_contract_v52
        elif self.evaluator_semantics == "identity_precedent_v37":
            infer_fn = infer_static_contract_v37
        elif self.evaluator_semantics == "hardened_abstention_v36":
            infer_fn = infer_static_contract_v36
        elif self.evaluator_semantics == "hardened_abstention_v35":
            infer_fn = infer_static_contract_v35
        elif self.evaluator_semantics == "abstention_calibrated_v34":
            infer_fn = infer_static_contract_v34
        else:
            infer_fn = infer_static_contract_v24
        dec = infer_fn(
            spec,
            allowed_targets=self.canonical_fields,
            namespace_contracts=self.namespace_contracts,
            alias_registry=self.alias_registry,
            regex_evaluator=self._resolve_evaluator(),
        )
        status = "MAPPED" if dec.decision == "ALLOW" else dec.decision
        return StaticMapResult(
            status=status,
            target=dec.inferred_target if status == "MAPPED" else None,
            reasons=dec.reasons,
            route=self.route,
        )

    def map_batch(self, specs: Sequence[UnlabeledFieldSpec]) -> List[StaticMapResult]:
        if self.evaluator_semantics == "strict_unicode_control_v54":
            batch_fn = map_schema_batch_v54
        elif self.evaluator_semantics == "physical_bounds_v53":
            batch_fn = map_schema_batch_v53
        elif self.evaluator_semantics == "unicode_norm_dup_guard_v52":
            batch_fn = map_schema_batch_v52
        elif self.evaluator_semantics == "identity_precedent_v37":
            batch_fn = map_schema_batch_v37
        elif self.evaluator_semantics == "hardened_abstention_v36":
            batch_fn = map_schema_batch_v36
        elif self.evaluator_semantics == "hardened_abstention_v35":
            batch_fn = map_schema_batch_v35
        elif self.evaluator_semantics == "abstention_calibrated_v34":
            batch_fn = map_schema_batch_v34
        else:
            batch_fn = map_schema_batch_v24
        decisions = batch_fn(
            specs,
            allowed_targets=self.canonical_fields,
            namespace_contracts=self.namespace_contracts,
            alias_registry=self.alias_registry,
            regex_evaluator=self._resolve_evaluator(),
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

    def save_state(self, state_dir: Path) -> Path:
        state_dir.mkdir(parents=True, exist_ok=True)
        payload = self._state_payload()
        payload["state_hash"] = self.state_hash
        payload["config_hash"] = self.config_hash
        payload["evaluator_version"] = self.evaluator_version
        payload["evaluator_semantics"] = self.evaluator_semantics
        out_path = state_dir / "mapper_v17_state.json"
        out_path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8", newline="\n")
        return out_path

    @classmethod
    def load_state(
        cls,
        state_dir: Path,
        *,
        override_evaluator_version: Optional[str] = None,
    ) -> "SafeStaticMapperV25":
        raw = json.loads((state_dir / "mapper_v17_state.json").read_text(encoding="utf-8"))
        persisted_ver = raw.get("version")
        semantics_for_evaluator_version(persisted_ver)
        effective_eval_ver = override_evaluator_version or raw.get("evaluator_version") or persisted_ver
        semantics_for_evaluator_version(effective_eval_ver)

        nc_list = [
            NamespaceContract(
                name=nc["name"],
                mode=nc["mode"],
                allowed_targets=nc["allowed_targets"],
                allow_flat_prefix=nc.get("allow_flat_prefix", False),
            )
            for nc in raw["namespace_contracts"]
        ]
        ar = raw["alias_registry"]
        bindings = tuple(
            TypedAliasBinding(
                leaf_tokens=tuple(b["leaf_tokens"]),
                target=b["target"],
                required_value_type=b["required_value_type"],
                required_unit=b["required_unit"],
                allowed_namespaces=tuple(b["allowed_namespaces"]),
            )
            for b in ar["bindings"]
        )
        reg = TypedAliasRegistry(registry_id=ar["registry_id"], version=ar["version"], bindings=bindings)
        loaded = cls(
            domain=raw["domain"],
            canonical_fields=raw["canonical_fields"],
            namespace_contracts=nc_list,
            alias_registry=reg,
            online_learning_enabled=raw.get("online_learning_enabled", False),
            persisted_code_version=persisted_ver,
            evaluator_version=effective_eval_ver,
        )
        if loaded.state_hash != raw.get("state_hash"):
            raise ContractValidationError(
                "Corrupted mapper state: state_hash mismatch on cold load.",
                field_path="state_hash",
            )
        if "config_hash" in raw and loaded.config_hash != raw["config_hash"]:
            raise ContractValidationError(
                "Corrupted mapper state: config_hash mismatch on cold load.",
                field_path="config_hash",
            )
        return loaded
