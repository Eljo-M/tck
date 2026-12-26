"""Offline onboarding CLI v17 wrapping pure-stdlib `SafeStaticMapperV17`.

Improvements over v15:
- Total validation contract over all malformed JSON-compatible types (`[]`, `{}`, `null`,
  booleans, numbers, mixed lists, duplicates, unknown modes, oversized values) for every
  mode, permission, canonical_fields, and binding field BEFORE any hashing, membership test,
  mapping, or destination write.
- Exact `field_path` diagnostics in structured stderr JSON (`error_code: VALIDATION_ERROR`,
  `field_path`, bounded `error` string <= 300 chars; zero raw Python tracebacks, zero
  oversized error echo, zero partial success).
- Zero `assert` statements: identical validation under `python -B -S` and `python -B -S -O`.
- 100% standard-library only (zero NumPy or legacy `v4`/`v10` imports).

Exit codes:
  0 = success
  2 = VALIDATION_ERROR (malformed JSON, invalid types/modes/permissions/targets, learning enabled,
      or unsupported platform lock for multi-writer publish)
  3 = BATCH_GATE_FAILED (--fail-on-reject or failed pre-publish batch gate)
  4 = STALE_VERSION_CONFLICT (active state_hash != --expected-prior-hash)
  5 = LOCK_TIMEOUT (could not acquire exclusive local POSIX lock within --lock-timeout)
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import hashlib
import json
import os
import signal
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - non-POSIX platforms (e.g. Windows)
    _fcntl = None

from tck_v0.semantic_contract import IOT_CANONICAL_FIELDS, IOT_CONTRACTS
from tck_v0.semantic_contract_v4 import UnlabeledFieldSpec
from tck_v0.semantic_contract_v6 import (
    DEFAULT_STRUCTURAL_NAMESPACES,
    OMITTED_ALLOWED_TARGETS,
    NamespaceContract,
)
from tck_v0.semantic_contract_v7 import TypedAliasBinding, TypedAliasRegistry
from tck_v0.semantic_contract_v17 import (
    VALID_NAMESPACE_MODES_V17,
    ContractValidationError,
    bounded_preview,
    validate_target_list_v17,
)
from tck_v0.static_mapper_v17 import SafeStaticMapperV17

CLI_VERSION = "17.0.0"
REGISTRY_SCHEMA_VERSION = "tck_registry_v1"
LOCK_FILENAME = ".tck_publish.lock"
MAX_ERROR_CHARS = 300


class InputValidationError(ValueError):
    """Structured CLI validation error carrying `field_path` and strictly bounded message."""

    def __init__(self, message: str, field_path: str = "root") -> None:
        self.field_path = field_path
        bounded = message if len(message) <= MAX_ERROR_CHARS else message[: MAX_ERROR_CHARS - 3] + "..."
        super().__init__(bounded)


class StaleVersionConflictError(RuntimeError):
    def __init__(self, expected: Optional[str], actual: Optional[str]) -> None:
        self.expected = expected
        self.actual = actual
        super().__init__(
            f"Stale version conflict: expected prior state_hash={expected!r}, "
            f"actual active state_hash={actual!r}."
        )


class LockTimeoutError(RuntimeError):
    def __init__(self, lock_path: Path, timeout_s: float) -> None:
        self.lock_path = lock_path
        self.timeout_s = timeout_s
        super().__init__(
            f"Timed out after {timeout_s:.3f}s waiting for exclusive local lock: {lock_path}"
        )


def _canonical_contract_id(state_hash: str) -> str:
    return f"tck-v17:{state_hash[:16]}"


def _load_json_object(path: Path, label: str) -> Dict[str, Any]:
    if not path.exists():
        raise InputValidationError(f"{label} file not found.", field_path=label)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise InputValidationError(
            f"Malformed JSON in {label} at line {exc.lineno}, col {exc.colno}: {exc.msg}.",
            field_path=label,
        ) from exc
    if not isinstance(raw, dict):
        raise InputValidationError(
            f"{label} root must be a JSON object, got {type(raw).__name__}.",
            field_path=label,
        )
    return raw


def load_and_validate_registry_v17(path: Path) -> Tuple[SafeStaticMapperV17, Dict[str, Any]]:
    raw = _load_json_object(path, "registry")

    sv = raw.get("schema_version")
    if not isinstance(sv, str) or sv != REGISTRY_SCHEMA_VERSION:
        raise InputValidationError(
            f"schema_version must be {REGISTRY_SCHEMA_VERSION!r}, got {bounded_preview(sv)}.",
            field_path="schema_version",
        )

    for key in ("domain", "registry_id", "registry_version"):
        val = raw.get(key)
        if not isinstance(val, str) or not val.strip():
            raise InputValidationError(
                f"{key} must be a non-empty string, got {type(val).__name__}.",
                field_path=key,
            )

    if raw.get("online_learning_enabled") is not False:
        raise InputValidationError(
            "online_learning_enabled must be false (SAFE_STATIC enforced).",
            field_path="online_learning_enabled",
        )

    if "canonical_fields" in raw:
        cf_raw = raw["canonical_fields"]
        if not isinstance(cf_raw, list):
            raise InputValidationError(
                f"canonical_fields must be a non-empty JSON array, got {type(cf_raw).__name__}.",
                field_path="canonical_fields",
            )
        try:
            canonical_fields = validate_target_list_v17(cf_raw, field_path="canonical_fields")
        except ContractValidationError as exc:
            raise InputValidationError(str(exc), field_path=exc.field_path) from exc
    else:
        canonical_fields = IOT_CANONICAL_FIELDS

    ns_raw = raw.get("namespace_contracts", [])
    if not isinstance(ns_raw, list):
        raise InputValidationError(
            f"namespace_contracts must be a JSON array, got {type(ns_raw).__name__}.",
            field_path="namespace_contracts",
        )

    include_defaults = raw.get("include_default_structural_namespaces", True)
    if not isinstance(include_defaults, bool):
        raise InputValidationError(
            f"include_default_structural_namespaces must be a boolean, got {type(include_defaults).__name__}.",
            field_path="include_default_structural_namespaces",
        )

    namespaces: List[NamespaceContract] = list(DEFAULT_STRUCTURAL_NAMESPACES) if include_defaults else []
    seen_ns = {nc.name.lower() for nc in namespaces}

    for idx, item in enumerate(ns_raw):
        item_path = f"namespace_contracts[{idx}]"
        if not isinstance(item, dict):
            raise InputValidationError(
                f"{item_path} must be a JSON object, got {type(item).__name__}.",
                field_path=item_path,
            )

        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            raise InputValidationError(
                f"{item_path}.name must be a non-empty string, got {type(name).__name__}.",
                field_path=f"{item_path}.name",
            )
        if name.lower() in seen_ns:
            raise InputValidationError(
                f"{item_path}.name is a duplicate namespace contract: {bounded_preview(name)}.",
                field_path=f"{item_path}.name",
            )

        mode = item.get("mode")
        if not isinstance(mode, str):
            raise InputValidationError(
                f"{item_path}.mode must be a string, got {type(mode).__name__}.",
                field_path=f"{item_path}.mode",
            )
        if mode not in VALID_NAMESPACE_MODES_V17:
            raise InputValidationError(
                f"{item_path}.mode must be one of {sorted(VALID_NAMESPACE_MODES_V17)}, "
                f"got {bounded_preview(mode)}.",
                field_path=f"{item_path}.mode",
            )

        allow_flat = item.get("allow_flat_prefix", False)
        if not isinstance(allow_flat, bool):
            raise InputValidationError(
                f"{item_path}.allow_flat_prefix must be a boolean, got {type(allow_flat).__name__}.",
                field_path=f"{item_path}.allow_flat_prefix",
            )

        targets_path = f"{item_path}.allowed_targets"
        if "allowed_targets" not in item:
            if mode == "STRUCTURAL_ENVELOPE":
                nc_obj = NamespaceContract(
                    name=name,
                    mode=mode,
                    allowed_targets=OMITTED_ALLOWED_TARGETS,
                    allow_flat_prefix=allow_flat,
                )
            else:
                raise InputValidationError(
                    f"{targets_path}: SCOPED_ENTITY requires explicit non-empty allowed_targets; "
                    "omitted is forbidden.",
                    field_path=targets_path,
                )
        else:
            raw_targets = item["allowed_targets"]
            if not isinstance(raw_targets, list):
                raise InputValidationError(
                    f"{targets_path} must be a non-empty JSON array of known targets, "
                    f"got {type(raw_targets).__name__}.",
                    field_path=targets_path,
                )
            try:
                allowed_tuple = validate_target_list_v17(raw_targets, field_path=targets_path)
            except ContractValidationError as exc:
                raise InputValidationError(str(exc), field_path=exc.field_path) from exc
            nc_obj = NamespaceContract(
                name=name,
                mode=mode,
                allowed_targets=allowed_tuple,
                allow_flat_prefix=allow_flat,
            )

        seen_ns.add(name.lower())
        namespaces.append(nc_obj)

    bindings_raw = raw.get("bindings", [])
    if not isinstance(bindings_raw, list):
        raise InputValidationError(
            f"bindings must be a JSON array, got {type(bindings_raw).__name__}.",
            field_path="bindings",
        )

    bindings: List[TypedAliasBinding] = []
    for idx, b in enumerate(bindings_raw):
        b_path = f"bindings[{idx}]"
        if not isinstance(b, dict):
            raise InputValidationError(
                f"{b_path} must be a JSON object, got {type(b).__name__}.",
                field_path=b_path,
            )
        leaf_tokens = b.get("leaf_tokens")
        if (
            not isinstance(leaf_tokens, list)
            or not leaf_tokens
            or not all(isinstance(tok, str) and tok.strip() and tok == tok.lower() for tok in leaf_tokens)
        ):
            raise InputValidationError(
                f"{b_path}.leaf_tokens must be a non-empty list of lowercase strings.",
                field_path=f"{b_path}.leaf_tokens",
            )
        target = b.get("target")
        if not isinstance(target, str) or target not in IOT_CONTRACTS:
            raise InputValidationError(
                f"{b_path}.target is invalid: {bounded_preview(target)}.",
                field_path=f"{b_path}.target",
            )
        req_type = b.get("required_value_type")
        if not isinstance(req_type, str) or not req_type.strip():
            raise InputValidationError(
                f"{b_path}.required_value_type must be a non-empty string.",
                field_path=f"{b_path}.required_value_type",
            )
        req_unit = b.get("required_unit")
        if not isinstance(req_unit, str) or not req_unit.strip():
            raise InputValidationError(
                f"{b_path}.required_unit must be a non-empty string.",
                field_path=f"{b_path}.required_unit",
            )
        allowed_ns = b.get("allowed_namespaces")
        if allowed_ns is not None:
            if not isinstance(allowed_ns, list) or not all(
                isinstance(ns_name, str) and ns_name.strip() for ns_name in allowed_ns
            ):
                raise InputValidationError(
                    f"{b_path}.allowed_namespaces must be null or a list of non-empty strings.",
                    field_path=f"{b_path}.allowed_namespaces",
                )
            allowed_ns_tuple: Optional[Tuple[str, ...]] = tuple(allowed_ns)
        else:
            allowed_ns_tuple = None

        bindings.append(
            TypedAliasBinding(
                leaf_tokens=tuple(leaf_tokens),
                target=target,
                required_value_type=req_type,
                required_unit=req_unit,
                allowed_namespaces=allowed_ns_tuple,
            )
        )

    registry = TypedAliasRegistry(raw["registry_id"], raw["registry_version"], tuple(bindings))
    try:
        mapper = SafeStaticMapperV17(
            domain=raw["domain"],
            canonical_fields=canonical_fields,
            namespace_contracts=tuple(namespaces),
            alias_registry=registry,
            online_learning_enabled=False,
        )
    except ContractValidationError as exc:
        raise InputValidationError(str(exc), field_path=exc.field_path) from exc
    except (TypeError, ValueError) as exc:
        raise InputValidationError(str(exc), field_path="registry") from exc

    meta = {
        "cli_version": CLI_VERSION,
        "mapper_version": mapper.VERSION,
        "route": mapper.route,
        "online_learning_enabled": mapper.online_learning_enabled,
        "contract_id": _canonical_contract_id(mapper.state_hash),
        "state_hash": mapper.state_hash,
        "domain": mapper.domain,
        "registry_id": registry.registry_id,
        "registry_version": registry.version,
        "n_canonical_fields": len(mapper.canonical_fields),
        "n_namespaces": len(mapper.namespace_contracts),
        "n_bindings": len(registry.bindings),
    }
    return mapper, meta


def load_and_validate_input_batch(path: Path) -> Tuple[str, List[UnlabeledFieldSpec]]:
    raw = _load_json_object(path, "input")
    batch_id = raw.get("batch_id")
    if not isinstance(batch_id, str) or not batch_id.strip():
        raise InputValidationError("input.batch_id must be a non-empty string.", field_path="batch_id")
    fields_raw = raw.get("fields")
    if not isinstance(fields_raw, list) or not fields_raw:
        raise InputValidationError("input.fields must be a non-empty JSON array.", field_path="fields")

    specs: List[UnlabeledFieldSpec] = []
    for idx, f in enumerate(fields_raw):
        f_path = f"fields[{idx}]"
        if not isinstance(f, dict):
            raise InputValidationError(
                f"{f_path} must be a JSON object, got {type(f).__name__}.",
                field_path=f_path,
            )
        for str_key in ("source_key", "value_type", "unit", "schema_version", "sample_value_pattern"):
            if not isinstance(f.get(str_key), str):
                raise InputValidationError(
                    f"{f_path}.{str_key} must be a string, got {type(f.get(str_key)).__name__}.",
                    field_path=f"{f_path}.{str_key}",
                )
        if not isinstance(f.get("nullable"), bool):
            raise InputValidationError(
                f"{f_path}.nullable must be a boolean, got {type(f.get('nullable')).__name__}.",
                field_path=f"{f_path}.nullable",
            )
        specs.append(
            UnlabeledFieldSpec(
                source_key=f["source_key"],
                value_type=f["value_type"],
                unit=f["unit"],
                nullable=f["nullable"],
                schema_version=f["schema_version"],
                sample_value_pattern=f["sample_value_pattern"],
            )
        )
    return batch_id, specs


def run_dry_run_v17(
    mapper: SafeStaticMapperV17,
    meta: Dict[str, Any],
    batch_id: str,
    specs: Sequence[UnlabeledFieldSpec],
) -> Dict[str, Any]:
    results = mapper.map_batch(specs)
    rows: List[Dict[str, Any]] = []
    n_mapped = 0
    n_abstained = 0
    n_rejected = 0
    for spec, res in zip(specs, results):
        if res.status == "MAPPED":
            n_mapped += 1
        elif res.status == "ABSTAIN":
            n_abstained += 1
        else:
            n_rejected += 1
        rows.append(
            {
                "source_key": spec.source_key,
                "status": res.status,
                "target": res.target,
                "reasons": list(res.reasons),
            }
        )
    return {
        "cli_version": CLI_VERSION,
        "mapper_version": mapper.VERSION,
        "route": mapper.route,
        "online_learning_enabled": mapper.online_learning_enabled,
        "contract_id": meta["contract_id"],
        "state_hash": meta["state_hash"],
        "domain": meta["domain"],
        "registry_id": meta["registry_id"],
        "registry_version": meta["registry_version"],
        "batch_id": batch_id,
        "summary": {
            "n_total": len(rows),
            "n_mapped": n_mapped,
            "n_abstained": n_abstained,
            "n_rejected": n_rejected,
        },
        "results": rows,
    }


@contextlib.contextmanager
def _exclusive_local_lock(dest: Path, timeout_s: float) -> Iterator[None]:
    if os.name != "posix" or _fcntl is None:
        raise InputValidationError(
            "Multi-writer local locking requires POSIX fcntl.flock; unavailable on this platform. "
            "Use `preflight`, `validate`, and `dry-run` for single-writer checks.",
            field_path="platform_lock",
        )
    if timeout_s < 0:
        raise InputValidationError("--lock-timeout must be >= 0.", field_path="lock_timeout")

    dest.mkdir(parents=True, exist_ok=True)
    lock_path = dest / LOCK_FILENAME
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    deadline = time.monotonic() + timeout_s
    acquired = False
    try:
        while True:
            try:
                _fcntl.flock(fd, _fcntl.LOCK_EX | _fcntl.LOCK_NB)
                acquired = True
                break
            except OSError as exc:
                if exc.errno not in (errno.EACCES, errno.EAGAIN):
                    raise
                if time.monotonic() >= deadline:
                    raise LockTimeoutError(lock_path, timeout_s) from exc
                time.sleep(0.005)
        yield
    finally:
        if acquired:
            try:
                _fcntl.flock(fd, _fcntl.LOCK_UN)
            except OSError:
                pass
        os.close(fd)


def _write_unique_temp(dest: Path, prefix: str, data: bytes) -> Path:
    tmp_path = dest / f".{prefix}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
    fd = os.open(str(tmp_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    return tmp_path


def _fsync_dir(dest: Path) -> None:
    if os.name != "posix":
        return
    try:
        dfd = os.open(str(dest), os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass


def cmd_preflight(_args: argparse.Namespace) -> int:
    posix_flock = os.name == "posix" and _fcntl is not None
    out = {
        "ok": True,
        "cli_version": CLI_VERSION,
        "mapper_version": SafeStaticMapperV17.VERSION,
        "platform": sys.platform,
        "os_name": os.name,
        "stdlib_only": True,
        "numpy_required": False,
        "numpy_loaded": "numpy" in sys.modules,
        "optimized_mode": not __debug__,
        "route": "SAFE_STATIC",
        "online_learning_enabled": False,
        "single_writer_validate_dryrun_supported": True,
        "posix_multi_writer_lock_supported": posix_flock,
        "notes": (
            "POSIX local flock multi-writer publish/rollback available."
            if posix_flock
            else "Non-POSIX platform detected: single-writer preflight/validate/dry-run supported; "
            "POSIX flock multi-writer publish/rollback is disabled."
        ),
    }
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    _, meta = load_and_validate_registry_v17(Path(args.registry))
    print(json.dumps({"ok": True, **meta}, indent=2, sort_keys=True))
    return 0


def cmd_dry_run(args: argparse.Namespace) -> int:
    mapper, meta = load_and_validate_registry_v17(Path(args.registry))
    batch_id, specs = load_and_validate_input_batch(Path(args.input))
    report = run_dry_run_v17(mapper, meta, batch_id, specs)
    print(json.dumps(report, indent=2, sort_keys=True))
    if args.fail_on_reject and report["summary"]["n_rejected"] > 0:
        return 3
    return 0


def cmd_publish(args: argparse.Namespace) -> int:
    mapper, meta = load_and_validate_registry_v17(Path(args.registry))
    dest = Path(args.dest)

    if args.input:
        batch_id, specs = load_and_validate_input_batch(Path(args.input))
        report = run_dry_run_v17(mapper, meta, batch_id, specs)
        if report["summary"]["n_rejected"] > 0 or (
            not args.allow_abstain and report["summary"]["n_abstained"] > 0
        ):
            print(
                json.dumps(
                    {
                        "ok": False,
                        "error_code": "BATCH_GATE_FAILED",
                        "error": "Pre-publish verification batch failed contract gate; destination untouched.",
                        "summary": report["summary"],
                    },
                    indent=2,
                    sort_keys=True,
                ),
                file=sys.stderr,
            )
            return 3

    with tempfile.TemporaryDirectory(prefix=".tck_v17_stage_") as stage_dir_str:
        stage_dir = Path(stage_dir_str)
        mapper.save_state(stage_dir)
        reloaded = SafeStaticMapperV17.load_state(stage_dir)
        if reloaded.state_hash != mapper.state_hash:
            raise InputValidationError("Staged state hash mismatch before publish.", field_path="state_hash")
        new_state_bytes = (stage_dir / "mapper_v17_state.json").read_bytes()

    with _exclusive_local_lock(dest, args.lock_timeout):
        active_state_path = dest / "mapper_v17_state.json"
        prior_state_path = dest / "prior_mapper_v17_state.json"
        manifest_path = dest / "publish_manifest.json"

        actual_prior_hash: Optional[str] = None
        prior_bytes: Optional[bytes] = None
        if active_state_path.exists():
            prior_bytes = active_state_path.read_bytes()
            actual_prior_hash = json.loads(prior_bytes.decode("utf-8")).get("state_hash")

        if args.expected_prior_hash is not None:
            expected_val = None if args.expected_prior_hash == "" else args.expected_prior_hash
            if actual_prior_hash != expected_val:
                raise StaleVersionConflictError(expected=expected_val, actual=actual_prior_hash)

        tmp_files: List[Path] = []
        try:
            tmp_active = _write_unique_temp(dest, "mapper_v17_state", new_state_bytes)
            tmp_files.append(tmp_active)

            tmp_prior: Optional[Path] = None
            if prior_bytes is not None:
                tmp_prior = _write_unique_temp(dest, "prior_mapper_v17_state", prior_bytes)
                tmp_files.append(tmp_prior)

            manifest = {
                "cli_version": CLI_VERSION,
                "active_contract_id": meta["contract_id"],
                "active_state_hash": mapper.state_hash,
                "active_state_file_sha256": hashlib.sha256(new_state_bytes).hexdigest(),
                "prior_state_hash": actual_prior_hash,
                "prior_state_file_sha256": (
                    hashlib.sha256(prior_bytes).hexdigest() if prior_bytes is not None else None
                ),
                "prior_state_preserved": prior_bytes is not None,
                "route": mapper.route,
                "online_learning_enabled": False,
            }
            manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
            tmp_manifest = _write_unique_temp(dest, "publish_manifest", manifest_bytes)
            tmp_files.append(tmp_manifest)

            if os.environ.get("TCK_V17_TEST_INTERRUPT_BEFORE_REPLACE") == "1":
                os.kill(os.getpid(), signal.SIGINT)

            if tmp_prior is not None:
                os.replace(tmp_prior, prior_state_path)
                tmp_files.remove(tmp_prior)
            os.replace(tmp_active, active_state_path)
            tmp_files.remove(tmp_active)
            os.replace(tmp_manifest, manifest_path)
            tmp_files.remove(tmp_manifest)
            _fsync_dir(dest)
        finally:
            for leftover in tmp_files:
                try:
                    leftover.unlink(missing_ok=True)
                except OSError:
                    pass

    print(json.dumps({"ok": True, **manifest}, indent=2, sort_keys=True))
    return 0


def cmd_rollback(args: argparse.Namespace) -> int:
    dest = Path(args.dest)
    with _exclusive_local_lock(dest, args.lock_timeout):
        active_state_path = dest / "mapper_v17_state.json"
        prior_state_path = dest / "prior_mapper_v17_state.json"
        manifest_path = dest / "publish_manifest.json"
        if not prior_state_path.exists():
            raise InputValidationError("No prior state found for rollback.", field_path="dest")

        prior_bytes = prior_state_path.read_bytes()

        with tempfile.TemporaryDirectory(prefix=".tck_v17_rb_") as rb_dir_str:
            rb_dir = Path(rb_dir_str)
            (rb_dir / "mapper_v17_state.json").write_bytes(prior_bytes)
            restored = SafeStaticMapperV17.load_state(rb_dir)

        tmp_files: List[Path] = []
        try:
            tmp_active = _write_unique_temp(dest, "mapper_v17_state", prior_bytes)
            tmp_files.append(tmp_active)
            manifest = {
                "cli_version": CLI_VERSION,
                "active_contract_id": _canonical_contract_id(restored.state_hash),
                "active_state_hash": restored.state_hash,
                "active_state_file_sha256": hashlib.sha256(prior_bytes).hexdigest(),
                "rolled_back": True,
                "route": restored.route,
                "online_learning_enabled": False,
            }
            tmp_manifest = _write_unique_temp(
                dest,
                "publish_manifest",
                json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8"),
            )
            tmp_files.append(tmp_manifest)

            os.replace(tmp_active, active_state_path)
            tmp_files.remove(tmp_active)
            os.replace(tmp_manifest, manifest_path)
            tmp_files.remove(tmp_manifest)
            _fsync_dir(dest)
        finally:
            for leftover in tmp_files:
                try:
                    leftover.unlink(missing_ok=True)
                except OSError:
                    pass

    print(json.dumps({"ok": True, **manifest}, indent=2, sort_keys=True))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -B -S -m tck_v0.cli_onboard_v17",
        description="Pure-stdlib offline TCK v17 registry CLI with total validation contract and POSIX locking.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_pre = sub.add_parser("preflight", help="Report platform & stdlib-only capabilities.")
    p_pre.set_defaults(func=cmd_preflight)

    p_val = sub.add_parser("validate", help="Validate a versioned registry JSON file.")
    p_val.add_argument("--registry", required=True, help="Path to versioned registry JSON.")
    p_val.set_defaults(func=cmd_validate)

    for cmd_name in ("dry-run", "review"):
        p_dr = sub.add_parser(cmd_name, help="Dry-run / review registry on a synthetic input batch JSON.")
        p_dr.add_argument("--registry", required=True, help="Path to versioned registry JSON.")
        p_dr.add_argument("--input", required=True, help="Path to synthetic input batch JSON.")
        p_dr.add_argument(
            "--fail-on-reject",
            action="store_true",
            help="Exit with code 3 if any field in the batch is REJECTed.",
        )
        p_dr.set_defaults(func=cmd_dry_run)

    p_pub = sub.add_parser("publish", help="Atomically publish validated registry to destination dir.")
    p_pub.add_argument("--registry", required=True, help="Path to versioned registry JSON.")
    p_pub.add_argument("--dest", required=True, help="Destination directory for published state.")
    p_pub.add_argument("--input", default=None, help="Optional pre-publish verification batch JSON.")
    p_pub.add_argument("--allow-abstain", action="store_true")
    p_pub.add_argument("--expected-prior-hash", default=None)
    p_pub.add_argument("--lock-timeout", type=float, default=5.0)
    p_pub.set_defaults(func=cmd_publish)

    p_rb = sub.add_parser("rollback", help="Atomically restore preserved prior state in destination dir.")
    p_rb.add_argument("--dest", required=True, help="Destination directory containing prior state.")
    p_rb.add_argument("--lock-timeout", type=float, default=5.0)
    p_rb.set_defaults(func=cmd_rollback)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
        return int(args.func(args))
    except InputValidationError as exc:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error_code": "VALIDATION_ERROR",
                    "field_path": exc.field_path,
                    "error": str(exc),
                },
                indent=2,
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 2
    except ContractValidationError as exc:
        msg = str(exc)
        if len(msg) > MAX_ERROR_CHARS:
            msg = msg[: MAX_ERROR_CHARS - 3] + "..."
        print(
            json.dumps(
                {
                    "ok": False,
                    "error_code": "VALIDATION_ERROR",
                    "field_path": exc.field_path,
                    "error": msg,
                },
                indent=2,
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 2
    except StaleVersionConflictError as exc:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error_code": "STALE_VERSION_CONFLICT",
                    "expected_prior_hash": exc.expected,
                    "actual_active_hash": exc.actual,
                    "error": str(exc),
                },
                indent=2,
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 4
    except LockTimeoutError as exc:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error_code": "LOCK_TIMEOUT",
                    "lock_timeout_s": exc.timeout_s,
                    "error": str(exc),
                },
                indent=2,
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 5
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2


if __name__ == "__main__":
    raise SystemExit(main())
