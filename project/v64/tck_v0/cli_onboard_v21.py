"""Cross-Platform Transactional Onboarding CLI v21 (POSIX fcntl + Windows msvcrt, 100% stdlib).

Preserves all v17-v20 guarantees (zero NumPy, zero `assert`, bounded full-write `_write_all_fsync_temp`,
single-pointer atomic commit/rollback, mandatory CAS, explicit `commit_outcome`) and adds:
- Real Windows interprocess lock via stdlib `msvcrt.locking(fd, LK_NBLCK, 1)` with timeout -> exit 5.
- Bounded Windows `os.replace` retry on transient `PermissionError` (sharing violation).
- Process-crash safety only (OS releases file locks on process termination); NOT hardware power-loss safe.
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import hashlib
import json
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Iterator, Optional, Sequence

try:
    import fcntl as _fcntl
except ImportError:
    _fcntl = None

try:
    import msvcrt as _msvcrt
except ImportError:
    _msvcrt = None

from tck_v0.cli_onboard_v17 import (
    MAX_ERROR_CHARS,
    InputValidationError,
    LockTimeoutError,
    StaleVersionConflictError,
    load_and_validate_input_batch,
    load_and_validate_registry_v17,
    run_dry_run_v17,
)
from tck_v0.cli_onboard_v18 import (
    COMMIT_FILENAME,
    LOCK_FILENAME,
    REVISIONS_DIRNAME,
    read_active_commit_v18,
)
from tck_v0.cli_onboard_v19 import cmd_dry_run_v19
from tck_v0.cli_onboard_v20 import (
    InjectedFaultV20Error,
    StagedWriteError,
    _fsync_dir,
    _maybe_inject_fault_v20,
    _write_all_fsync_temp,
)
from tck_v0.semantic_contract_v17 import ContractValidationError
from tck_v0.static_mapper_v17 import SafeStaticMapperV17

CLI_VERSION = "21.0.0"
WIN_REPLACE_MAX_RETRIES = 20
WIN_REPLACE_BACKOFF_S = 0.005


def _canonical_contract_id(state_hash: str) -> str:
    return f"tck-v21:{state_hash[:16]}"


def _lock_backend_name(msvcrt_mod: Any = None) -> str:
    if os.name == "posix" and _fcntl is not None and msvcrt_mod is None:
        return "posix_fcntl"
    mod = msvcrt_mod if msvcrt_mod is not None else _msvcrt
    if mod is not None and (os.name == "nt" or msvcrt_mod is not None):
        return "windows_msvcrt"
    return "unsupported"


def _atomic_replace_cross_platform(src: Path, dst: Path) -> None:
    """Atomic os.replace with bounded transient-sharing retry on Windows (nt)."""
    if os.name != "nt":
        os.replace(src, dst)
        return
    last_exc: Optional[OSError] = None
    for _ in range(WIN_REPLACE_MAX_RETRIES):
        try:
            os.replace(src, dst)
            return
        except PermissionError as exc:
            last_exc = exc
            time.sleep(WIN_REPLACE_BACKOFF_S)
    if last_exc is not None:
        raise last_exc


@contextlib.contextmanager
def _exclusive_local_lock_v21(
    dest: Path, timeout_s: float, *, msvcrt_mod: Any = None
) -> Iterator[None]:
    """Cross-platform stdlib interprocess lock: POSIX fcntl.flock or Windows msvcrt.locking."""
    backend = _lock_backend_name(msvcrt_mod=msvcrt_mod)
    if backend == "unsupported":
        raise InputValidationError(
            "No supported stdlib interprocess lock (requires POSIX fcntl or Windows msvcrt).",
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
        if backend == "posix_fcntl":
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
        else:
            mod = msvcrt_mod if msvcrt_mod is not None else _msvcrt
            if os.fstat(fd).st_size == 0:
                os.write(fd, b"\x00")
            while True:
                try:
                    os.lseek(fd, 0, os.SEEK_SET)
                    mod.locking(fd, mod.LK_NBLCK, 1)
                    acquired = True
                    break
                except OSError as exc:
                    if time.monotonic() >= deadline:
                        raise LockTimeoutError(lock_path, timeout_s) from exc
                    time.sleep(0.005)
        yield
    finally:
        if acquired:
            try:
                if backend == "posix_fcntl":
                    _fcntl.flock(fd, _fcntl.LOCK_UN)
                else:
                    mod = msvcrt_mod if msvcrt_mod is not None else _msvcrt
                    os.lseek(fd, 0, os.SEEK_SET)
                    mod.locking(fd, mod.LK_UNLCK, 1)
            except OSError:
                pass
        os.close(fd)


def cmd_preflight_v21(_args: argparse.Namespace) -> int:
    backend = _lock_backend_name()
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
        "lock_backend": backend,
        "interprocess_write_supported": backend in ("posix_fcntl", "windows_msvcrt"),
        "posix_multi_writer_lock_supported": backend == "posix_fcntl",
        "windows_msvcrt_lock_supported": backend == "windows_msvcrt",
        "transactional_cas_required_on_update": True,
        "bounded_full_write_staged_writer": True,
        "power_loss_durability_claimed": False,
    }
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0


def cmd_validate_v21(args: argparse.Namespace) -> int:
    _, meta = load_and_validate_registry_v17(Path(args.registry))
    meta["cli_version"] = CLI_VERSION
    meta["contract_id"] = _canonical_contract_id(meta["state_hash"])
    print(json.dumps({"ok": True, **meta}, indent=2, sort_keys=True))
    return 0


def cmd_read_active_v21(args: argparse.Namespace) -> int:
    info = read_active_commit_v18(Path(args.dest))
    info["cli_version"] = CLI_VERSION
    print(json.dumps(info, indent=2, sort_keys=True))
    return 0


def publish_registry_v21(
    registry_path: Path,
    dest: Path,
    *,
    expected_prior_hash: Optional[str] = None,
    lock_timeout: float = 2.0,
    input_path: Optional[Path] = None,
    allow_abstain: bool = False,
    msvcrt_mod: Any = None,
) -> Dict[str, Any]:
    """Programmatic entry point for transactional publish (supports testing Windows lock branch)."""
    if _lock_backend_name(msvcrt_mod=msvcrt_mod) == "unsupported":
        raise InputValidationError(
            "No supported stdlib interprocess lock on this platform.", field_path="platform_lock"
        )
    _maybe_inject_fault_v20("before_validation")
    mapper, meta = load_and_validate_registry_v17(registry_path)

    if input_path is not None:
        batch_id, specs = load_and_validate_input_batch(input_path)
        report = run_dry_run_v17(mapper, meta, batch_id, specs)
        if report["summary"]["n_rejected"] > 0 or (
            not allow_abstain and report["summary"]["n_abstained"] > 0
        ):
            return {"ok": False, "exit_code": 3, "summary": report["summary"]}

    _maybe_inject_fault_v20("after_validation_before_staging")

    with tempfile.TemporaryDirectory(prefix=".tck_v21_ser_") as ser_str:
        ser_dir = Path(ser_str)
        mapper.save_state(ser_dir)
        state_bytes = (ser_dir / "mapper_v17_state.json").read_bytes()

    state_file_sha = hashlib.sha256(state_bytes).hexdigest()
    new_state_hash = mapper.state_hash

    with _exclusive_local_lock_v21(dest, lock_timeout, msvcrt_mod=msvcrt_mod):
        commit_path = dest / COMMIT_FILENAME
        prior_commit: Optional[Dict[str, Any]] = None
        if commit_path.exists():
            prior_commit = json.loads(commit_path.read_text(encoding="utf-8"))
            actual_active_hash = prior_commit["active_state_hash"]
            if expected_prior_hash is None or expected_prior_hash != actual_active_hash:
                raise StaleVersionConflictError(expected_prior_hash, actual_active_hash)
            next_rev = int(prior_commit["revision"]) + 1
        else:
            if expected_prior_hash is not None:
                raise StaleVersionConflictError(expected_prior_hash, None)
            next_rev = 1

        rev_dir = dest / REVISIONS_DIRNAME
        rel_rev_file = f"{REVISIONS_DIRNAME}/rev_{next_rev:04d}_{new_state_hash[:16]}.json"
        rev_path = dest / rel_rev_file

        tmp_rev = _write_all_fsync_temp(
            rev_dir, f"rev_{next_rev:04d}", state_bytes, stage="revision_snapshot"
        )
        try:
            _atomic_replace_cross_platform(tmp_rev, rev_path)
            _fsync_dir(rev_dir)
        except Exception:
            tmp_rev.unlink(missing_ok=True)
            raise

        commit_doc = {
            "schema_version": "tck_commit_v21",
            "revision": next_rev,
            "active_contract_id": _canonical_contract_id(new_state_hash),
            "active_state_hash": new_state_hash,
            "active_state_file": rel_rev_file,
            "active_state_file_sha256": state_file_sha,
            "prior_state_hash": prior_commit["active_state_hash"] if prior_commit else None,
            "prior_state_file": prior_commit["active_state_file"] if prior_commit else None,
            "prior_state_file_sha256": prior_commit["active_state_file_sha256"] if prior_commit else None,
            "rolled_back": False,
        }
        commit_bytes = json.dumps(commit_doc, indent=2, sort_keys=True).encode("utf-8")

        tmp_commit = _write_all_fsync_temp(dest, "commit", commit_bytes, stage="commit_pointer")
        try:
            hold_s = float(os.environ.get("TCK_V21_HOLD_BEFORE_REPLACE_S", "0") or "0")
            ready_file = os.environ.get("TCK_V21_READY_MARKER")
            if ready_file:
                Path(ready_file).write_text("READY", encoding="utf-8")
            if hold_s > 0:
                time.sleep(hold_s)
            _maybe_inject_fault_v20("after_staging_before_replace")
            _atomic_replace_cross_platform(tmp_commit, commit_path)
            _fsync_dir(dest)
        except Exception:
            tmp_commit.unlink(missing_ok=True)
            raise

        _maybe_inject_fault_v20(
            "after_replace",
            after_replace=True,
            attempted_state_hash=new_state_hash,
            dest=dest,
        )

    return {
        "ok": True,
        "cli_version": CLI_VERSION,
        "lock_backend": _lock_backend_name(msvcrt_mod=msvcrt_mod),
        "commit_outcome": "COMMITTED",
        "revision": next_rev,
        "active_contract_id": commit_doc["active_contract_id"],
        "active_state_hash": new_state_hash,
        "active_state_file": rel_rev_file,
        "prior_state_hash": commit_doc["prior_state_hash"],
        "route": mapper.route,
        "online_learning_enabled": False,
    }


def cmd_publish_v21(args: argparse.Namespace) -> int:
    res = publish_registry_v21(
        Path(args.registry),
        Path(args.dest),
        expected_prior_hash=args.expected_prior_hash,
        lock_timeout=args.lock_timeout,
        input_path=Path(args.input) if args.input else None,
        allow_abstain=args.allow_abstain,
    )
    if not res.get("ok"):
        print(
            json.dumps(
                {
                    "ok": False,
                    "error_code": "BATCH_GATE_FAILED",
                    "commit_outcome": "DEFINITELY_UNCOMMITTED",
                    "reconciliation_required": False,
                    "summary": res["summary"],
                },
                indent=2,
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 3
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0


def cmd_rollback_v21(args: argparse.Namespace) -> int:
    dest = Path(args.dest)
    with _exclusive_local_lock_v21(dest, args.lock_timeout):
        commit_path = dest / COMMIT_FILENAME
        if not commit_path.exists():
            raise InputValidationError("No active commit found to roll back.", field_path="dest")
        current = json.loads(commit_path.read_text(encoding="utf-8"))
        if args.expected_active_hash is not None and args.expected_active_hash != current["active_state_hash"]:
            raise StaleVersionConflictError(args.expected_active_hash, current["active_state_hash"])
        if not current.get("prior_state_file"):
            raise InputValidationError("No prior revision available for rollback.", field_path="prior_state_file")

        prior_path = dest / current["prior_state_file"]
        prior_bytes = prior_path.read_bytes()
        actual_sha = hashlib.sha256(prior_bytes).hexdigest()
        if actual_sha != current["prior_state_file_sha256"]:
            raise ContractValidationError(
                "Prior revision snapshot SHA-256 mismatch; refusing rollback.",
                field_path="prior_state_file_sha256",
            )

        next_rev = int(current["revision"]) + 1
        rb_doc = {
            "schema_version": "tck_commit_v21",
            "revision": next_rev,
            "active_contract_id": _canonical_contract_id(current["prior_state_hash"]),
            "active_state_hash": current["prior_state_hash"],
            "active_state_file": current["prior_state_file"],
            "active_state_file_sha256": actual_sha,
            "prior_state_hash": current["active_state_hash"],
            "prior_state_file": current["active_state_file"],
            "prior_state_file_sha256": current["active_state_file_sha256"],
            "rolled_back": True,
        }
        rb_bytes = json.dumps(rb_doc, indent=2, sort_keys=True).encode("utf-8")
        tmp_commit = _write_all_fsync_temp(dest, "rollback_commit", rb_bytes, stage="commit_pointer")
        try:
            _atomic_replace_cross_platform(tmp_commit, commit_path)
            _fsync_dir(dest)
        except Exception:
            tmp_commit.unlink(missing_ok=True)
            raise

    print(
        json.dumps(
            {
                "ok": True,
                "cli_version": CLI_VERSION,
                "lock_backend": _lock_backend_name(),
                "commit_outcome": "COMMITTED_ROLLBACK",
                "revision": next_rev,
                "active_state_hash": rb_doc["active_state_hash"],
                "active_state_file": rb_doc["active_state_file"],
                "rolled_back": True,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


def build_parser_v21() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="tck-onboard-v21")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("preflight").set_defaults(func=cmd_preflight_v21)
    p_val = sub.add_parser("validate")
    p_val.add_argument("--registry", required=True)
    p_val.set_defaults(func=cmd_validate_v21)
    p_dry = sub.add_parser("dry-run")
    p_dry.add_argument("--registry", default=None)
    p_dry.add_argument("--dest", default=None)
    p_dry.add_argument("--input", required=True)
    p_dry.add_argument("--cache-file", default=None)
    p_dry.add_argument("--write-cache", default=None)
    p_dry.add_argument("--fail-on-reject", action="store_true")
    p_dry.set_defaults(func=cmd_dry_run_v19)
    p_pub = sub.add_parser("publish")
    p_pub.add_argument("--registry", required=True)
    p_pub.add_argument("--dest", required=True)
    p_pub.add_argument("--input", default=None)
    p_pub.add_argument("--expected-prior-hash", default=None)
    p_pub.add_argument("--lock-timeout", type=float, default=2.0)
    p_pub.add_argument("--allow-abstain", action="store_true")
    p_pub.set_defaults(func=cmd_publish_v21)
    p_rb = sub.add_parser("rollback")
    p_rb.add_argument("--dest", required=True)
    p_rb.add_argument("--expected-active-hash", default=None)
    p_rb.add_argument("--lock-timeout", type=float, default=2.0)
    p_rb.set_defaults(func=cmd_rollback_v21)
    p_ra = sub.add_parser("read-active")
    p_ra.add_argument("--dest", required=True)
    p_ra.set_defaults(func=cmd_read_active_v21)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser_v21()
    try:
        args = parser.parse_args(argv)
        return int(args.func(args))
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 2
    except StagedWriteError as exc:
        print(json.dumps({"ok": False, "error_code": "STAGED_WRITE_ERROR", "stage": exc.stage, "reason": exc.reason, "commit_outcome": exc.commit_outcome, "reconciliation_required": False, "error": str(exc)[:MAX_ERROR_CHARS]}, indent=2, sort_keys=True), file=sys.stderr)
        return 7
    except InjectedFaultV20Error as exc:
        payload: Dict[str, Any] = {"ok": False, "error_code": "INJECTED_FAULT", "boundary": exc.boundary, "commit_outcome": exc.commit_outcome, "reconciliation_required": exc.after_replace, "error": str(exc)[:MAX_ERROR_CHARS]}
        if exc.after_replace:
            payload["attempted_state_hash"] = exc.attempted_state_hash
            payload["reconciliation_command"] = f"read-active --dest {exc.dest}"
        print(json.dumps(payload, indent=2, sort_keys=True), file=sys.stderr)
        return 6
    except LockTimeoutError as exc:
        print(json.dumps({"ok": False, "error_code": "LOCK_TIMEOUT", "commit_outcome": "DEFINITELY_UNCOMMITTED", "reconciliation_required": False, "error": str(exc)[:MAX_ERROR_CHARS]}, indent=2, sort_keys=True), file=sys.stderr)
        return 5
    except StaleVersionConflictError as exc:
        print(json.dumps({"ok": False, "error_code": "STALE_VERSION_CONFLICT", "commit_outcome": "DEFINITELY_UNCOMMITTED", "reconciliation_required": False, "expected_prior_hash": exc.expected, "actual_active_hash": exc.actual, "error": str(exc)[:MAX_ERROR_CHARS]}, indent=2, sort_keys=True), file=sys.stderr)
        return 4
    except (ContractValidationError, InputValidationError, ValueError, TypeError, json.JSONDecodeError) as exc:
        fp = getattr(exc, "field_path", "cli_input")
        print(json.dumps({"ok": False, "error_code": "VALIDATION_ERROR", "field_path": fp, "commit_outcome": "DEFINITELY_UNCOMMITTED", "reconciliation_required": False, "error": str(exc)[:MAX_ERROR_CHARS]}, indent=2, sort_keys=True), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
