"""Hardened Transactional Offline Onboarding CLI v20 (100% stdlib, zero NumPy, zero `assert`).

Carries forward all v17 total-validation, v18 transactional CAS/single-pointer commit, and
v19 revision-bound dry-run/cache-invalidation/human-review guarantees, and fixes the v18
staged-file-writer and platform/outcome audit findings:
1. Bounded full-write staged writer (`_write_all_fsync_temp`):
   - Loops on short `os.write` counts until all bytes are written.
   - Fails closed immediately on zero-progress writes (`n <= 0`), bounded `EINTR` retries
     (`max_eintr=8`), hard I/O interruptions, or `fstat` size mismatch.
   - Unlinks partial `.tmp` files on any failure so no incomplete revision or orphan remains.
2. Fail-closed unsupported-platform check BEFORE any directory creation or file write:
   - On non-POSIX / missing `fcntl` (or offline test hook `TCK_V20_SIMULATE_PLATFORM=win32`),
     `publish` and `rollback` return structured exit `2` (`DEFINITELY_UNCOMMITTED`) before
     calling `mkdir` or creating `.tck_publish.lock`.
3. Explicit machine-readable `commit_outcome` on every publish/rollback failure:
   - Pre-replace failures -> `"commit_outcome": "DEFINITELY_UNCOMMITTED"`,
     `"reconciliation_required": false`.
   - Post-replace failures (`after_replace`) -> `"commit_outcome": "COMMITTED_AFTER_REPLACE_VERIFY_ACTIVE"`,
     `"reconciliation_required": true`, `"attempted_state_hash": <hash>`,
     `"reconciliation_command": "read-active --dest <dest>"`.

Exit codes:
  0 = success
  2 = VALIDATION_ERROR (including malformed mode/types and unsupported-platform fail-closed)
  3 = BATCH_GATE_FAILED
  4 = STALE_VERSION_CONFLICT
  5 = LOCK_TIMEOUT
  6 = INJECTED_FAULT
  7 = STAGED_WRITE_ERROR (zero progress, hard interruption, EINTR exhaustion, size mismatch)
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
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, Optional, Sequence

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - non-POSIX platforms (e.g. Windows)
    _fcntl = None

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
from tck_v0.semantic_contract_v17 import ContractValidationError
from tck_v0.static_mapper_v17 import SafeStaticMapperV17

CLI_VERSION = "20.0.0"
MAX_EINTR_RETRIES = 8


class InjectedFaultV20Error(RuntimeError):
    """Offline fault-injection exception carrying explicit commit-outcome classification."""

    def __init__(
        self,
        boundary: str,
        *,
        after_replace: bool = False,
        attempted_state_hash: Optional[str] = None,
        dest: Optional[Path] = None,
    ) -> None:
        self.boundary = boundary
        self.after_replace = after_replace
        self.attempted_state_hash = attempted_state_hash
        self.dest = dest
        self.commit_outcome = (
            "COMMITTED_AFTER_REPLACE_VERIFY_ACTIVE"
            if after_replace
            else "DEFINITELY_UNCOMMITTED"
        )
        super().__init__(f"Injected offline fault at boundary: {boundary}")


class StagedWriteError(OSError):
    """Raised when staged file writing fails closed (short/zero/interrupted/size mismatch)."""

    def __init__(self, stage: str, reason: str, message: str) -> None:
        self.stage = stage
        self.reason = reason
        self.commit_outcome = "DEFINITELY_UNCOMMITTED"
        super().__init__(f"Staged write failed at {stage} ({reason}): {message}")


def _is_posix_write_supported() -> bool:
    if os.environ.get("TCK_V20_SIMULATE_PLATFORM") == "win32":
        return False
    return os.name == "posix" and _fcntl is not None


def _require_supported_write_platform() -> None:
    """Fail closed BEFORE creating directories, lockfiles, or staged temp files."""
    if not _is_posix_write_supported():
        raise InputValidationError(
            "Transactional publish/rollback requires POSIX fcntl.flock; unsupported on this platform. "
            "No files were created or modified. Use `preflight`, `validate`, `dry-run`, or `read-active`.",
            field_path="platform_lock",
        )


def _maybe_inject_fault_v20(
    boundary: str,
    *,
    after_replace: bool = False,
    attempted_state_hash: Optional[str] = None,
    dest: Optional[Path] = None,
) -> None:
    if os.environ.get("TCK_V20_INJECT_FAULT") == boundary:
        raise InjectedFaultV20Error(
            boundary,
            after_replace=after_replace,
            attempted_state_hash=attempted_state_hash,
            dest=dest,
        )


def _canonical_contract_id(state_hash: str) -> str:
    return f"tck-v20:{state_hash[:16]}"


def _make_fault_injected_write_fn(stage: str) -> Callable[[int, memoryview], int]:
    """Optional offline write-fault injector controlled by `TCK_V20_WRITE_FAULT=<stage>:<mode>`."""
    spec = os.environ.get("TCK_V20_WRITE_FAULT", "").strip()
    if not spec or ":" not in spec:
        return os.write
    target_stage, mode = spec.split(":", 1)
    if target_stage != stage:
        return os.write

    state = {"calls": 0}
    real_write = os.write

    if mode == "full_write":
        return real_write

    if mode == "short_write":
        def _short_write(fd: int, buf: memoryview) -> int:
            chunk = bytes(buf[:17])
            return real_write(fd, chunk)
        return _short_write

    if mode == "zero_progress":
        def _zero_write(fd: int, buf: memoryview) -> int:
            return 0
        return _zero_write

    if mode == "interrupt_eintr_recover":
        def _eintr_then_write(fd: int, buf: memoryview) -> int:
            state["calls"] += 1
            if state["calls"] <= 2:
                raise InterruptedError(errno.EINTR, "Simulated transient EINTR")
            return real_write(fd, buf[:29])
        return _eintr_then_write

    if mode == "interrupt_hard":
        def _hard_interrupt(fd: int, buf: memoryview) -> int:
            state["calls"] += 1
            if state["calls"] == 1:
                return real_write(fd, buf[:11])
            raise OSError(errno.EIO, "Simulated hard I/O interruption mid-write")
        return _hard_interrupt

    raise InputValidationError(
        f"Unknown TCK_V20_WRITE_FAULT mode: {mode!r}", field_path="TCK_V20_WRITE_FAULT"
    )


def _write_all_fsync_temp(
    directory: Path,
    prefix: str,
    data: bytes,
    *,
    stage: str,
    max_eintr: int = MAX_EINTR_RETRIES,
    write_fn: Optional[Callable[[int, Any], int]] = None,
) -> Path:
    """Write ALL bytes to a new temp file with bounded short-write/EINTR handling, fsync, and cleanup."""
    directory.mkdir(parents=True, exist_ok=True)
    tmp_path = directory / f".{prefix}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
    writer = write_fn if write_fn is not None else _make_fault_injected_write_fn(stage)

    fd = os.open(str(tmp_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600)
    fd_closed = False
    try:
        view = memoryview(data)
        total = len(data)
        offset = 0
        eintr_count = 0
        steps = 0
        max_steps = total + max_eintr + 4

        while offset < total:
            steps += 1
            if steps > max_steps:
                raise StagedWriteError(stage, "bounded_step_limit", f"Exceeded {max_steps} write iterations.")
            try:
                written = writer(fd, view[offset:])
            except InterruptedError as exc:
                eintr_count += 1
                if eintr_count > max_eintr:
                    raise StagedWriteError(
                        stage, "eintr_limit_exceeded", f"Exceeded {max_eintr} EINTR retries."
                    ) from exc
                continue
            except OSError as exc:
                if exc.errno == errno.EINTR:
                    eintr_count += 1
                    if eintr_count > max_eintr:
                        raise StagedWriteError(
                            stage, "eintr_limit_exceeded", f"Exceeded {max_eintr} EINTR retries."
                        ) from exc
                    continue
                raise StagedWriteError(stage, "interrupted_io", str(exc)) from exc

            if not isinstance(written, int) or written <= 0:
                raise StagedWriteError(
                    stage,
                    "zero_progress",
                    f"os.write returned non-positive byte count ({written!r}) at offset {offset}/{total}.",
                )
            if offset + written > total:
                raise StagedWriteError(
                    stage,
                    "write_overflow",
                    f"os.write returned {written} bytes exceeding remaining {total - offset}.",
                )
            offset += written

        os.fsync(fd)
        st_size = os.fstat(fd).st_size
        if st_size != total:
            raise StagedWriteError(
                stage, "size_mismatch", f"fstat size {st_size} != expected {total}."
            )
        os.close(fd)
        fd_closed = True
        return tmp_path
    except Exception:
        if not fd_closed:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _fsync_dir(directory: Path) -> None:
    if os.name != "posix":
        return
    try:
        dfd = os.open(str(directory), os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass


@contextlib.contextmanager
def _exclusive_local_lock_v20(dest: Path, timeout_s: float) -> Iterator[None]:
    _require_supported_write_platform()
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


def cmd_preflight_v20(_args: argparse.Namespace) -> int:
    posix_flock = _is_posix_write_supported()
    simulated_plat = os.environ.get("TCK_V20_SIMULATE_PLATFORM")
    out = {
        "ok": True,
        "cli_version": CLI_VERSION,
        "mapper_version": SafeStaticMapperV17.VERSION,
        "platform": simulated_plat if simulated_plat else sys.platform,
        "os_name": "nt" if simulated_plat == "win32" else os.name,
        "stdlib_only": True,
        "numpy_required": False,
        "numpy_loaded": "numpy" in sys.modules,
        "optimized_mode": not __debug__,
        "route": "SAFE_STATIC",
        "online_learning_enabled": False,
        "single_writer_validate_dryrun_supported": True,
        "posix_multi_writer_lock_supported": posix_flock,
        "transactional_cas_required_on_update": True,
        "bounded_full_write_staged_writer": True,
        "fail_closed_before_writes_on_unsupported_platform": True,
        "atomic_commit_model": "immutable_revision_plus_single_os_replace_commit_pointer",
    }
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0


def cmd_validate_v20(args: argparse.Namespace) -> int:
    _, meta = load_and_validate_registry_v17(Path(args.registry))
    meta["cli_version"] = CLI_VERSION
    meta["contract_id"] = _canonical_contract_id(meta["state_hash"])
    print(json.dumps({"ok": True, **meta}, indent=2, sort_keys=True))
    return 0


def cmd_read_active_v20(args: argparse.Namespace) -> int:
    info = read_active_commit_v18(Path(args.dest))
    info["cli_version"] = CLI_VERSION
    print(json.dumps(info, indent=2, sort_keys=True))
    return 0


def cmd_publish_v20(args: argparse.Namespace) -> int:
    # Fail closed on unsupported platform BEFORE touching disk or creating dest/
    _require_supported_write_platform()
    _maybe_inject_fault_v20("before_validation")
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
                        "commit_outcome": "DEFINITELY_UNCOMMITTED",
                        "reconciliation_required": False,
                        "summary": report["summary"],
                    },
                    indent=2,
                    sort_keys=True,
                ),
                file=sys.stderr,
            )
            return 3

    _maybe_inject_fault_v20("after_validation_before_staging")

    with tempfile.TemporaryDirectory(prefix=".tck_v20_ser_") as ser_str:
        ser_dir = Path(ser_str)
        mapper.save_state(ser_dir)
        state_bytes = (ser_dir / "mapper_v17_state.json").read_bytes()

    state_file_sha = hashlib.sha256(state_bytes).hexdigest()
    new_state_hash = mapper.state_hash

    with _exclusive_local_lock_v20(dest, args.lock_timeout):
        commit_path = dest / COMMIT_FILENAME
        prior_commit: Optional[Dict[str, Any]] = None
        if commit_path.exists():
            prior_commit = json.loads(commit_path.read_text(encoding="utf-8"))
            actual_active_hash = prior_commit["active_state_hash"]
            if args.expected_prior_hash is None or args.expected_prior_hash != actual_active_hash:
                raise StaleVersionConflictError(args.expected_prior_hash, actual_active_hash)
            next_rev = int(prior_commit["revision"]) + 1
        else:
            if args.expected_prior_hash is not None:
                raise StaleVersionConflictError(args.expected_prior_hash, None)
            next_rev = 1

        rev_dir = dest / REVISIONS_DIRNAME
        rel_rev_file = f"{REVISIONS_DIRNAME}/rev_{next_rev:04d}_{new_state_hash[:16]}.json"
        rev_path = dest / rel_rev_file

        # Stage 1: Immutable revision snapshot with bounded full-write + fsync
        tmp_rev = _write_all_fsync_temp(
            rev_dir, f"rev_{next_rev:04d}", state_bytes, stage="revision_snapshot"
        )
        try:
            os.replace(tmp_rev, rev_path)
            _fsync_dir(rev_dir)
        except Exception:
            tmp_rev.unlink(missing_ok=True)
            raise

        commit_doc = {
            "schema_version": "tck_commit_v20",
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

        # Stage 2: Commit pointer staged file with bounded full-write + fsync
        tmp_commit = _write_all_fsync_temp(
            dest, "commit", commit_bytes, stage="commit_pointer"
        )
        try:
            _maybe_inject_fault_v20("after_staging_before_replace")
            os.replace(tmp_commit, commit_path)
            _fsync_dir(dest)
        except Exception:
            tmp_commit.unlink(missing_ok=True)
            raise

        # Post-replace fault: atomic pointer flip HAS ALREADY OCCURRED on disk!
        _maybe_inject_fault_v20(
            "after_replace",
            after_replace=True,
            attempted_state_hash=new_state_hash,
            dest=dest,
        )

    print(
        json.dumps(
            {
                "ok": True,
                "cli_version": CLI_VERSION,
                "commit_outcome": "COMMITTED",
                "revision": next_rev,
                "active_contract_id": commit_doc["active_contract_id"],
                "active_state_hash": new_state_hash,
                "active_state_file": rel_rev_file,
                "prior_state_hash": commit_doc["prior_state_hash"],
                "route": mapper.route,
                "online_learning_enabled": False,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


def cmd_rollback_v20(args: argparse.Namespace) -> int:
    _require_supported_write_platform()
    dest = Path(args.dest)
    with _exclusive_local_lock_v20(dest, args.lock_timeout):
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
            "schema_version": "tck_commit_v20",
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
            os.replace(tmp_commit, commit_path)
            _fsync_dir(dest)
        except Exception:
            tmp_commit.unlink(missing_ok=True)
            raise

    print(
        json.dumps(
            {
                "ok": True,
                "cli_version": CLI_VERSION,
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


def build_parser_v20() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tck-onboard-v20",
        description="Hardened transactional onboarding CLI v20 (bounded staged writer + fail-closed platform guard).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_pre = sub.add_parser("preflight")
    p_pre.set_defaults(func=cmd_preflight_v20)

    p_val = sub.add_parser("validate")
    p_val.add_argument("--registry", required=True)
    p_val.set_defaults(func=cmd_validate_v20)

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
    p_pub.set_defaults(func=cmd_publish_v20)

    p_rb = sub.add_parser("rollback")
    p_rb.add_argument("--dest", required=True)
    p_rb.add_argument("--expected-active-hash", default=None)
    p_rb.add_argument("--lock-timeout", type=float, default=2.0)
    p_rb.set_defaults(func=cmd_rollback_v20)

    p_ra = sub.add_parser("read-active")
    p_ra.add_argument("--dest", required=True)
    p_ra.set_defaults(func=cmd_read_active_v20)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser_v20()
    try:
        args = parser.parse_args(argv)
        return int(args.func(args))
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 2
    except StagedWriteError as exc:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error_code": "STAGED_WRITE_ERROR",
                    "stage": exc.stage,
                    "reason": exc.reason,
                    "commit_outcome": exc.commit_outcome,
                    "reconciliation_required": False,
                    "error": str(exc)[:MAX_ERROR_CHARS],
                },
                indent=2,
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 7
    except InjectedFaultV20Error as exc:
        payload: Dict[str, Any] = {
            "ok": False,
            "error_code": "INJECTED_FAULT",
            "boundary": exc.boundary,
            "commit_outcome": exc.commit_outcome,
            "reconciliation_required": exc.after_replace,
            "error": str(exc)[:MAX_ERROR_CHARS],
        }
        if exc.after_replace:
            payload["attempted_state_hash"] = exc.attempted_state_hash
            payload["reconciliation_command"] = f"read-active --dest {exc.dest}"
        print(json.dumps(payload, indent=2, sort_keys=True), file=sys.stderr)
        return 6
    except LockTimeoutError as exc:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error_code": "LOCK_TIMEOUT",
                    "commit_outcome": "DEFINITELY_UNCOMMITTED",
                    "reconciliation_required": False,
                    "error": str(exc)[:MAX_ERROR_CHARS],
                },
                indent=2,
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 5
    except StaleVersionConflictError as exc:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error_code": "STALE_VERSION_CONFLICT",
                    "commit_outcome": "DEFINITELY_UNCOMMITTED",
                    "reconciliation_required": False,
                    "expected_prior_hash": exc.expected,
                    "actual_active_hash": exc.actual,
                    "error": str(exc)[:MAX_ERROR_CHARS],
                },
                indent=2,
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 4
    except (ContractValidationError, InputValidationError, ValueError, TypeError, json.JSONDecodeError) as exc:
        fp = getattr(exc, "field_path", "cli_input")
        print(
            json.dumps(
                {
                    "ok": False,
                    "error_code": "VALIDATION_ERROR",
                    "field_path": fp,
                    "commit_outcome": "DEFINITELY_UNCOMMITTED",
                    "reconciliation_required": False,
                    "error": str(exc)[:MAX_ERROR_CHARS],
                },
                indent=2,
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
