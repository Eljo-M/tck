"""Transactional Offline Onboarding CLI v18 wrapping pure-stdlib `SafeStaticMapperV17`.

Carries forward all v17 total validation repairs (100% stdlib, zero NumPy, zero `assert`,
exact `field_path`, bounded stderr <= 512 bytes) and fixes v17's transactional gaps:
1. Single-file atomic commit pointer (`current_commit.json`) referencing immutable fsynced
   revision snapshots (`revisions/rev_<NNNN>_<hash16>.json`). Concurrent readers can ONLY
   observe an intact old or intact new revision (zero torn reads).
2. Mandatory optimistic CAS (`--expected-prior-hash` REQUIRED on every update to an existing
   destination). Both stale-hash retries AND blind retries omitting `--expected-prior-hash`
   fail with exit `4` (`STALE_VERSION_CONFLICT`), preventing an old writer from reinstating
   removed permissions.
3. Single-file atomic `rollback` (monotonic `revision + 1`, exact prior bytes verified by
   SHA-256, optional `--expected-active-hash` guard).
4. Read-only `read-active` subcommand for independent reader verification (zero writes).
5. Offline fault-injection boundaries (`TCK_V18_INJECT_FAULT` in `before_validation`,
   `after_validation_before_staging`, `after_staging_before_replace`, `after_replace`; exit `6`).

Exit codes:
  0 = success
  2 = VALIDATION_ERROR
  3 = BATCH_GATE_FAILED
  4 = STALE_VERSION_CONFLICT (missing or mismatched --expected-prior-hash / --expected-active-hash)
  5 = LOCK_TIMEOUT
  6 = INJECTED_FAULT (offline test fault injection only)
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
from typing import Any, Dict, Iterator, List, Optional, Sequence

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
from tck_v0.semantic_contract_v17 import ContractValidationError
from tck_v0.static_mapper_v17 import SafeStaticMapperV17

CLI_VERSION = "18.0.0"
LOCK_FILENAME = ".tck_publish.lock"
COMMIT_FILENAME = "current_commit.json"
REVISIONS_DIRNAME = "revisions"


class InjectedFaultError(RuntimeError):
    """Raised strictly during offline fault-injection tests at named transaction boundaries."""

    def __init__(self, boundary: str) -> None:
        self.boundary = boundary
        super().__init__(f"Injected offline fault at boundary: {boundary}")


def _maybe_inject_fault(boundary: str) -> None:
    if os.environ.get("TCK_V18_INJECT_FAULT") == boundary:
        raise InjectedFaultError(boundary)


def _canonical_contract_id(state_hash: str) -> str:
    return f"tck-v18:{state_hash[:16]}"


@contextlib.contextmanager
def _exclusive_local_lock(dest: Path, timeout_s: float) -> Iterator[None]:
    if os.name != "posix" or _fcntl is None:
        raise InputValidationError(
            "Multi-writer transactional publish/rollback requires POSIX fcntl.flock; "
            "unavailable on this platform. Use `preflight`, `validate`, `dry-run`, or `read-active`.",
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


def _write_fsync_temp(directory: Path, prefix: str, data: bytes) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    tmp_path = directory / f".{prefix}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
    fd = os.open(str(tmp_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    return tmp_path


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


def read_active_commit_v18(dest: Path) -> Dict[str, Any]:
    """Read-only atomic snapshot reader: verifies commit pointer + immutable revision SHA-256 + cold load."""
    commit_path = dest / COMMIT_FILENAME
    if not commit_path.exists():
        raise InputValidationError("No active commit found in destination.", field_path="dest")
    commit = json.loads(commit_path.read_text(encoding="utf-8"))
    rel_state = commit["active_state_file"]
    state_path = dest / rel_state
    state_bytes = state_path.read_bytes()
    actual_sha = hashlib.sha256(state_bytes).hexdigest()
    if actual_sha != commit["active_state_file_sha256"]:
        raise ContractValidationError(
            "Committed revision file SHA-256 mismatch (corrupted snapshot).",
            field_path="active_state_file_sha256",
        )
    with tempfile.TemporaryDirectory(prefix=".tck_v18_read_") as rd_str:
        rd = Path(rd_str)
        (rd / "mapper_v17_state.json").write_bytes(state_bytes)
        mapper = SafeStaticMapperV17.load_state(rd)
    if mapper.state_hash != commit["active_state_hash"]:
        raise ContractValidationError(
            "Loaded mapper state_hash does not match committed active_state_hash.",
            field_path="active_state_hash",
        )
    return {
        "ok": True,
        "cli_version": CLI_VERSION,
        "revision": commit["revision"],
        "active_contract_id": commit["active_contract_id"],
        "active_state_hash": commit["active_state_hash"],
        "active_state_file": rel_state,
        "active_state_file_sha256": actual_sha,
        "prior_state_hash": commit.get("prior_state_hash"),
        "rolled_back": commit.get("rolled_back", False),
        "route": mapper.route,
        "online_learning_enabled": mapper.online_learning_enabled,
        "namespace_permissions": {
            nc.name: list(nc.allowed_targets) for nc in mapper.namespace_contracts
        },
    }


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
        "transactional_cas_required_on_update": True,
        "atomic_commit_model": "immutable_revision_plus_single_os_replace_commit_pointer",
    }
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    _, meta = load_and_validate_registry_v17(Path(args.registry))
    meta["cli_version"] = CLI_VERSION
    meta["contract_id"] = _canonical_contract_id(meta["state_hash"])
    print(json.dumps({"ok": True, **meta}, indent=2, sort_keys=True))
    return 0


def cmd_dry_run(args: argparse.Namespace) -> int:
    mapper, meta = load_and_validate_registry_v17(Path(args.registry))
    batch_id, specs = load_and_validate_input_batch(Path(args.input))
    report = run_dry_run_v17(mapper, meta, batch_id, specs)
    report["cli_version"] = CLI_VERSION
    report["contract_id"] = _canonical_contract_id(mapper.state_hash)
    print(json.dumps(report, indent=2, sort_keys=True))
    if args.fail_on_reject and report["summary"]["n_rejected"] > 0:
        return 3
    return 0


def cmd_read_active(args: argparse.Namespace) -> int:
    info = read_active_commit_v18(Path(args.dest))
    print(json.dumps(info, indent=2, sort_keys=True))
    return 0


def cmd_publish(args: argparse.Namespace) -> int:
    _maybe_inject_fault("before_validation")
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

    _maybe_inject_fault("after_validation_before_staging")

    with tempfile.TemporaryDirectory(prefix=".tck_v18_stage_") as stage_dir_str:
        stage_dir = Path(stage_dir_str)
        mapper.save_state(stage_dir)
        reloaded = SafeStaticMapperV17.load_state(stage_dir)
        if reloaded.state_hash != mapper.state_hash:
            raise InputValidationError("Staged state hash mismatch before publish.", field_path="state_hash")
        new_state_bytes = (stage_dir / "mapper_v17_state.json").read_bytes()
    new_state_sha = hashlib.sha256(new_state_bytes).hexdigest()

    with _exclusive_local_lock(dest, args.lock_timeout):
        commit_path = dest / COMMIT_FILENAME
        revisions_dir = dest / REVISIONS_DIRNAME
        revisions_dir.mkdir(parents=True, exist_ok=True)

        current_commit: Optional[Dict[str, Any]] = None
        if commit_path.exists():
            current_commit = json.loads(commit_path.read_text(encoding="utf-8"))

        # Strict Conflict Rule:
        # - Bootstrap (no current_commit): --expected-prior-hash must be None or "".
        # - Update (current_commit exists): --expected-prior-hash is MANDATORY and MUST match
        #   current_commit["active_state_hash"] (no silent blind overwrite ever).
        if current_commit is None:
            if args.expected_prior_hash not in (None, ""):
                raise StaleVersionConflictError(expected=args.expected_prior_hash, actual=None)
            next_revision = 1
            prior_state_file: Optional[str] = None
            prior_state_hash: Optional[str] = None
            prior_state_sha: Optional[str] = None
            prior_revision: Optional[int] = None
        else:
            actual_hash = current_commit["active_state_hash"]
            if args.expected_prior_hash is None or args.expected_prior_hash != actual_hash:
                raise StaleVersionConflictError(expected=args.expected_prior_hash, actual=actual_hash)
            next_revision = int(current_commit["revision"]) + 1
            prior_state_file = current_commit["active_state_file"]
            prior_state_hash = actual_hash
            prior_state_sha = current_commit["active_state_file_sha256"]
            prior_revision = int(current_commit["revision"])

        rev_rel = f"{REVISIONS_DIRNAME}/rev_{next_revision:04d}_{mapper.state_hash[:16]}.json"
        rev_path = dest / rev_rel

        tmp_files: List[Path] = []
        try:
            # Stage immutable revision snapshot first and fsync
            tmp_rev = _write_fsync_temp(revisions_dir, f"rev_{next_revision:04d}", new_state_bytes)
            tmp_files.append(tmp_rev)

            commit_obj = {
                "cli_version": CLI_VERSION,
                "revision": next_revision,
                "active_contract_id": _canonical_contract_id(mapper.state_hash),
                "active_state_file": rev_rel,
                "active_state_hash": mapper.state_hash,
                "active_state_file_sha256": new_state_sha,
                "prior_revision": prior_revision,
                "prior_state_file": prior_state_file,
                "prior_state_hash": prior_state_hash,
                "prior_state_file_sha256": prior_state_sha,
                "prior_state_preserved": prior_state_file is not None,
                "rolled_back": False,
                "route": mapper.route,
                "online_learning_enabled": False,
            }
            commit_bytes = json.dumps(commit_obj, indent=2, sort_keys=True).encode("utf-8")
            tmp_commit = _write_fsync_temp(dest, "current_commit", commit_bytes)
            tmp_files.append(tmp_commit)

            # Place immutable revision file into revisions/ (invisible to readers until commit pointer replaces)
            os.replace(tmp_rev, rev_path)
            tmp_files.remove(tmp_rev)
            _fsync_dir(revisions_dir)

            _maybe_inject_fault("after_staging_before_replace")

            # SINGLE atomic commit point: readers see strictly old or new commit!
            os.replace(tmp_commit, commit_path)
            tmp_files.remove(tmp_commit)
            _fsync_dir(dest)

            _maybe_inject_fault("after_replace")
        finally:
            for leftover in tmp_files:
                try:
                    leftover.unlink(missing_ok=True)
                except OSError:
                    pass

    print(json.dumps({"ok": True, **commit_obj}, indent=2, sort_keys=True))
    return 0


def cmd_rollback(args: argparse.Namespace) -> int:
    dest = Path(args.dest)
    with _exclusive_local_lock(dest, args.lock_timeout):
        commit_path = dest / COMMIT_FILENAME
        if not commit_path.exists():
            raise InputValidationError("No active commit found for rollback.", field_path="dest")
        current_commit = json.loads(commit_path.read_text(encoding="utf-8"))
        if args.expected_active_hash is not None and args.expected_active_hash != current_commit["active_state_hash"]:
            raise StaleVersionConflictError(
                expected=args.expected_active_hash, actual=current_commit["active_state_hash"]
            )
        prior_rel = current_commit.get("prior_state_file")
        if not prior_rel or not (dest / prior_rel).exists():
            raise InputValidationError("No prior revision snapshot preserved for rollback.", field_path="dest")

        prior_bytes = (dest / prior_rel).read_bytes()
        prior_sha = hashlib.sha256(prior_bytes).hexdigest()
        if prior_sha != current_commit.get("prior_state_file_sha256"):
            raise ContractValidationError("Prior revision SHA-256 mismatch on rollback.", field_path="prior_state_file")

        with tempfile.TemporaryDirectory(prefix=".tck_v18_rb_") as rb_str:
            rb_dir = Path(rb_str)
            (rb_dir / "mapper_v17_state.json").write_bytes(prior_bytes)
            restored = SafeStaticMapperV17.load_state(rb_dir)

        next_revision = int(current_commit["revision"]) + 1
        commit_obj = {
            "cli_version": CLI_VERSION,
            "revision": next_revision,
            "active_contract_id": _canonical_contract_id(restored.state_hash),
            "active_state_file": prior_rel,
            "active_state_hash": restored.state_hash,
            "active_state_file_sha256": prior_sha,
            "prior_revision": int(current_commit["revision"]),
            "prior_state_file": current_commit["active_state_file"],
            "prior_state_hash": current_commit["active_state_hash"],
            "prior_state_file_sha256": current_commit["active_state_file_sha256"],
            "prior_state_preserved": True,
            "rolled_back": True,
            "route": restored.route,
            "online_learning_enabled": False,
        }
        tmp_files: List[Path] = []
        try:
            tmp_commit = _write_fsync_temp(
                dest, "current_commit", json.dumps(commit_obj, indent=2, sort_keys=True).encode("utf-8")
            )
            tmp_files.append(tmp_commit)
            _maybe_inject_fault("after_staging_before_replace")
            os.replace(tmp_commit, commit_path)
            tmp_files.remove(tmp_commit)
            _fsync_dir(dest)
            _maybe_inject_fault("after_replace")
        finally:
            for leftover in tmp_files:
                try:
                    leftover.unlink(missing_ok=True)
                except OSError:
                    pass

    print(json.dumps({"ok": True, **commit_obj}, indent=2, sort_keys=True))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -B -S -m tck_v0.cli_onboard_v18",
        description="Pure-stdlib transactional TCK v18 registry CLI with single-file atomic commit pointer and mandatory CAS.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_pre = sub.add_parser("preflight", help="Report platform, stdlib-only, and transactional capabilities.")
    p_pre.set_defaults(func=cmd_preflight)

    p_val = sub.add_parser("validate", help="Validate a versioned registry JSON file.")
    p_val.add_argument("--registry", required=True)
    p_val.set_defaults(func=cmd_validate)

    for cmd_name in ("dry-run", "review"):
        p_dr = sub.add_parser(cmd_name, help="Dry-run / review registry on a synthetic input batch JSON.")
        p_dr.add_argument("--registry", required=True)
        p_dr.add_argument("--input", required=True)
        p_dr.add_argument("--fail-on-reject", action="store_true")
        p_dr.set_defaults(func=cmd_dry_run)

    p_read = sub.add_parser("read-active", help="Atomically read and verify active committed snapshot (read-only).")
    p_read.add_argument("--dest", required=True)
    p_read.set_defaults(func=cmd_read_active)

    p_pub = sub.add_parser("publish", help="Transactionally publish validated registry with mandatory CAS on updates.")
    p_pub.add_argument("--registry", required=True)
    p_pub.add_argument("--dest", required=True)
    p_pub.add_argument("--input", default=None)
    p_pub.add_argument("--allow-abstain", action="store_true")
    p_pub.add_argument("--expected-prior-hash", default=None)
    p_pub.add_argument("--lock-timeout", type=float, default=5.0)
    p_pub.set_defaults(func=cmd_publish)

    p_rb = sub.add_parser("rollback", help="Atomically roll back to prior revision snapshot.")
    p_rb.add_argument("--dest", required=True)
    p_rb.add_argument("--expected-active-hash", default=None)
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
                {"ok": False, "error_code": "VALIDATION_ERROR", "field_path": exc.field_path, "error": str(exc)},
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
                {"ok": False, "error_code": "VALIDATION_ERROR", "field_path": exc.field_path, "error": msg},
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
                {"ok": False, "error_code": "LOCK_TIMEOUT", "lock_timeout_s": exc.timeout_s, "error": str(exc)},
                indent=2,
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 5
    except InjectedFaultError as exc:
        print(
            json.dumps(
                {"ok": False, "error_code": "INJECTED_FAULT", "boundary": exc.boundary, "error": str(exc)},
                indent=2,
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 6
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2


if __name__ == "__main__":
    raise SystemExit(main())
