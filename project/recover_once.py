"""Publish a fully inspected recovery directory under an exact, repeatable source ID."""
from __future__ import annotations
from pathlib import Path
import argparse
from hashlib import sha256
import json
import os
import re
import sys
import shutil

from staged_recovery import audit, records, require, recover_history_to_fresh_copy_v64
from tck_v0.committed_history_v61 import _fsync_dir_safe
from tck_v0.recover_history_v64 import HistoryRecoveryRefusedError

FORMAT = "tck-v64-recovery-1"
DEFAULT_RESERVE = 16 * 1024 * 1024
DEFAULT_SLOTS = 8
PENDING = ".tck-pending-"


def encode(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def source_id(inventory):
    """A content identity for retries. Freshness must be checked independently."""
    return sha256(encode({"format": FORMAT, "inventory": inventory})).hexdigest()


def _receipt(source_key, tree, count):
    return encode({"format": FORMAT, "source": source_key, "entries": count,
                   "head": tree["current_commit.json"], "inventory": source_id(tree)})


def _ordinary(path):
    require(not path.is_symlink() and not getattr(path, "is_junction", lambda: False)(),
            "linked output is unsupported")


def _check(directory, key, initial, source):
    _ordinary(directory)
    require(directory.is_dir(), "unexpected output object")
    require({p.name for p in directory.iterdir()} == {"store", "recovery.json"},
            "incomplete recovery container")
    target = directory / "store"
    receipt = directory / "recovery.json"
    _ordinary(target)
    _ordinary(receipt)
    tree = records(target)
    require(tree.get("current_commit.json") == initial["current_commit.json"], "wrong head")
    require(all(initial.get(p) == h for p, h in tree.items() if p.startswith("revisions/")),
            "revision content changed")
    count = audit(target)
    require(receipt.is_file() and receipt.read_bytes() == _receipt(key, tree, count),
            "receipt does not describe this store")
    require(initial == records(source), "source changed while inspecting")
    return target


def _finish(parent, published):
    _fsync_dir_safe(published)
    _fsync_dir_safe(parent)


def _limits(slots, reserve):
    require(type(slots) is int and 1 <= slots <= 1024, "expected 1 to 1024 staging slots")
    require(type(reserve) is int and reserve >= 0, "expected nonnegative reserve bytes")


def _admit(parent, source, initial, slots, reserve):
    # A screening estimate, not a disk reservation. Reuse never needs a new slot.
    size = sum((source/name).stat().st_size for name, h in initial.items() if h is not None)
    if shutil.disk_usage(parent).free < reserve + size:
        raise ValueError("insufficient free space for source bytes plus reserve")
    names = [PENDING+str(i).zfill(4) for i in range(slots)]
    managed = set(names)
    # All writers must use identical limits. Stop on legacy slots or a reduced
    # limit that leaves a slot outside the active range. Never touch old data.
    require(not any(p.name.startswith(PENDING) and p.name not in managed for p in parent.iterdir()),
            "unexpected pending directory, reconcile before continuing")
    for name in names:
        stage = parent/name
        try:
            stage.mkdir(mode=0o700)
        except FileExistsError:
            continue
        return stage
    raise ValueError("staging capacity exhausted, reconcile retained attempts")


def recover_once(source, parent, expected_id, *, max_pending=DEFAULT_SLOTS,
                 reserve_bytes=DEFAULT_RESERVE, expected_head=None):
    """Use only trusted, ordinary, quiescent local stores. Never overwrite a published result."""
    source = Path(source).resolve(strict=True)
    parent = Path(parent).resolve(strict=True)
    _limits(max_pending, reserve_bytes)
    require(source.is_dir() and parent.is_dir(), "existing directories required")
    require(source != parent and source not in parent.parents, "output must be outside source")
    require(isinstance(expected_id, str) and re.fullmatch(r"[0-9a-f]{64}", expected_id),
            "provide a full lowercase source identifier")
    initial = records(source)
    require(source_id(initial) == expected_id, "source differs from approved input")
    require(initial.get("current_commit.json") is not None, "missing head")
    if expected_head is not None:
        require(isinstance(expected_head, str) and expected_head == initial["current_commit.json"],
                "source head differs from independent selection")
    published = parent / ("ready-" + expected_id)
    _ordinary(published)
    if published.exists():
        result = _check(published, expected_id, initial, source)
        _finish(parent, published)
        return result, "REUSED"

    # Staging and final directory are siblings on one local filesystem. The
    # directory becomes visible under its final name in one namespace change.
    try:
        stage = _admit(parent, source, initial, max_pending, reserve_bytes)
    except (ValueError, OSError):
        if not published.exists():
            raise
        result = _check(published, expected_id, initial, source)
        _finish(parent, published)
        return result, "REUSED"
    store = stage / "store"
    try:
        result = recover_history_to_fresh_copy_v64(source, store)
    except HistoryRecoveryRefusedError:
        # A validation refusal can occur before the first write. Return only
        # our own empty reservation. Never remove any staged data or old slot.
        try:
            stage.rmdir()
        except OSError:
            pass  # A nonempty or unavailable directory stays for inspection.
        raise
    require(result.get("ok") is True, "recovery failed")
    count = audit(store)
    require(count == result["recovered_journal_entry_count"], "history length mismatch")
    with (stage / "recovery.json").open("xb") as handle:
        handle.write(_receipt(expected_id, records(store), count))
        handle.flush()
        os.fsync(handle.fileno())
    _check(stage, expected_id, initial, source)
    _fsync_dir_safe(stage)
    action = "PUBLISHED"
    try:
        stage.rename(published)
    except OSError:
        # A concurrent call can only win by publishing a complete nonempty
        # directory. Check it like any prior delivery. Keep all staging intact.
        if not published.exists():
            raise
        action = "REUSED"
    result = _check(published, expected_id, initial, source)
    _finish(parent, published)
    return result, action


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["identify", "recover"])
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--parent", type=Path)
    parser.add_argument("--expected-id")
    parser.add_argument("--expected-head", help="independently selected current_commit.json SHA-256")
    parser.add_argument("--max-pending", type=int, default=DEFAULT_SLOTS)
    parser.add_argument("--reserve-bytes", type=int, default=DEFAULT_RESERVE)
    args = parser.parse_args()
    try:
        if args.command == "identify":
            src=args.source.resolve(strict=True)
            require(src.is_dir(), "missing source directory")
            print(source_id(records(src)))
            return 0
        require(args.parent is not None, "output parent required")
        path, state = recover_once(args.source, args.parent, args.expected_id,
                                   max_pending=args.max_pending, reserve_bytes=args.reserve_bytes,
                                   expected_head=args.expected_head)
        print(json.dumps({"status": state, "source_id": args.expected_id, "path": str(path)}))
        return 0
    except (HistoryRecoveryRefusedError, ValueError, OSError, RuntimeError, KeyError, TypeError) as exc:
        print(json.dumps({"status": "REFUSED", "error": str(exc)}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
