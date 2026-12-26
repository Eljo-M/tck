"""Run the predeclared SCALE.md protocol on private disposable stores."""
import argparse
import datetime
import hashlib
import json
from pathlib import Path
import platform
import shutil
import sys
import tempfile
from time import perf_counter_ns
from unittest.mock import patch

import recover_once as api
import staged_recovery as earlier
from staged_checks import fixtures, root
from staged_recovery import require, records
from tck_v0 import cli_onboard_v58 as publisher

SIZES = (3, 32, 128)
JOURNAL = "committed_history.jsonl"


def generate(base):
    active = base / "active"
    registry, batch, review = (base / name for name in ("reg.json", "batch.json", "review.json"))
    spec = fixtures._write_nbsp_batch(batch)
    last = None
    for revision in range(1, max(SIZES) + 1):
        options = {"idempotency_key": f"ep1:scale{revision}"}
        if last:
            options.update(expected_prior_revision=revision - 1,
                           expected_prior_hash=last["active_state_hash"],
                           expected_prior_commit_sha256=last["commit_sha256"])
        if revision in SIZES:
            fixtures._write_review(review, spec, last["active_config_hash"], f"SCALE-{revision}")
            proposal = publisher._load_review_proposal_v58(review)
            last = publisher.publish_reviewed_correction_v58_internal(active, batch, proposal, **options)
        else:
            fixtures._write_registry(root, registry, f"39.0.{revision}")
            last = publisher.publish_v62_internal(registry, active, evaluator_version="54.0.0", **options)
        require(last["commit_outcome"] == "COMMITTED" and last["revision"] == revision,
                "expected an actual commit for every revision")
        if revision in SIZES:
            yield revision, active, last["commit_sha256"]


def logical_bytes(base):
    return sum(p.stat().st_size for p in base.rglob("*") if p.is_file())


def timed(f):
    start = perf_counter_ns()
    store, status = f()
    elapsed = perf_counter_ns() - start
    return dict(ns=elapsed, status=status, store=api.source_id(records(store)),
                bytes=logical_bytes(store.parent), container=api.source_id(records(store.parent)))


def interrupted(parent, bounded, source, recover, gold):
    parent.mkdir()
    rows = []
    before = records(parent)
    with patch.object(Path, "rename", side_effect=OSError("injected final rename")) as rename:
        for index in range(6):
            limited = bounded and index >= 2
            try:
                if bounded:
                    recover(parent)
                else:
                    earlier.recover(source, parent)
                raise RuntimeError("rename unexpectedly succeeded")
            except OSError as exc:
                require(not limited and str(exc) == "injected final rename", str(exc))
                call = rename.call_args.args[0]
                require(call.name.startswith("ready-") if bounded else call.name == "ready",
                        "unexpected rename")
                stage = parent / (api.PENDING + f"{index:04d}") / "store" if bounded else call.parent / "staging"
                require(records(stage) == gold, "incomplete stage")
            except ValueError as exc:
                require(limited and "capacity exhausted" in str(exc), str(exc))
            after = records(parent)
            if limited:
                require(before == after, "changed retained contents")
            require(not list(parent.rglob("ready*")), "early publication")
            rows.append(dict(renames=rename.call_count, attempts_retained=len(list(parent.iterdir())),
                             bytes=logical_bytes(parent), digest=api.source_id(after)))
            before = after
    return rows


def checkpoint(base, n, active, head):
    base.mkdir()
    source = shutil.copytree(active, base / "src", ignore=shutil.ignore_patterns(".tck_publish.lock"))
    gold = records(source)
    require(gold["current_commit.json"] == head and earlier.audit(source) == n, "initial audit")
    meta = json.loads((source / "current_commit.json").read_bytes())
    journal = source / JOURNAL
    full = journal.read_bytes()
    tail = len(full.splitlines(keepends=True)[-1])
    gold_bytes = logical_bytes(source)
    journal.write_bytes(full[:-(tail - tail // 2)])
    initial = records(source)
    key = api.source_id(initial)

    def recover(parent):
        return api.recover_once(source, parent, key, expected_head=head, max_pending=2)

    pairs = []
    for i in range(5):
        parent = base / str(i)
        parent.mkdir()
        ready = parent / ("ready-" + key)
        pair = []
        for expected in ("PUBLISHED", "REUSED"):
            sample = timed(lambda: recover(parent))
            require(list(parent.iterdir()) == [ready] and sample["status"] == expected,
                    "unexpected publication")
            require(records(ready / "store") == gold and initial == records(source), "content mismatch")
            require((ready / "store" / JOURNAL).read_bytes() == full, "journal mismatch")
            require(not pair or sample["container"] == pair[0]["container"], "retry changed output")
            pair.append(sample)
        pairs.append(pair)
    legacy = interrupted(base / "legacy", False, source, recover, gold)
    capped = interrupted(base / "capped", True, source, recover, gold)
    require(initial == records(source), "changed source")
    require(capped[-1]["bytes"] * 2 <= legacy[-1]["bytes"], "retention target missed")
    return dict(entries=n, head=head, rollback=len(meta["rollback_history"]),
                ledger=len(meta["idempotency_ledger"]),
                corrections=len(list((source / "revisions").glob("correction_rev_*"))),
                snapshots=len(list((source / "revisions").glob("rev_*"))),
                golden_store=api.source_id(gold), source_before=key, source_after=api.source_id(records(source)),
                journal_bytes=len(full), final_line_bytes=tail, torn_bytes=logical_bytes(source),
                restored_bytes=gold_bytes, pairs=pairs, legacy=legacy, capped=capped)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scratch", type=Path, help="existing short path for temporary stores")
    args = parser.parse_args()
    files = ("measure_scale.py", "staged_recovery.py", "recover_once.py", "staged_checks.py",
             "evidence/original.json", "SCALE.md")
    hashes = {f: hashlib.sha256((root.parent / f).read_bytes()).hexdigest() for f in files}
    results = dict(platform=sys.platform, python=platform.python_version(), release=platform.release(),
                   optimized=not __debug__, started=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                   sources=hashes, checkpoints=[])
    with tempfile.TemporaryDirectory(dir=args.scratch) as d:
        for n, active, head in generate(Path(d)):
            print(f"Measuring {n} entries", file=sys.stderr, flush=True)
            results["checkpoints"].append(checkpoint(Path(d) / str(n), n, active, head))
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
