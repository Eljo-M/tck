# Transactional Cognitive Kernel · Registry recovery

TCK keeps a versioned local registry that maps incoming fields to a canonical representation. A reviewed correction can replace an ambiguous source key. The store retains the original history, reviewer receipt, chosen evaluator and rollback records. This release adds a way to recover a torn final journal entry and retry safely if the caller never saw the successful reply.

**Scope.** Offline recovery of one trusted v64 store with a quiescent source. Keep the original and all staged data until reconciliation. Use separate private work directories and short local paths.

## Quick start

From this directory, run the following read-only release check and the synthetic recovery demonstration with Python 3.12.

```text
python -B -I -S check_release.py
python -B -I -S test_release_evidence.py -v
python -B -I -S -O test_release_evidence.py -v
python -B -S test_recovery.py -v
python -B -S -O test_recovery.py -v
python -B -S test_capacity.py -v
python -B -S -O test_capacity.py -v
python -B -S -O staged_checks.py
```

The tests construct a temporary registry, a second revision and a reviewed correction, then interrupt the journal or the recovery process. They use disposable child processes. No live store is needed. To see the original registry commands, enter v64 and run `python -B -S -m tck_v0.cli_onboard_v58 --help`. The command name is historical. The exact v64 input files match [the source inventory](evidence/original.json).

## Retry a recovery

1. Stop writers. Verify the source identity, expected original head and backup provenance against your own independent records. Work on a copy. Create a new private output parent on local storage outside that copy.
2. Run `python -B -S recover_once.py identify --source TORN_COPY`. Record the resulting content ID with the approval for this exact input. A self-computed ID cannot establish which backup is newest.
3. Run `python -B -S recover_once.py recover --source TORN_COPY --parent OUTPUT --expected-id APPROVED_ID`. Supply the recorded ID. The command prints a JSON result. A new result is PUBLISHED. A second verified delivery is REUSED. A mismatch or invalid source is refused.
4. Validate the returned store against the independent expected revision, correction and receipt before switching any consumer. Keep the published result immutable for retries. If a process exits after the rename, use the identical arguments. An existing mismatched result blocks recovery. Investigate and use an independently reviewed fresh parent if required.
5. Keep failed or losing staging directories for inspection. Plan space for a full copy per attempt. Archive them separately after reconciliation. Restore the previous verified consumer configuration to roll back. Do not roll back by overwriting the damaged store.

## Limit pending attempts and select the head

Supply the independently retained SHA-256 of the original current_commit.json with the approved input ID. Existing callers can omit the head check. Use it when restoring a chosen snapshot.

```text
python -B -S recover_once.py recover --source TORN_COPY --parent OUTPUT --expected-id APPROVED_ID --expected-head SELECTED_HEAD --max-pending 8 --reserve-bytes 16777216
```

All callers sharing a private output parent must use the same limits. A new copy requires estimated free space for the input files plus the reserve. The default reserve is 16 MiB. Directory metadata, journal completion, concurrent activity and filesystem overhead can still exhaust the volume. This is a preflight estimate. Use a filesystem quota for a strict byte limit.

Each attempt atomically claims one numbered staging directory. The default is eight pending attempts per parent. A crash or lost publication race can leave one behind. When all slots are occupied or an unrecognized `.tck-pending-` directory is present, inspect the retained attempts before choosing a fresh parent. A verified existing publication can be reused without staging space. The limit excludes finished publications.

An invalid journal previously occupied a slot even when validation rejected the input before creating the store. With a one-slot limit, this blocked the next valid request. A v64 validation refusal now attempts to release only its own empty reservation. A failed removal leaves the slot for inspection. The command never removes any staged file. A regression test issues three refusals followed by a valid recovery with one slot. A second test verifies that a refusal after writing retains the file and blocks the next attempt.

All nine capacity tests passed in both Python modes on Windows and Linux. The other seven cover an independent head mismatch on new and existing results, exact free-space thresholds, a simulated disk-full error after the first real write, held attempts, invalid limits, legacy data, and 24 callers competing for three staging slots. The v64 suite records below are retained from the previous review. Its sources are unchanged.

## Local scale study

The [protocol and acceptance criteria](SCALE.md) cover an interrupted journal append at 3, 32 and 128 committed revisions. All 30 publication and retry pairs restored the exact original files. Every retry reused its verified output without adding retained bytes. The largest store had 125 snapshots and three correction receipts, including two receipts older than the 64-entry rollback window.

Median times in milliseconds are shown with the observed range for five pairs per row. The [Windows results](evidence/win-scale.json) and [Linux results](evidence/linux-scale.json) include every sample.

| Environment | Revisions | Publish | Verify and reuse |
| --- | ---: | ---: | ---: |
| Windows 11 | 3 | 81.75 (79.90–91.45) | 22.38 (21.82–24.35) |
| Windows 11 | 32 | 572.54 (545.45–784.25) | 146.67 (117.39–155.14) |
| Windows 11 | 128 | 2552.73 (2344.13–2774.75) | 827.75 (600.57–1157.30) |
| Linux on WSL2 | 3 | 39.71 (34.39–48.82) | 5.93 (3.44–7.93) |
| Linux on WSL2 | 32 | 201.41 (186.38–250.69) | 19.65 (14.06–23.58) |
| Linux on WSL2 | 128 | 775.33 (568.30–849.13) | 61.96 (52.12–86.69) |

After six requests with the final rename forced to fail, the earlier implementation retained six complete staged stores. At the two-slot setting the first two requests retained their complete stores and receipts. The other four stopped before copying. Neither implementation exposed an incomplete publication. Logical file totals were identical across environments.

| Revisions | Earlier staging in bytes | Two slots in bytes | Reduction |
| ---: | ---: | ---: | ---: |
| 3 | 141,264 | 47,634 | 66.28% |
| 32 | 1,424,052 | 475,232 | 66.63% |
| 128 | 5,098,188 | 1,699,946 | 66.66% |

The reduction depends on the failure count and chosen limit. With the default eight slots, six failures would still fit. Retries still read and audit a growing history. Both runs overlapped on one machine, Windows with Python 3.12.14 and a local workspace directory, and SwarmOS with Python 3.12.3 under WSL2 using /tmp. Cache effects, storage and other workloads affect the results. These measurements support local sizing only. They establish neither a comparison between operating systems nor a service latency guarantee.

To reproduce, choose an existing short private scratch directory. The runner builds its own disposable stores, excludes the writer lock, and emits JSON on standard output. Use a fresh result filename outside the evidence directory. Each run generates new commit IDs.

```text
python -B -S measure_scale.py --scratch SCRATCH > rerun.json
python -B -I -S check_release.py --measurement rerun.json
```

The checker pins the exact archived evidence and test runners, verifies both staging reports, and checks the Windows truncation range, CLI boundaries, refusals and interrupted recovery outcomes. The evidence tests exercise 47 changes in memory, leaving the captured files untouched.

For archived and optional new measurements the checker verifies the protocol and source digests, inventory relationships, coverage and byte accounting. It reports medians, ranges and retention figures. It rejects all-zero digests and repeated publication/reuse timing pairs within one group. An exact timing collision would also trigger this check. New runs have new commit IDs. A fresh summary alone cannot authenticate a head or establish that trials were independent. Reproducing the timings and inspecting transient stores requires running the study.

## What changed

The original fresh-copy implementation could expose a head without a journal during an interrupted write. The first staging wrapper added pre-publication inspection. It still generated a fresh random path on each retry. The new command associates a completed directory with a deterministic identity of the input files. It checks the current head, every referenced revision and receipt, both independent inspectors, the exact file inventory and source stability. It writes and flushes a receipt before publishing the nonempty directory by same-parent rename. A competing retry rechecks the winner and cannot replace an existing nonempty tree.

The new tests cover a real child exit before acknowledgment, six competing callers, altered receipts and outputs, an unrelated destination, incorrect input IDs, rename failure, nested output paths and a malformed partial line. One of the six callers published the result and the other five reused that copy. All nine tests passed under normal and optimized Python on Windows and Linux.

## Full suite

All 17 original tests passed per operating system. The Windows v64 child verifier previously exceeded 180 seconds. [run_windows.py](run_windows.py) uses a temporary copy and only extends its timeout to 900 seconds. Assertion and application sources are unchanged. The separate standalone verifier covered 1,184 distinct truncation offsets for the last reviewed-correction journal line and six rejected inputs. These are checks of one recorded structure.

- Windows with Python 3.12 and pytest 8.4.1, run `python -B run_windows.py --full`.
- Linux with Python 3.12 and pytest 9.2.0, enter a clean copy of v64 and run `PYTHONDONTWRITEBYTECODE=1 PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=. python3 -B -m pytest -p no:cacheprovider -vv tests`.

## Operating limits

Only ordinary trusted directory trees are supported. The protocol assumes no other writers or external mutation during the operation. It offers no distributed lock or independent guarantee against whole-store rollback. The source may contain at most one unambiguous partial final entry. Windows does not have a directory flush in this implementation. Hardware power loss, network filesystems, bounded disk use and service-level latency remain unverified. Keep the original model of operator review.
