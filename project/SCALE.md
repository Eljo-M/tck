# Offline recovery scale study

## Protocol and criteria

Generate one growing v64 history with the original Python publishing APIs. Commit an evaluator 54 registry with a new registry version at every step except revisions 3, 32 and 128. At those revisions publish a reviewed correction instead, with a new audit ticket. The final checkpoint exceeds the 64-entry rollback and idempotency windows. Use each checkpoint's recorded commit digest and preserve the complete pre-tear file inventory, excluding the writer's ephemeral lock. On a private copy, remove the latter half of the final journal line.

At each checkpoint run five pairs of a full publication in an empty parent followed by one verified retry in that parent. Time the two complete in-process recovery calls separately with perf_counter_ns. Include the first pair. Exclude history construction, tearing the journal, independent postchecks and cleanup. Keep raw samples. Summarize each group by its median and range. Set no timing pass threshold for this local, cache-sensitive run.

Separately inject six consecutive final-rename failures with the earlier staged_recovery implementation and issue the same six requests to recover_once with two slots. Use distinct initially empty parents. Write real stores, fail only the final rename, and measure retained regular-file bytes after each request, including wrapper receipts. Exclude directory metadata, filesystem allocation overhead and temporary source files.

Criteria fixed before measuring on Windows and Linux

* Each recovery publishes exactly one complete copy and every retry reuses the same unchanged path. All restored files including the journal, head, every snapshot and receipt must match the pre-tear digests. No input changes or additional retained bytes on retries are allowed.
* Every injected failure leaves zero published copies. The earlier implementation must retain six staged copies. With two slots the first two attempts must retain complete copies and the last four must refuse with unchanged contents. The final retained logical byte count must fall by at least 50% compared with the earlier implementation for every size.
* Fail on a missing size, missing pair, incorrect event count, unexpected error, zero timing, or a mismatch in the archived source hashes. Preserve the raw timings and report scope and limitations even on slow runs.
