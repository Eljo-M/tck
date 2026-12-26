"""TCK v59 Regression Suite: Real-OS-Process Concurrency, Lost-ACK Duplicates, Stale Rollback & Independent Inspector."""

from __future__ import annotations

from pathlib import Path

from tck_v0.verify_v58_sequence import run_v58_verification
from tck_v0.verify_v59_concurrency import run_v59_concurrency_audit

ROOT = Path(__file__).resolve().parents[1]


def _expect(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)

def test_v59_concurrency_and_inspector_normal_and_optimized() -> None:
    report = run_v59_concurrency_audit(ROOT)
    _expect(report["ok"] is True, 'report["ok"] is True')
    for mode_key in ("normal_B_S", "optimized_B_S_O"):
        m = report["modes"][mode_key]
        _expect(m["ok"] is True, 'm["ok"] is True')
        s1 = m["scenario_1_diff_header_race"]
        _expect(s1["hash_only_refusal_exit_code"] == 2, 's1["hash_only_refusal_exit_code"] == 2')
        _expect(s1["winner_revision"] == 2, 's1["winner_revision"] == 2')
        _expect(s1["loser_exit_code"] == 4, 's1["loser_exit_code"] == 4')
        _expect(s1["loser_error_code"] == "STALE_VERSION_CONFLICT", 's1["loser_error_code"] == "STALE_VERSION_CONFLICT"')
        _expect(s1["independent_inspector_ok"] is True, 's1["independent_inspector_ok"] is True')
        _expect(s1["inspector_mapper_modules_loaded"] == [], 's1["inspector_mapper_modules_loaded"] == []')
        _expect(s1["correction_receipt_count"] == 1, 's1["correction_receipt_count"] == 1')
        _expect(s1["orphan_receipt_count"] == 0, 's1["orphan_receipt_count"] == 0')

        s2 = m["scenario_2_identical_request_lost_ack_race"]
        _expect(s2["cold_retry_outcome"] == "IDEMPOTENT_REPLAY", 's2["cold_retry_outcome"] == "IDEMPOTENT_REPLAY"')
        _expect(s2["cold_retry_revision"] == 2, 's2["cold_retry_revision"] == 2')
        _expect(s2["commit_id_stable"] is True, 's2["commit_id_stable"] is True')
        _expect(s2["independent_inspector_ok"] is True, 's2["independent_inspector_ok"] is True')
        _expect(s2["inspector_mapper_modules_loaded"] == [], 's2["inspector_mapper_modules_loaded"] == []')
        _expect(s2["correction_receipt_count"] == 1, 's2["correction_receipt_count"] == 1')

        s3 = m["scenario_3_stale_rollback_refusal"]
        _expect(s3["hash_only_rollback_exit_code"] == 2, 's3["hash_only_rollback_exit_code"] == 2')
        _expect(s3["stale_revision_rollback_exit_code"] == 4, 's3["stale_revision_rollback_exit_code"] == 4')
        _expect(s3["stale_commit_sha_rollback_exit_code"] == 4, 's3["stale_commit_sha_rollback_exit_code"] == 4')
        _expect(s3["exact_rollback_revision"] == 4, 's3["exact_rollback_revision"] == 4')
        _expect(s3["exact_rollback_restored_revision"] == 2, 's3["exact_rollback_restored_revision"] == 2')
        _expect(s3["independent_inspector_ok_after_rollback"] is True, 's3["independent_inspector_ok_after_rollback"] is True')

        s4 = m["scenario_4_inspector_negative_controls"]
        _expect(s4["tampered_summary_detected"] is True, 's4["tampered_summary_detected"] is True')
        _expect(s4["orphan_receipt_detected"] is True, 's4["orphan_receipt_detected"] is True')
        _expect(s4["broken_prior_chain_detected"] is True, 's4["broken_prior_chain_detected"] is True')


def test_v58_regressions_preserved_in_v59() -> None:
    v58 = run_v58_verification(ROOT)
    _expect(v58["ok"] is True, 'v58["ok"] is True')
    _expect(v58["pinned_baseline_check"]["ok"] is True, 'v58["pinned_baseline_check"]["ok"] is True')
