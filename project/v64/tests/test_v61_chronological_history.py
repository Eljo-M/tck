"""TCK v61 Pytest Regression Suite (100% explicit under -O: zero bare assert statements)."""

from __future__ import annotations

from pathlib import Path

from tck_v0.verify_v58_sequence import run_v58_verification
from tck_v0.verify_v59_concurrency import run_v59_concurrency_audit
from tck_v0.verify_v60_crash_recovery import run_v60_crash_recovery_audit
from tck_v0.verify_v61_chronological_history import run_v61_chronological_history_audit

ROOT = Path(__file__).resolve().parents[1]


def _expect(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def test_v61_chronological_history_normal_and_optimized() -> None:
    report = run_v61_chronological_history_audit(ROOT)
    _expect(report["semantic_ok"] is True, f"v61 semantic checks failed: {report}")
    _expect(report["clean_packaging_ok"] is True, f"v61 clean packaging failed: {report['cache_or_bytecode_files_found']}")
    for mode_key in ("normal_B_S", "optimized_B_S_O"):
        m = report["modes"][mode_key]
        _expect(m["semantic_ok"] is True, f"{mode_key} semantic_ok is False")
        _expect(m["scenario_1_unkeyed_rollback"]["i58_ok"] is True, f"{mode_key} s1 i58 failed")
        _expect(m["scenario_1_unkeyed_rollback"]["c60_state"] == "COHERENT_CLEAN", f"{mode_key} s1 c60 not clean")
        s2 = m["scenario_2_65plus_revisions_and_stale_key"]
        _expect(s2["final_revision"] == 69, f"{mode_key} s2 expected rev 69")
        _expect(s2["verified_committed_receipts_byte_identical"] == 67, f"{mode_key} s2 expected 67 receipts intact")
        _expect(s2["stale_aged_key_refusal_exit_code"] == 4, f"{mode_key} s2 stale key not refused")
        _expect(s2["i58_ok"] is True and s2["c60_state"] == "COHERENT_CLEAN", f"{mode_key} s2 inspectors failed")
        s3 = m["scenario_3_crash_before_journal_heal"]
        _expect(s3["healed_journal_entries"] == 3 and s3["i58_ok"] is True, f"{mode_key} s3 heal failed")


def test_v61_retains_v58_v59_v60_regressions() -> None:
    _expect(run_v58_verification(ROOT)["ok"] is True, "v58 regression failed")
    _expect(run_v59_concurrency_audit(ROOT)["ok"] is True, "v59 regression failed")
    _expect(run_v60_crash_recovery_audit(ROOT)["ok"] is True, "v60 regression failed")
