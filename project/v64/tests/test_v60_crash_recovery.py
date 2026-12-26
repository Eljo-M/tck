"""TCK v60 Pytest Regression Suite (100% explicit under -O: zero bare assert statements)."""

from __future__ import annotations

from pathlib import Path

from tck_v0.verify_v58_sequence import run_v58_verification
from tck_v0.verify_v59_concurrency import run_v59_concurrency_audit
from tck_v0.verify_v60_crash_recovery import run_v60_crash_recovery_audit

ROOT = Path(__file__).resolve().parents[1]


def _expect(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def test_v60_abrupt_crash_recovery_normal_and_optimized() -> None:
    report = run_v60_crash_recovery_audit(ROOT)
    _expect(report["semantic_ok"] is True, f"v60 semantic checks failed: {report}")
    _expect(report["clean_packaging_ok"] is True, f"v60 clean packaging check failed: {report['cache_or_bytecode_files_found']}")
    for mode_key in ("normal_B_S", "optimized_B_S_O"):
        m = report["modes"][mode_key]
        _expect(m["semantic_ok"] is True, f"{mode_key} semantic_ok is False")
        sc = m["scenarios"]
        for bname in (
            "at_staged_flush",
            "before_publication",
            "after_publication_before_ack",
            "during_rollback_before_replace",
            "during_rollback_after_replace_before_ack",
        ):
            s = sc[bname]
            _expect(s["forced_exit_code"] == 137, f"{mode_key}:{bname} forced_exit_code != 137")
            _expect(s["post_crash_missing_required"] == [], f"{mode_key}:{bname} missing required files")
            _expect(s["post_retry_c60_state"] == "COHERENT_CLEAN", f"{mode_key}:{bname} not COHERENT_CLEAN after retry")
            _expect(s["post_retry_i58_ok"] is True, f"{mode_key}:{bname} strict i58 inspector failed after retry")
            _expect(s["prior_revisions_untouched"] is True, f"{mode_key}:{bname} prior revisions mutated")
        _expect(
            sc["before_publication"]["unrelated_proposal_B_recovery"]["i58_ok"] is True,
            f"{mode_key} unrelated Proposal B recovery failed strict i58 check",
        )


def test_v60_retains_v58_and_v59_regressions() -> None:
    v58 = run_v58_verification(ROOT)
    _expect(v58["ok"] is True, "v58 verification failed")
    v59 = run_v59_concurrency_audit(ROOT)
    _expect(v59["ok"] is True, "v59 verification failed")
