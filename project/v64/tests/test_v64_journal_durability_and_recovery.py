"""TCK v64 Regression Suite: `committed_history.jsonl` Interrupted-Append Durability & Fresh-Copy Recovery.

All assertions are -O-explicit (zero bare `assert` statements).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import List

REPO_ROOT = Path(__file__).resolve().parent.parent


def _expect(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def _run_py(py_flags: List[str], mod_args: List[str]) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, *py_flags, "-m", *mod_args],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
    )


def test_v64_verifier_normal_and_optimized() -> None:
    proc = _run_py(["-B", "-S", "-O"], ["tck_v0.verify_v64_journal_durability_and_recovery"])
    _expect(proc.returncode == 0, f"verify_v64 failed rc={proc.returncode}: {proc.stderr}\n{proc.stdout}")
    rep = json.loads(proc.stdout)
    _expect(rep.get("ok") is True, f"verify_v64 ok!=True: {rep}")
    _expect(rep.get("semantic_ok") is True, f"verify_v64 semantic_ok!=True: {rep}")
    _expect(rep.get("clean_packaging_ok") is True, f"verify_v64 clean_packaging_ok!=True: {rep}")
    for mode_name in ("normal_B_S", "optimized_B_S_O"):
        sc = rep["modes"][mode_name]["scenarios"]
        s1 = sc["scenario_1_exhaustive_last_line_truncations"]
        _expect(s1["offsets_tested_count"] == s1["last_line_byte_length"] and s1["offsets_tested_count"] > 500, f"{mode_name} S1 offsets")
        _expect(s1["all_k_ge_1_rejected_by_inspectors"] is True, f"{mode_name} S1 inspectors")
        _expect(s1["all_offsets_recovered_byte_identical_to_golden"] is True, f"{mode_name} S1 golden parity")
        s2 = sc["scenario_2_adversarial_negative_controls"]["cases"]
        _expect(len(s2) == 6, f"{mode_name} S2 count")
        for cname, cdata in s2.items():
            _expect(cdata["refused_rc"] == 2 and cdata["source_zero_mutation"] is True, f"{mode_name} {cname}")
        s3 = sc["scenario_3_genuine_interrupted_append_and_recovery"]
        _expect(s3["child_exit_code"] == 137 and s3["fresh_copy_journal_synced"] is True, f"{mode_name} S3")


def test_v64_standalone_recover_cli_refuses_tampered_tail() -> None:
    """Negative control: partial tail that does NOT match canonical entry prefix MUST be refused without creating dest."""
    with tempfile.TemporaryDirectory(prefix="tck_v64_tail_neg_") as td_str:
        td = Path(td_str)
        src = td / "src"
        dst = td / "dst_should_not_exist"
        reg = REPO_ROOT / "tck_v0" / "fixtures_v39" / "rev1_base_v39.json"
        p1 = _run_py(
            ["-B", "-S", "-O"],
            ["tck_v0.cli_onboard_v58", "publish", "--registry", str(reg), "--dest", str(src), "--evaluator-version", "54.0.0"],
        )
        _expect(p1.returncode == 0, f"publish failed: {p1.stderr}")
        jpath = src / "committed_history.jsonl"
        # Replace journal with non-matching partial tail bytes for rev 1
        bad_tail = b'{"entry_schema":"tck_committed_history_entry_v61","BOGUS":true'
        jpath.write_bytes(bad_tail)

        pr = _run_py(["-B", "-S", "-O"], ["tck_v0.recover_history_v64", "--source", str(src), "--dest", str(dst)])
        _expect(pr.returncode == 2, f"Expected exit 2 on tampered tail, got {pr.returncode}")
        err = json.loads(pr.stderr)
        _expect(err.get("error_code") == "TAIL_PREFIX_MISMATCH", f"Unexpected error_code: {err}")
        _expect(jpath.read_bytes() == bad_tail, "Source journal was mutated on refusal!")
        _expect(not dst.exists(), "Dest directory was created on refusal!")
