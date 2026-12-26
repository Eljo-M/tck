"""TCK v62 Regression Suite: Cross-Kind Idempotency, Ordinary-Update Rollback, Dual Crash & Raw Oracle.

All checks are -O-explicit (zero bare `assert` statements).
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List

REPO_ROOT = Path(__file__).resolve().parent.parent

PINNED_BASELINES: Dict[str, str] = {
    "tck_v0/cli_onboard_v49.py": "fcee3343fd8fda0a6357d7c22ce79444571efccc74118767f123b9dc2b979f41",
    "tck_v0/cli_onboard_v55.py": "2ab7d0ccf1902c958bbebdaf80d5c1ee648b539c9aec4af9870b1b151b4d9517",
    "tck_v0/semantic_contract_v52.py": "412ef23c9e13af209afd71dd1fc3b762f92921fdbcca6abae19f3b966f2e5365",
    "tck_v0/semantic_contract_v53.py": "6ec2562e3d0bc9321c067c78b48a96bfb14026bf0a5449e058e2b15254c570d2",
    "tck_v0/semantic_contract_v54.py": "b405d873abfcf85aafbeec9ae79637e06e4bd875e6334d2ae47cdccb12b9f979",
    "tck_v0/policy_conflict_audit_v56.py": "2cf522c695fb61cec72da6a9cc492313eafb695b55fcd92e8c475a265967d524",
    "tck_v0/fixtures_v52/dev_families_v52.json": "c3a29c70e64b8e8892411b809272988c3b37be6abc2041e7031fba88162c4f90",
    "tck_v0/fixtures_v54/strict_unicode_probes_v54.json": "262ec45eb3eb54549755511b8ef7e2cbf7b0a3c53c6d85af7dbe272ac7cd431f",
}


def _expect(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def _run_py(py_flags: List[str], module_args: List[str]) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, *py_flags, "-m", *module_args],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )


def test_v62_verifier_normal_and_optimized() -> None:
    proc = _run_py(["-B", "-S", "-O"], ["tck_v0.verify_v62_cross_kind_and_recovery"])
    _expect(proc.returncode == 0, f"verify_v62 failed rc={proc.returncode}: {proc.stderr}\n{proc.stdout}")
    rep = json.loads(proc.stdout)
    _expect(rep.get("ok") is True, f"verify_v62 ok!=True: {rep}")
    _expect(rep.get("semantic_ok") is True, f"verify_v62 semantic_ok!=True: {rep}")
    _expect(rep.get("clean_packaging_ok") is True, f"verify_v62 clean_packaging_ok!=True: {rep}")
    for mode_name in ("normal_B_S", "optimized_B_S_O"):
        mode = rep["modes"][mode_name]
        _expect(mode.get("semantic_ok") is True, f"{mode_name} semantic_ok!=True")
        sc = mode["scenarios"]
        _expect(sc["scenario_1_cross_kind_reg_reuses_corr_key"]["zero_bytes_changed"] is True, f"{mode_name} S1 bytes changed")
        _expect(sc["scenario_2_cross_kind_corr_reuses_reg_key"]["zero_bytes_changed"] is True, f"{mode_name} S2 bytes changed")
        _expect(sc["scenario_3_rollback_after_ordinary_update"]["restored_ticket"] == "TCK-V62-NBSP-01", f"{mode_name} S3 ticket")
        _expect(sc["scenario_4_dual_interrupted_recovery_same_store"]["final_journal_entries"] == 5, f"{mode_name} S4 journal")
        _expect(sc["scenario_5_multi_writer_race"]["journal_synced"] is True, f"{mode_name} S5 race")


def test_v62_raw_oracle_negative_control_and_zero_imports() -> None:
    with tempfile.TemporaryDirectory(prefix="tck_v62_oracle_neg_") as td_str:
        td = Path(td_str)
        store = td / "store"
        reg = REPO_ROOT / "tck_v0" / "fixtures_v39" / "rev1_base_v39.json"
        p1 = _run_py(
            ["-B", "-S", "-O"],
            ["tck_v0.cli_onboard_v58", "publish", "--registry", str(reg), "--dest", str(store), "--evaluator-version", "54.0.0", "--idempotency-key", "ep1:o1"],
        )
        _expect(p1.returncode == 0, f"publish failed: {p1.stderr}")

        # Positive oracle check
        po = _run_py(["-B", "-S", "-O"], ["tck_v0.raw_store_oracle_v62", "--dest", str(store)])
        _expect(po.returncode == 0, f"oracle failed on clean store: {po.stdout} {po.stderr}")
        orep = json.loads(po.stdout)
        _expect(orep["forbidden_modules_loaded"] == [], f"oracle loaded forbidden modules: {orep['forbidden_modules_loaded']}")
        _expect(orep["journal_synced_with_current"] is True, f"journal not synced: {orep}")

        # Negative control: tamper with committed_history.jsonl entry_sha256 -> oracle MUST fail exit 1
        jpath = store / "committed_history.jsonl"
        jobj = json.loads(jpath.read_text(encoding="utf-8").strip())
        jobj["entry_sha256"] = "0" * 64
        jpath.write_text(json.dumps(jobj, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")

        po_bad = _run_py(["-B", "-S", "-O"], ["tck_v0.raw_store_oracle_v62", "--dest", str(store)])
        _expect(po_bad.returncode == 1, f"oracle failed to catch tampered journal: rc={po_bad.returncode}")
        brep = json.loads(po_bad.stdout)
        _expect(brep["ok"] is False and len(brep["errors"]) >= 1, f"expected oracle errors: {brep}")


def test_v62_pinned_baselines_byte_identical() -> None:
    for rel, expected_sha in PINNED_BASELINES.items():
        fpath = REPO_ROOT / rel
        _expect(fpath.exists(), f"Missing pinned baseline file: {rel}")
        actual = hashlib.sha256(fpath.read_bytes()).hexdigest()
        _expect(actual == expected_sha, f"Pinned baseline modified: {rel} ({actual} != {expected_sha})")
