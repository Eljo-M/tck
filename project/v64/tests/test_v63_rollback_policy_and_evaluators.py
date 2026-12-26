"""TCK v63 Regression Suite: Reviewed-Restore Rollback Guard, Evaluator Semantics & Inspector Parity.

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

from tck_v0.crash_consistency_inspector_v60 import INDEPENDENT_EVALUATOR_SEMANTICS_V60
from tck_v0.independent_store_inspector_v58 import INDEPENDENT_EVALUATOR_SEMANTICS
from tck_v0.policy_conflict_audit_v56 import spec_sha256_v56
from tck_v0.raw_store_oracle_v62 import ORACLE_EVALUATOR_SEMANTICS
from tck_v0.semantic_contract_v4 import UnlabeledFieldSpec
from tck_v0.static_mapper_v25 import EVALUATOR_SEMANTICS_BY_VERSION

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
        timeout=120,
    )


def test_v63_verifier_normal_and_optimized() -> None:
    proc = _run_py(["-B", "-S", "-O"], ["tck_v0.verify_v63_rollback_policy_and_evaluators"])
    _expect(proc.returncode == 0, f"verify_v63 failed rc={proc.returncode}: {proc.stderr}\n{proc.stdout}")
    rep = json.loads(proc.stdout)
    _expect(rep.get("ok") is True, f"verify_v63 ok!=True: {rep}")
    _expect(rep.get("semantic_ok") is True, f"verify_v63 semantic_ok!=True: {rep}")
    _expect(rep.get("clean_packaging_ok") is True, f"verify_v63 clean_packaging_ok!=True: {rep}")
    for mode_name in ("normal_B_S", "optimized_B_S_O"):
        sc = rep["modes"][mode_name]["scenarios"]
        _expect(sc["scenario_1_refuse_incompatible_reviewed_restore"]["before_after_byte_and_staging_identical"] is True, f"{mode_name} S1")
        _expect(sc["scenario_2_preserved_pin_and_ordinary_rollback"]["all_three_inspectors_agree"] is True, f"{mode_name} S2")
        _expect(sc["scenario_3_supported_evaluator_semantics_and_inspector_parity"]["tested_versions_count"] == 9, f"{mode_name} S3")
        _expect(sc["scenario_4_stale_reader_racing_rollback"]["race_4a_refused_rollback"]["zero_bytes_changed"] is True, f"{mode_name} S4a")
        _expect(sc["scenario_4_stale_reader_racing_rollback"]["race_4b_real_pin_persisted_rollback"]["post_rollback_stale_reader_rc"] != 0, f"{mode_name} S4b")


def test_v63_all_inspectors_match_canonical_evaluator_table() -> None:
    _expect(
        INDEPENDENT_EVALUATOR_SEMANTICS == EVALUATOR_SEMANTICS_BY_VERSION,
        "independent_store_inspector_v58 semantics table drifted from static_mapper_v25",
    )
    _expect(
        INDEPENDENT_EVALUATOR_SEMANTICS_V60 == EVALUATOR_SEMANTICS_BY_VERSION,
        "crash_consistency_inspector_v60 semantics table drifted from static_mapper_v25",
    )
    _expect(
        ORACLE_EVALUATOR_SEMANTICS == EVALUATOR_SEMANTICS_BY_VERSION,
        "raw_store_oracle_v62 semantics table drifted from static_mapper_v25",
    )


def test_v63_all_inspectors_reject_downgraded_reviewed_correction_store() -> None:
    """Negative control: a store claiming 49.0.0 with a 54.0.0 reviewed correction MUST fail all inspectors and explain-active."""
    with tempfile.TemporaryDirectory(prefix="tck_v63_neg_") as td_str:
        td = Path(td_str)
        store = td / "store"
        reg = REPO_ROOT / "tck_v0" / "fixtures_v39" / "rev1_base_v39.json"
        p1 = _run_py(
            ["-B", "-S", "-O"],
            ["tck_v0.cli_onboard_v58", "publish", "--registry", str(reg), "--dest", str(store), "--evaluator-version", "54.0.0"],
        )
        _expect(p1.returncode == 0, f"publish failed: {p1.stderr}")
        d1 = json.loads(p1.stdout)

        spec = UnlabeledFieldSpec(
            source_key="pressure\u00a0kpa", value_type="float", unit="kPa",
            nullable=False, schema_version="v2", sample_value_pattern="101.3",
        )
        batch_p = td / "batch.json"
        batch_p.write_text(json.dumps({"batch_id": "neg", "fields": [{
            "source_key": spec.source_key, "value_type": spec.value_type, "unit": spec.unit,
            "nullable": spec.nullable, "schema_version": spec.schema_version, "sample_value_pattern": spec.sample_value_pattern,
        }]}), encoding="utf-8")
        rev_p = td / "review.json"
        rev_p.write_text(json.dumps({
            "policy_version": "58.0.0", "reviewer_id": "neg_op", "audit_ticket": "TCK-V63-NEG-01",
            "rationale": "Negative control", "target_index": 0,
            "original_source_key": spec.source_key, "original_spec_sha256": spec_sha256_v56(spec),
            "corrected_source_key": "pressure_kpa", "expected_scope_config_hash": d1["active_config_hash"],
            "expected_evaluator_version": "54.0.0", "expected_evaluator_semantics": "strict_unicode_control_v54",
        }), encoding="utf-8")
        p2 = _run_py(
            ["-B", "-S", "-O"],
            [
                "tck_v0.cli_onboard_v58", "publish-reviewed-correction",
                "--dest", str(store), "--input", str(batch_p), "--review", str(rev_p),
                "--expected-prior-hash", d1["active_state_hash"], "--expected-prior-revision", "1",
            ],
        )
        _expect(p2.returncode == 0, f"correction failed: {p2.stderr}")

        # Forge the exact v62 defect on disk: downgrade effective_evaluator_version to 49.0.0 while keeping active_reviewed_correction
        cpath = store / "current_commit.json"
        cobj = json.loads(cpath.read_text(encoding="utf-8"))
        cobj["effective_evaluator_version"] = "49.0.0"
        cobj["effective_evaluator_semantics"] = "identity_precedent_v37"
        cpath.write_text(json.dumps(cobj, indent=2, sort_keys=True), encoding="utf-8")

        for mod in (
            "tck_v0.independent_store_inspector_v58",
            "tck_v0.crash_consistency_inspector_v60",
            "tck_v0.raw_store_oracle_v62",
        ):
            pr = _run_py(["-B", "-S", "-O"], [mod, "--dest", str(store)])
            _expect(pr.returncode == 1, f"{mod} failed to reject downgraded reviewed store: rc={pr.returncode} out={pr.stdout}")
            rep = json.loads(pr.stdout)
            _expect(rep.get("ok") is False, f"{mod} returned ok=True on downgraded reviewed store: {rep}")

        pe = _run_py(["-B", "-S", "-O"], ["tck_v0.cli_onboard_v58", "explain-active", "--dest", str(store)])
        _expect(pe.returncode == 2, f"explain-active failed to reject downgraded reviewed store: rc={pe.returncode}")
