"""TCK v58 Regression Suite: Durable Reviewed-Correction Publication, Independent Audit & Replay."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from tck_v0.cli_onboard_v17 import InputValidationError
from tck_v0.cli_onboard_v58 import (
    POLICY_VERSION_V58,
    ReviewedCorrectionProposalV58,
    publish_reviewed_correction_v58_internal,
)
from tck_v0.policy_conflict_audit_v56 import spec_sha256_v56
from tck_v0.semantic_contract_v4 import UnlabeledFieldSpec
from tck_v0.verify_v58_sequence import run_v58_verification

ROOT = Path(__file__).resolve().parents[1]
REG_V39 = ROOT / "tck_v0" / "fixtures_v39" / "rev1_base_v39.json"


def _expect(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)

def _run_cli(args: list[str], *, extra_env: dict[str, str] | None = None, optimize: bool = False) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env.pop("TCK_V20_INJECT_FAULT", None)
    if extra_env:
        env.update(extra_env)
    flags = ["-B", "-S", "-O"] if optimize else ["-B", "-S"]
    return subprocess.run(
        [sys.executable, *flags, *args],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )


def test_v58_full_sequence_normal_and_optimized() -> None:
    report = run_v58_verification(ROOT)
    _expect(report["ok"] is True, 'report["ok"] is True')
    _expect(report["pinned_baseline_check"]["ok"] is True, 'report["pinned_baseline_check"]["ok"] is True')
    for mode_key in ("normal_B_S", "optimized_B_S_O"):
        m = report["modes"][mode_key]
        _expect(m["ok"] is True, 'm["ok"] is True')
        _expect(m["old_v57_outcome"]["v57_persisted_correction_receipts_on_disk"] == 0, 'm["old_v57_outcome"]["v57_persisted_correction_receipts_on_disk"] == 0')
        _expect(m["policy_refusal_49_0_0"]["error_code"] == "UNSUPPORTED_EVALUATOR_FOR_REVIEWED_CORRECTION", 'm["policy_refusal_49_0_0"]["error_code"] == "UNSUPPORTED_EVALUATOR_FOR_REVIEWED_CORRECTION"')
        _expect(m["policy_refusal_52_0_0"]["error_code"] == "UNSUPPORTED_EVALUATOR_FOR_REVIEWED_CORRECTION", 'm["policy_refusal_52_0_0"]["error_code"] == "UNSUPPORTED_EVALUATOR_FOR_REVIEWED_CORRECTION"')
        _expect(m["raw_nbsp_input_under_v54"]["nbsp_status"] == "REJECT", 'm["raw_nbsp_input_under_v54"]["nbsp_status"] == "REJECT"')
        _expect(m["durable_publication_and_lost_ack"]["exact_retry_outcome"] == "IDEMPOTENT_REPLAY", 'm["durable_publication_and_lost_ack"]["exact_retry_outcome"] == "IDEMPOTENT_REPLAY"')
        _expect(m["durable_publication_and_lost_ack"]["changed_body_retry_exit_code"] == 4, 'm["durable_publication_and_lost_ack"]["changed_body_retry_exit_code"] == 4')
        _expect(m["restart_explain_vs_independent_inspector_rev3"]["inspector_mapper_modules_loaded"] == [], 'm["restart_explain_vs_independent_inspector_rev3"]["inspector_mapper_modules_loaded"] == []')
        _expect(m["restart_explain_vs_independent_inspector_rev3"]["before_after_match"] is True, 'm["restart_explain_vs_independent_inspector_rev3"]["before_after_match"] is True')
        _expect(m["rollback_and_immutable_receipts"]["all_immutable_receipts_intact"] is True, 'm["rollback_and_immutable_receipts"]["all_immutable_receipts_intact"] is True')


def test_v58_missing_prediction_yields_zero_publication(tmp_path: Path) -> None:
    store = tmp_path / "store_missing_pred"
    p1 = _run_cli([
        "-m", "tck_v0.cli_onboard_v58", "publish",
        "--registry", str(REG_V39),
        "--dest", str(store),
        "--evaluator-version", "54.0.0",
        "--idempotency-key", "ep1:mp_init",
    ])
    _expect(p1.returncode == 0, p1.stderr)
    rev1 = json.loads(p1.stdout)

    nbsp_spec = UnlabeledFieldSpec(
        source_key="pressure\u00a0kpa",
        value_type="float",
        unit="kPa",
        nullable=False,
        schema_version="v2",
        sample_value_pattern="101.3",
    )
    sibling_spec = UnlabeledFieldSpec(
        source_key="temp_celsius",
        value_type="float",
        unit="degC",
        nullable=False,
        schema_version="v2",
        sample_value_pattern="24.5",
    )
    batch_file = tmp_path / "batch.json"
    batch_file.write_text(
        json.dumps(
            {
                "batch_id": "v58_missing_pred_batch",
                "fields": [
                    {
                        "source_key": sibling_spec.source_key,
                        "value_type": sibling_spec.value_type,
                        "unit": sibling_spec.unit,
                        "nullable": sibling_spec.nullable,
                        "schema_version": sibling_spec.schema_version,
                        "sample_value_pattern": sibling_spec.sample_value_pattern,
                    },
                    {
                        "source_key": nbsp_spec.source_key,
                        "value_type": nbsp_spec.value_type,
                        "unit": nbsp_spec.unit,
                        "nullable": nbsp_spec.nullable,
                        "schema_version": nbsp_spec.schema_version,
                        "sample_value_pattern": nbsp_spec.sample_value_pattern,
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    proposal = ReviewedCorrectionProposalV58(
        policy_version=POLICY_VERSION_V58,
        reviewer_id="rev_bob",
        audit_ticket="TCK-5802",
        rationale="Replace NBSP with underscore",
        target_index=1,
        original_source_key=nbsp_spec.source_key,
        original_spec_sha256=spec_sha256_v56(nbsp_spec),
        corrected_source_key="pressure_kpa",
        expected_scope_config_hash=rev1["active_config_hash"],
        expected_evaluator_version="54.0.0",
        expected_evaluator_semantics="strict_unicode_control_v54",
    )

    class TruncatingMapper:
        def __init__(self, inner):
            self._inner = inner

        def map_batch(self, specs):
            return self._inner.map_batch(specs)[:-1]

    commit_before = (store / "current_commit.json").read_bytes()
    revs_before = sorted(p.name for p in (store / "revisions").iterdir())

    raised = False
    try:
        publish_reviewed_correction_v58_internal(
            store,
            batch_file,
            proposal,
            expected_prior_hash=rev1["active_state_hash"],
            expected_prior_revision=rev1["revision"],
            idempotency_key="ep1:mp_attempt",
            mapper_factory=TruncatingMapper,
        )
    except InputValidationError as exc:
        raised = "INCOMPLETE_PREDICTION_COUNT" in str(exc)
    _expect(raised is True, 'raised is True')
    _expect((store / "current_commit.json").read_bytes() == commit_before, '(store / "current_commit.json").read_bytes() == commit_before')
    _expect(sorted(p.name for p in (store / "revisions").iterdir()) == revs_before, 'sorted(p.name for p in (store / "revisions").iterdir()) == revs_before')


def test_v58_independent_inspector_zero_mapper_imports(tmp_path: Path) -> None:
    store = tmp_path / "store_ind"
    p1 = _run_cli([
        "-m", "tck_v0.cli_onboard_v58", "publish",
        "--registry", str(REG_V39),
        "--dest", str(store),
        "--evaluator-version", "54.0.0",
        "--idempotency-key", "ep1:ind_init",
    ])
    _expect(p1.returncode == 0, p1.stderr)
    ind = _run_cli(["-m", "tck_v0.independent_store_inspector_v58", "--dest", str(store)], optimize=True)
    _expect(ind.returncode == 0, ind.stderr)
    data = json.loads(ind.stdout)
    _expect(data["ok"] is True, 'data["ok"] is True')
    _expect(data["mapper_modules_loaded"] == [], 'data["mapper_modules_loaded"] == []')
    _expect(data["effective_evaluator_version"] == "54.0.0", 'data["effective_evaluator_version"] == "54.0.0"')
