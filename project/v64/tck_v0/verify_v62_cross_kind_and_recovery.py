"""TCK v62 Cross-Kind Idempotency, Ordinary-Update Rollback, Dual-Crash & Multi-Writer Verifier.

Pure stdlib, -O-explicit (zero bare `assert` statements), runs under both `-B -S` and `-B -S -O`.
Keeps `semantic_ok` and `clean_packaging_ok` visibly separated.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from tck_v0.policy_conflict_audit_v56 import spec_sha256_v56
from tck_v0.semantic_contract_v4 import UnlabeledFieldSpec


def _check(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(f"CHECK_FAILED: {msg}")


def _sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _snapshot_store_bytes(store_dir: Path) -> Dict[str, str]:
    snap: Dict[str, str] = {}
    for p in sorted(store_dir.rglob("*")):
        if p.is_file() and p.name != ".lock":
            snap[p.relative_to(store_dir).as_posix()] = _sha256_file(p)
    return snap


def _run_py(
    repo_root: Path,
    py_flags: List[str],
    module_and_args: List[str],
) -> Tuple[int, str, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(repo_root)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run(
        [sys.executable, *py_flags, "-m", *module_and_args],
        cwd=str(repo_root),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    return proc.returncode, proc.stdout, proc.stderr


def _run_cli_json(
    repo_root: Path,
    py_flags: List[str],
    cli_args: List[str],
) -> Tuple[int, Dict[str, Any]]:
    rc, out, err = _run_py(repo_root, py_flags, ["tck_v0.cli_onboard_v58", *cli_args])
    raw = out.strip() if rc == 0 else (err.strip() or out.strip())
    data = json.loads(raw) if raw else {}
    return rc, data


def _write_registry(repo_root: Path, path: Path, version: str) -> None:
    base = json.loads((repo_root / "tck_v0" / "fixtures_v39" / "rev1_base_v39.json").read_text(encoding="utf-8"))
    base["registry_version"] = version
    path.write_text(json.dumps(base, indent=2, sort_keys=True), encoding="utf-8")


def _write_nbsp_batch(path: Path) -> UnlabeledFieldSpec:
    spec = UnlabeledFieldSpec(
        source_key="pressure\u00a0kpa",
        value_type="float",
        unit="kPa",
        nullable=False,
        schema_version="v2",
        sample_value_pattern="101.3",
    )
    batch = {
        "batch_id": "v62_nbsp_batch",
        "fields": [
            {
                "source_key": spec.source_key,
                "value_type": spec.value_type,
                "unit": spec.unit,
                "nullable": spec.nullable,
                "schema_version": spec.schema_version,
                "sample_value_pattern": spec.sample_value_pattern,
            }
        ],
    }
    path.write_text(json.dumps(batch, indent=2, sort_keys=True), encoding="utf-8")
    return spec


def _write_review(
    path: Path,
    orig_spec: UnlabeledFieldSpec,
    scope_config_hash: str,
    ticket: str,
) -> None:
    review = {
        "policy_version": "58.0.0",
        "reviewer_id": "reviewer_v62",
        "audit_ticket": ticket,
        "rationale": "Explicit audited replacement of U+00A0 NBSP with ASCII underscore under strict 54.0.0.",
        "target_index": 0,
        "original_source_key": orig_spec.source_key,
        "original_spec_sha256": spec_sha256_v56(orig_spec),
        "corrected_source_key": "pressure_kpa",
        "expected_scope_config_hash": scope_config_hash,
        "expected_evaluator_version": "54.0.0",
        "expected_evaluator_semantics": "strict_unicode_control_v54",
    }
    path.write_text(json.dumps(review, indent=2, sort_keys=True), encoding="utf-8")


def _run_oracles(
    repo_root: Path,
    py_flags: List[str],
    store_dir: Path,
    explain_json_path: Optional[Path] = None,
    expected_old_rev: Optional[int] = None,
    expected_new_rev: Optional[int] = None,
) -> Dict[str, Any]:
    rc_v58, out_v58, _ = _run_py(repo_root, py_flags, ["tck_v0.independent_store_inspector_v58", "--dest", str(store_dir)])
    c60_args = ["tck_v0.crash_consistency_inspector_v60", "--dest", str(store_dir)]
    if expected_old_rev is not None and expected_new_rev is not None:
        c60_args += ["--expected-old-rev", str(expected_old_rev), "--expected-new-rev", str(expected_new_rev)]
    rc_v60, out_v60, _ = _run_py(repo_root, py_flags, c60_args)
    o62_args = ["tck_v0.raw_store_oracle_v62", "--dest", str(store_dir)]
    if explain_json_path is not None:
        o62_args += ["--explain-json", str(explain_json_path)]
    rc_v62, out_v62, _ = _run_py(repo_root, py_flags, o62_args)
    return {
        "inspector_v58": {"rc": rc_v58, "report": json.loads(out_v58)},
        "crash_inspector_v60": {"rc": rc_v60, "report": json.loads(out_v60)},
        "raw_oracle_v62": {"rc": rc_v62, "report": json.loads(out_v62)},
    }


def _check_clean_packaging(repo_root: Path) -> Tuple[bool, List[str]]:
    bad: List[str] = []
    for p in sorted(repo_root.rglob("*")):
        rel = p.relative_to(repo_root).as_posix()
        if "__pycache__" in p.parts or p.suffix in (".pyc", ".pyo"):
            bad.append(rel)
    return len(bad) == 0, bad


def run_v62_suite_in_mode(repo_root: Path, py_flags: List[str]) -> Dict[str, Any]:
    results: Dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="tck_v62_run_") as td_str:
        td = Path(td_str)
        reg1 = td / "reg_v1.json"
        reg2 = td / "reg_v2.json"
        reg3 = td / "reg_v3.json"
        batch_p = td / "nbsp_batch.json"
        _write_registry(repo_root, reg1, "39.0.0")
        _write_registry(repo_root, reg2, "39.0.1")
        _write_registry(repo_root, reg3, "39.0.2")
        orig_spec = _write_nbsp_batch(batch_p)

        # =====================================================================
        # SCENARIOS 1, 2, 3: Cross-kind idempotency (both directions) & rollback
        # =====================================================================
        store_a = td / "store_a"
        rc1, pub1 = _run_cli_json(
            repo_root,
            py_flags,
            [
                "publish",
                "--registry", str(reg1),
                "--dest", str(store_a),
                "--evaluator-version", "54.0.0",
                "--idempotency-key", "ep1:base_init",
            ],
        )
        _check(rc1 == 0 and pub1.get("revision") == 1, f"baseline publish failed: {rc1} {pub1}")

        rev_a = td / "review_a.json"
        _write_review(rev_a, orig_spec, pub1["active_config_hash"], "TCK-V62-NBSP-01")
        rc2, corr2 = _run_cli_json(
            repo_root,
            py_flags,
            [
                "publish-reviewed-correction",
                "--dest", str(store_a),
                "--input", str(batch_p),
                "--review", str(rev_a),
                "--expected-prior-hash", pub1["active_state_hash"],
                "--expected-prior-revision", "1",
                "--idempotency-key", "ep1:shared_corr_key",
            ],
        )
        _check(rc2 == 0 and corr2.get("revision") == 2, f"correction publish failed: {rc2} {corr2}")

        # Scenario 1: Normal registry publish reusing active correction key -> MUST FAIL exit 4 & zero byte change
        before_s1 = _snapshot_store_bytes(store_a)
        rc_s1, out_s1 = _run_cli_json(
            repo_root,
            py_flags,
            [
                "publish",
                "--registry", str(reg1),
                "--dest", str(store_a),
                "--evaluator-version", "54.0.0",
                "--expected-prior-hash", pub1["active_state_hash"],
                "--expected-prior-revision", "1",
                "--idempotency-key", "ep1:shared_corr_key",
            ],
        )
        after_s1 = _snapshot_store_bytes(store_a)
        _check(rc_s1 == 4 and out_s1.get("error_code") == "STALE_VERSION_CONFLICT", f"S1 failed: {rc_s1} {out_s1}")
        _check(before_s1 == after_s1, "S1 mutated durable store bytes on cross-kind refusal!")

        # Same-kind cold replay of correction key MUST still succeed as IDEMPOTENT_REPLAY
        rc_s1_ok, out_s1_ok = _run_cli_json(
            repo_root,
            py_flags,
            [
                "publish-reviewed-correction",
                "--dest", str(store_a),
                "--input", str(batch_p),
                "--review", str(rev_a),
                "--expected-prior-hash", pub1["active_state_hash"],
                "--expected-prior-revision", "1",
                "--idempotency-key", "ep1:shared_corr_key",
            ],
        )
        _check(
            rc_s1_ok == 0 and out_s1_ok.get("commit_outcome") == "IDEMPOTENT_REPLAY" and out_s1_ok.get("revision") == 2,
            f"S1 same-kind replay failed: {rc_s1_ok} {out_s1_ok}",
        )
        results["scenario_1_cross_kind_reg_reuses_corr_key"] = {
            "ok": True,
            "conflict_rc": rc_s1,
            "conflict_error_code": out_s1.get("error_code"),
            "zero_bytes_changed": before_s1 == after_s1,
            "same_kind_replay_outcome": out_s1_ok.get("commit_outcome"),
        }

        # Scenario 2: Ordinary registry update (rev 3), then correction reusing registry key -> MUST FAIL exit 4 & zero byte change
        rc3, pub3 = _run_cli_json(
            repo_root,
            py_flags,
            [
                "publish",
                "--registry", str(reg2),
                "--dest", str(store_a),
                "--evaluator-version", "54.0.0",
                "--expected-prior-hash", corr2["active_state_hash"],
                "--expected-prior-revision", "2",
                "--idempotency-key", "ep1:shared_reg_key",
            ],
        )
        _check(rc3 == 0 and pub3.get("revision") == 3, f"ordinary update rev 3 failed: {rc3} {pub3}")

        rev_b = td / "review_b.json"
        _write_review(rev_b, orig_spec, pub3["active_config_hash"], "TCK-V62-NBSP-02")
        before_s2 = _snapshot_store_bytes(store_a)
        rc_s2, out_s2 = _run_cli_json(
            repo_root,
            py_flags,
            [
                "publish-reviewed-correction",
                "--dest", str(store_a),
                "--input", str(batch_p),
                "--review", str(rev_b),
                "--expected-prior-hash", corr2["active_state_hash"],
                "--expected-prior-revision", "2",
                "--idempotency-key", "ep1:shared_reg_key",
            ],
        )
        after_s2 = _snapshot_store_bytes(store_a)
        _check(rc_s2 == 4 and out_s2.get("error_code") == "STALE_VERSION_CONFLICT", f"S2 failed: {rc_s2} {out_s2}")
        _check(before_s2 == after_s2, "S2 mutated durable store bytes on cross-kind refusal!")

        # Same-kind cold replay of registry key MUST still succeed as IDEMPOTENT_REPLAY
        rc_s2_ok, out_s2_ok = _run_cli_json(
            repo_root,
            py_flags,
            [
                "publish",
                "--registry", str(reg2),
                "--dest", str(store_a),
                "--evaluator-version", "54.0.0",
                "--expected-prior-hash", corr2["active_state_hash"],
                "--expected-prior-revision", "2",
                "--idempotency-key", "ep1:shared_reg_key",
            ],
        )
        _check(
            rc_s2_ok == 0 and out_s2_ok.get("commit_outcome") == "IDEMPOTENT_REPLAY" and out_s2_ok.get("revision") == 3,
            f"S2 same-kind replay failed: {rc_s2_ok} {out_s2_ok}",
        )
        results["scenario_2_cross_kind_corr_reuses_reg_key"] = {
            "ok": True,
            "conflict_rc": rc_s2,
            "conflict_error_code": out_s2.get("error_code"),
            "zero_bytes_changed": before_s2 == after_s2,
            "same_kind_replay_outcome": out_s2_ok.get("commit_outcome"),
        }

        # Scenario 3: Rollback rev 3 -> rev 2 (rev 4) restores EXACT correction and audit explanation
        rc4, rb4 = _run_cli_json(
            repo_root,
            py_flags,
            [
                "rollback",
                "--dest", str(store_a),
                "--expected-active-revision", "3",
                "--expected-active-hash", pub3["active_state_hash"],
            ],
        )
        _check(rc4 == 0 and rb4.get("revision") == 4 and rb4.get("restored_revision") == 2, f"S3 rollback failed: {rc4} {rb4}")
        _check(
            rb4.get("active_reviewed_correction") == corr2.get("active_reviewed_correction"),
            "S3 rollback did not restore exact active_reviewed_correction summary!",
        )

        rc_exp, exp4 = _run_cli_json(repo_root, py_flags, ["explain-active", "--dest", str(store_a)])
        _check(rc_exp == 0 and exp4.get("has_active_reviewed_correction") is True, f"S3 explain-active failed: {rc_exp} {exp4}")
        _check("TCK-V62-NBSP-01" in exp4.get("explanation", ""), f"S3 explanation missing ticket: {exp4}")
        exp_path = td / "explain_rev4.json"
        exp_path.write_text(json.dumps(exp4, indent=2, sort_keys=True), encoding="utf-8")
        oracles_s3 = _run_oracles(repo_root, py_flags, store_a, explain_json_path=exp_path)
        _check(oracles_s3["inspector_v58"]["rc"] == 0, f"S3 inspector_v58 failed: {oracles_s3['inspector_v58']}")
        _check(oracles_s3["crash_inspector_v60"]["rc"] == 0, f"S3 crash_inspector_v60 failed: {oracles_s3['crash_inspector_v60']}")
        _check(
            oracles_s3["raw_oracle_v62"]["rc"] == 0
            and oracles_s3["raw_oracle_v62"]["report"].get("explain_matches_raw") is True
            and oracles_s3["raw_oracle_v62"]["report"].get("forbidden_modules_loaded") == [],
            f"S3 raw_oracle_v62 failed: {oracles_s3['raw_oracle_v62']}",
        )
        results["scenario_3_rollback_after_ordinary_update"] = {
            "ok": True,
            "revision": rb4["revision"],
            "restored_revision": rb4["restored_revision"],
            "restored_ticket": exp4["active_reviewed_correction_receipt"]["provenance"]["audit_ticket"],
            "explanation": exp4["explanation"],
            "raw_oracle_v62_ok": oracles_s3["raw_oracle_v62"]["report"]["ok"],
            "raw_oracle_v62_explain_matches_raw": oracles_s3["raw_oracle_v62"]["report"]["explain_matches_raw"],
            "raw_oracle_v62_journal_entries": oracles_s3["raw_oracle_v62"]["report"]["journal_entry_count"],
        }

        # =====================================================================
        # SCENARIO 4: TWO genuine interrupted recoveries (os._exit(137)) on ONE SAME store
        # =====================================================================
        store_b = td / "store_b_dual_crash"
        rc_b1, b1 = _run_cli_json(
            repo_root,
            py_flags,
            [
                "publish",
                "--registry", str(reg1),
                "--dest", str(store_b),
                "--evaluator-version", "54.0.0",
                "--idempotency-key", "ep1:b_init",
            ],
        )
        _check(rc_b1 == 0 and b1["revision"] == 1, f"B1 failed: {b1}")
        rev_b1 = td / "review_b1.json"
        _write_review(rev_b1, orig_spec, b1["active_config_hash"], "TCK-V62-CRASH-01")
        rc_b2, b2 = _run_cli_json(
            repo_root,
            py_flags,
            [
                "publish-reviewed-correction",
                "--dest", str(store_b),
                "--input", str(batch_p),
                "--review", str(rev_b1),
                "--expected-prior-hash", b1["active_state_hash"],
                "--expected-prior-revision", "1",
                "--idempotency-key", "ep1:b_corr_2",
            ],
        )
        _check(rc_b2 == 0 and b2["revision"] == 2, f"B2 failed: {b2}")

        # Crash #1: os._exit(137) inside child process at on_before_commit_replace during registry publish (rev 3)
        crash1_code = (
            "import os\n"
            "from pathlib import Path\n"
            "from tck_v0.cli_onboard_v58 import publish_v62_internal\n"
            "publish_v62_internal(\n"
            f"    Path({str(reg3)!r}),\n"
            f"    Path({str(store_b)!r}),\n"
            "    evaluator_version='54.0.0',\n"
            f"    expected_prior_hash={b2['active_state_hash']!r},\n"
            "    expected_prior_revision=2,\n"
            "    idempotency_key='ep1:b_crash_reg_3',\n"
            "    on_before_commit_replace=lambda: os._exit(137),\n"
            ")\n"
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = str(repo_root)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        p_c1 = subprocess.run([sys.executable, *py_flags, "-c", crash1_code], cwd=str(repo_root), env=env, capture_output=True, text=True, timeout=60)
        _check(p_c1.returncode == 137, f"Crash #1 expected exit 137, got {p_c1.returncode}: {p_c1.stderr}")

        oracles_c1 = _run_oracles(repo_root, py_flags, store_b, expected_old_rev=2, expected_new_rev=3)
        _check(
            oracles_c1["crash_inspector_v60"]["rc"] == 0
            and oracles_c1["crash_inspector_v60"]["report"]["transition_state"] == "OLD_COHERENT_STATE"
            and oracles_c1["crash_inspector_v60"]["report"]["state_classification"] == "COHERENT_CRASH_RECOVERABLE",
            f"Crash #1 crash_inspector_v60 failed: {oracles_c1['crash_inspector_v60']}",
        )
        _check(
            oracles_c1["raw_oracle_v62"]["rc"] == 0 and oracles_c1["raw_oracle_v62"]["report"]["revision"] == 2,
            f"Crash #1 raw_oracle_v62 failed: {oracles_c1['raw_oracle_v62']}",
        )

        # Recover from Crash #1 in fresh cold process
        rc_b3, b3 = _run_cli_json(
            repo_root,
            py_flags,
            [
                "publish",
                "--registry", str(reg3),
                "--dest", str(store_b),
                "--evaluator-version", "54.0.0",
                "--expected-prior-hash", b2["active_state_hash"],
                "--expected-prior-revision", "2",
                "--idempotency-key", "ep1:b_crash_reg_3",
            ],
        )
        _check(rc_b3 == 0 and b3["revision"] == 3 and b3["commit_outcome"] == "COMMITTED", f"Crash #1 recovery failed: {rc_b3} {b3}")

        # Crash #2 (SAME store!): os._exit(137) right AFTER current_commit.json replace and BEFORE journal append & ACK
        rev_b2 = td / "review_b2.json"
        _write_review(rev_b2, orig_spec, b3["active_config_hash"], "TCK-V62-CRASH-02")
        crash2_code = (
            "import os\n"
            "from pathlib import Path\n"
            "import tck_v0.cli_onboard_v58 as mod\n"
            "mod.append_committed_history_entry_v61 = lambda *a, **k: os._exit(137)\n"
            f"prop = mod._load_review_proposal_v58(Path({str(rev_b2)!r}))\n"
            "mod.publish_reviewed_correction_v58_internal(\n"
            f"    Path({str(store_b)!r}),\n"
            f"    Path({str(batch_p)!r}),\n"
            "    prop,\n"
            f"    expected_prior_hash={b3['active_state_hash']!r},\n"
            "    expected_prior_revision=3,\n"
            "    idempotency_key='ep1:b_crash_corr_4',\n"
            ")\n"
        )
        p_c2 = subprocess.run([sys.executable, *py_flags, "-c", crash2_code], cwd=str(repo_root), env=env, capture_output=True, text=True, timeout=60)
        _check(p_c2.returncode == 137, f"Crash #2 expected exit 137, got {p_c2.returncode}: {p_c2.stderr}")

        oracles_c2 = _run_oracles(repo_root, py_flags, store_b, expected_old_rev=3, expected_new_rev=4)
        _check(
            oracles_c2["crash_inspector_v60"]["rc"] == 0
            and oracles_c2["crash_inspector_v60"]["report"]["transition_state"] == "NEW_COHERENT_STATE",
            f"Crash #2 crash_inspector_v60 failed: {oracles_c2['crash_inspector_v60']}",
        )
        _check(
            oracles_c2["raw_oracle_v62"]["rc"] == 0
            and oracles_c2["raw_oracle_v62"]["report"]["revision"] == 4
            and oracles_c2["raw_oracle_v62"]["report"]["journal_synced_with_current"] is False,
            f"Crash #2 raw_oracle_v62 failed: {oracles_c2['raw_oracle_v62']}",
        )

        # Retry after Crash #2 in fresh cold process -> IDEMPOTENT_REPLAY (no duplicate effect!)
        rc_b4_replay, b4_replay = _run_cli_json(
            repo_root,
            py_flags,
            [
                "publish-reviewed-correction",
                "--dest", str(store_b),
                "--input", str(batch_p),
                "--review", str(rev_b2),
                "--expected-prior-hash", b3["active_state_hash"],
                "--expected-prior-revision", "3",
                "--idempotency-key", "ep1:b_crash_corr_4",
            ],
        )
        _check(
            rc_b4_replay == 0 and b4_replay["commit_outcome"] == "IDEMPOTENT_REPLAY" and b4_replay["revision"] == 4,
            f"Crash #2 idempotent retry failed: {rc_b4_replay} {b4_replay}",
        )

        # Follow-up rollback on SAME store heals journal (rev 4 + rev 5)
        rc_b5, b5 = _run_cli_json(
            repo_root,
            py_flags,
            [
                "rollback",
                "--dest", str(store_b),
                "--expected-active-revision", "4",
                "--expected-active-hash", b4_replay["active_state_hash"],
            ],
        )
        _check(rc_b5 == 0 and b5["revision"] == 5 and b5["restored_revision"] == 3, f"Crash #2 follow-up rollback failed: {b5}")
        oracles_b5 = _run_oracles(repo_root, py_flags, store_b)
        _check(
            oracles_b5["raw_oracle_v62"]["rc"] == 0
            and oracles_b5["raw_oracle_v62"]["report"]["journal_synced_with_current"] is True
            and oracles_b5["raw_oracle_v62"]["report"]["journal_entry_count"] == 5,
            f"Post-dual-crash raw_oracle_v62 failed: {oracles_b5['raw_oracle_v62']}",
        )
        _check(oracles_b5["inspector_v58"]["rc"] == 0, f"Post-dual-crash inspector_v58 failed: {oracles_b5['inspector_v58']}")
        _check(oracles_b5["crash_inspector_v60"]["rc"] == 0, f"Post-dual-crash crash_inspector_v60 failed: {oracles_b5['crash_inspector_v60']}")

        results["scenario_4_dual_interrupted_recovery_same_store"] = {
            "ok": True,
            "crash_1_exit_code": p_c1.returncode,
            "crash_1_boundary": "publish_registry:on_before_commit_replace",
            "crash_1_state_before_recovery": oracles_c1["crash_inspector_v60"]["report"]["state_classification"],
            "crash_1_recovered_revision": b3["revision"],
            "crash_2_exit_code": p_c2.returncode,
            "crash_2_boundary": "publish_reviewed_correction:after_replace_before_journal_and_ack",
            "crash_2_journal_lag_detected_by_oracle": not oracles_c2["raw_oracle_v62"]["report"]["journal_synced_with_current"],
            "crash_2_retry_outcome": b4_replay["commit_outcome"],
            "final_healed_revision": b5["revision"],
            "final_journal_entries": oracles_b5["raw_oracle_v62"]["report"]["journal_entry_count"],
            "final_journal_synced": oracles_b5["raw_oracle_v62"]["report"]["journal_synced_with_current"],
        }

        # =====================================================================
        # SCENARIO 5: Multi-writer concurrent OS barrier race (publish vs publish-reviewed-correction)
        # =====================================================================
        store_c = td / "store_c_multiwriter"
        rc_c1, c1 = _run_cli_json(
            repo_root,
            py_flags,
            [
                "publish",
                "--registry", str(reg1),
                "--dest", str(store_c),
                "--evaluator-version", "54.0.0",
                "--idempotency-key", "ep1:c_init",
            ],
        )
        _check(rc_c1 == 0 and c1["revision"] == 1, f"C1 failed: {c1}")
        rev_c = td / "review_c.json"
        _write_review(rev_c, orig_spec, c1["active_config_hash"], "TCK-V62-RACE-01")
        ready_a = td / "ready_a.flag"
        ready_b = td / "ready_b.flag"
        go_flag = td / "go.flag"

        worker_a = (
            "import json, time\n"
            "from pathlib import Path\n"
            "from tck_v0.cli_onboard_v58 import main\n"
            f"Path({str(ready_a)!r}).write_text('1')\n"
            f"while not Path({str(go_flag)!r}).exists(): time.sleep(0.005)\n"
            "rc = main([\n"
            "    'publish',\n"
            f"    '--registry', {str(reg2)!r},\n"
            f"    '--dest', {str(store_c)!r},\n"
            "    '--evaluator-version', '54.0.0',\n"
            f"    '--expected-prior-hash', {c1['active_state_hash']!r},\n"
            "    '--expected-prior-revision', '1',\n"
            "    '--idempotency-key', 'ep1:race_reg_writer',\n"
            "])\n"
            "raise SystemExit(rc)\n"
        )
        worker_b = (
            "import json, time\n"
            "from pathlib import Path\n"
            "from tck_v0.cli_onboard_v58 import main\n"
            f"Path({str(ready_b)!r}).write_text('1')\n"
            f"while not Path({str(go_flag)!r}).exists(): time.sleep(0.005)\n"
            "rc = main([\n"
            "    'publish-reviewed-correction',\n"
            f"    '--dest', {str(store_c)!r},\n"
            f"    '--input', {str(batch_p)!r},\n"
            f"    '--review', {str(rev_c)!r},\n"
            f"    '--expected-prior-hash', {c1['active_state_hash']!r},\n"
            "    '--expected-prior-revision', '1',\n"
            "    '--idempotency-key', 'ep1:race_corr_writer',\n"
            "])\n"
            "raise SystemExit(rc)\n"
        )
        pa = subprocess.Popen([sys.executable, *py_flags, "-c", worker_a], cwd=str(repo_root), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        pb = subprocess.Popen([sys.executable, *py_flags, "-c", worker_b], cwd=str(repo_root), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        deadline = time.time() + 15.0
        while not (ready_a.exists() and ready_b.exists()):
            _check(time.time() < deadline, "Multi-writer barrier timed out")
            time.sleep(0.01)
        go_flag.write_text("GO", encoding="utf-8")
        out_a, err_a = pa.communicate(timeout=30)
        out_b, err_b = pb.communicate(timeout=30)
        rcs = sorted([pa.returncode, pb.returncode])
        _check(
            rcs in ([0, 2], [0, 4]),
            f"Multi-writer expected [0, 2] or [0, 4], got {rcs}; A=({pa.returncode},{err_a}), B=({pb.returncode},{err_b})",
        )
        loser_err = json.loads((err_b if pa.returncode == 0 else err_a).strip())
        _check(
            loser_err.get("commit_outcome") == "DEFINITELY_UNCOMMITTED"
            and loser_err.get("error_code") in ("STALE_VERSION_CONFLICT", "STALE_REVIEW_SCOPE_MISMATCH"),
            f"Unexpected loser error payload: {loser_err}",
        )
        winner_kind = "publish_registry" if pa.returncode == 0 else "publish_reviewed_correction"
        oracles_c = _run_oracles(repo_root, py_flags, store_c)
        _check(oracles_c["inspector_v58"]["rc"] == 0, f"Race inspector_v58 failed: {oracles_c['inspector_v58']}")
        _check(oracles_c["crash_inspector_v60"]["rc"] == 0, f"Race crash_inspector_v60 failed: {oracles_c['crash_inspector_v60']}")
        _check(
            oracles_c["raw_oracle_v62"]["rc"] == 0
            and oracles_c["raw_oracle_v62"]["report"]["journal_entry_count"] == 2
            and oracles_c["raw_oracle_v62"]["report"]["journal_synced_with_current"] is True
            and oracles_c["raw_oracle_v62"]["report"]["operation_kind"] == winner_kind,
            f"Race raw_oracle_v62 failed: {oracles_c['raw_oracle_v62']}",
        )
        results["scenario_5_multi_writer_race"] = {
            "ok": True,
            "child_exit_codes": {"registry_writer": pa.returncode, "correction_writer": pb.returncode},
            "winner_operation_kind": winner_kind,
            "journal_entries": oracles_c["raw_oracle_v62"]["report"]["journal_entry_count"],
            "journal_synced": oracles_c["raw_oracle_v62"]["report"]["journal_synced_with_current"],
        }

    return {"semantic_ok": True, "scenarios": results}


def main(argv: Optional[List[str]] = None) -> int:
    repo_root = Path(__file__).resolve().parent.parent
    normal_res = run_v62_suite_in_mode(repo_root, ["-B", "-S"])
    opt_res = run_v62_suite_in_mode(repo_root, ["-B", "-S", "-O"])
    clean_ok, bad_files = _check_clean_packaging(repo_root)
    semantic_ok = bool(normal_res["semantic_ok"] and opt_res["semantic_ok"])
    report = {
        "ok": semantic_ok and clean_ok,
        "verifier": "verify_v62_cross_kind_and_recovery",
        "platform": sys.platform,
        "python_version": sys.version.split()[0],
        "semantic_ok": semantic_ok,
        "clean_packaging_ok": clean_ok,
        "clean_packaging_violations": bad_files,
        "modes": {
            "normal_B_S": normal_res,
            "optimized_B_S_O": opt_res,
        },
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
