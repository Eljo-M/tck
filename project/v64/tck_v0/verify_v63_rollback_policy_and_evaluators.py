"""TCK v63 Verifier: Reviewed-Restore Rollback Policy Guard, Supported Evaluator Semantics & Stale-Reader Race.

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


def _snapshot_tree_full(store_dir: Path) -> Dict[str, Any]:
    """Capture exact file bytes + directory tree including staging/.tmp/.quarantine (excluding .lock)."""
    files: Dict[str, str] = {}
    dirs: List[str] = []
    for p in sorted(store_dir.rglob("*")):
        rel = p.relative_to(store_dir).as_posix()
        if p.is_dir():
            dirs.append(rel)
        elif p.is_file() and p.name != ".lock":
            files[rel] = _sha256_file(p)
    return {"dirs": dirs, "files": files}


def _run_py(repo_root: Path, py_flags: List[str], mod_args: List[str]) -> Tuple[int, str, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(repo_root)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run(
        [sys.executable, *py_flags, "-m", *mod_args],
        cwd=str(repo_root),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    return proc.returncode, proc.stdout, proc.stderr


def _run_cli(repo_root: Path, py_flags: List[str], cli_args: List[str]) -> Tuple[int, Dict[str, Any]]:
    rc, out, err = _run_py(repo_root, py_flags, ["tck_v0.cli_onboard_v58", *cli_args])
    raw = out.strip() if rc == 0 else (err.strip() or out.strip())
    return rc, (json.loads(raw) if raw else {})


def _run_all_inspectors(repo_root: Path, py_flags: List[str], store_dir: Path) -> Dict[str, Any]:
    rc58, out58, _ = _run_py(repo_root, py_flags, ["tck_v0.independent_store_inspector_v58", "--dest", str(store_dir)])
    rc60, out60, _ = _run_py(repo_root, py_flags, ["tck_v0.crash_consistency_inspector_v60", "--dest", str(store_dir)])
    rc62, out62, _ = _run_py(repo_root, py_flags, ["tck_v0.raw_store_oracle_v62", "--dest", str(store_dir)])
    return {
        "inspector_v58": {"rc": rc58, "ok": json.loads(out58).get("ok"), "errors": json.loads(out58).get("errors")},
        "crash_inspector_v60": {"rc": rc60, "ok": json.loads(out60).get("ok"), "coherent": json.loads(out60).get("coherent"), "errors": json.loads(out60).get("errors")},
        "raw_oracle_v62": {"rc": rc62, "ok": json.loads(out62).get("ok"), "errors": json.loads(out62).get("errors")},
    }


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
        "batch_id": "v63_nbsp_batch",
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


def _write_probe_batch(path: Path) -> None:
    batch = {
        "batch_id": "v63_eval_probe_batch",
        "fields": [
            {
                "source_key": "pressure\u00a0kpa",
                "value_type": "float",
                "unit": "kPa",
                "nullable": False,
                "schema_version": "v2",
                "sample_value_pattern": "101.3",
            },
            {
                "source_key": "temp\tcelsius",
                "value_type": "float",
                "unit": "degC",
                "nullable": False,
                "schema_version": "v2",
                "sample_value_pattern": "24.5",
            },
            {
                "source_key": "salt_tank__vessel_head",
                "value_type": "float",
                "unit": "kPa",
                "nullable": False,
                "schema_version": "v2",
                "sample_value_pattern": "101.3",
            },
        ],
    }
    path.write_text(json.dumps(batch, indent=2, sort_keys=True), encoding="utf-8")


def _write_review(path: Path, orig_spec: UnlabeledFieldSpec, scope_config_hash: str, ticket: str) -> None:
    review = {
        "policy_version": "58.0.0",
        "reviewer_id": "reviewer_v63",
        "audit_ticket": ticket,
        "rationale": "Audited NBSP replacement under strict 54.0.0.",
        "target_index": 0,
        "original_source_key": orig_spec.source_key,
        "original_spec_sha256": spec_sha256_v56(orig_spec),
        "corrected_source_key": "pressure_kpa",
        "expected_scope_config_hash": scope_config_hash,
        "expected_evaluator_version": "54.0.0",
        "expected_evaluator_semantics": "strict_unicode_control_v54",
    }
    path.write_text(json.dumps(review, indent=2, sort_keys=True), encoding="utf-8")


def _check_clean_packaging(repo_root: Path) -> Tuple[bool, List[str]]:
    bad: List[str] = []
    for p in sorted(repo_root.rglob("*")):
        if "__pycache__" in p.parts or p.suffix in (".pyc", ".pyo"):
            bad.append(p.relative_to(repo_root).as_posix())
    return len(bad) == 0, bad


def run_v63_mode(repo_root: Path, py_flags: List[str]) -> Dict[str, Any]:
    out_scenarios: Dict[str, Any] = {}
    env = dict(os.environ)
    env["PYTHONPATH"] = str(repo_root)
    env["PYTHONDONTWRITEBYTECODE"] = "1"

    with tempfile.TemporaryDirectory(prefix="tck_v63_run_") as td_str:
        td = Path(td_str)
        reg1 = td / "reg1.json"
        reg2 = td / "reg2.json"
        batch_p = td / "nbsp_batch.json"
        probe_p = td / "probe_batch.json"
        _write_registry(repo_root, reg1, "39.0.0")
        _write_registry(repo_root, reg2, "39.0.1")
        orig_spec = _write_nbsp_batch(batch_p)
        _write_probe_batch(probe_p)

        # =====================================================================
        # SCENARIO 1: Refuse upgrade-evaluator restoring 54.0.0 reviewed correction BEFORE staging
        # =====================================================================
        store1 = td / "store_reviewed_rb"
        rc1, p1 = _run_cli(
            repo_root, py_flags,
            ["publish", "--registry", str(reg1), "--dest", str(store1), "--evaluator-version", "54.0.0", "--idempotency-key", "ep1:base1"],
        )
        _check(rc1 == 0 and p1["revision"] == 1, f"S1 base publish failed: {p1}")

        rev_p = td / "review1.json"
        _write_review(rev_p, orig_spec, p1["active_config_hash"], "TCK-V63-NBSP-01")
        rc2, p2 = _run_cli(
            repo_root, py_flags,
            [
                "publish-reviewed-correction", "--dest", str(store1), "--input", str(batch_p), "--review", str(rev_p),
                "--expected-prior-hash", p1["active_state_hash"], "--expected-prior-revision", "1",
                "--idempotency-key", "ep1:corr2",
            ],
        )
        _check(rc2 == 0 and p2["revision"] == 2, f"S1 correction failed: {p2}")

        rc3, p3 = _run_cli(
            repo_root, py_flags,
            [
                "publish", "--registry", str(reg2), "--dest", str(store1), "--evaluator-version", "54.0.0",
                "--expected-prior-hash", p2["active_state_hash"], "--expected-prior-revision", "2",
                "--idempotency-key", "ep1:upd3",
            ],
        )
        _check(rc3 == 0 and p3["revision"] == 3, f"S1 ordinary update failed: {p3}")

        snap_before = _snapshot_tree_full(store1)
        rc_ref, out_ref = _run_cli(
            repo_root, py_flags,
            ["rollback", "--dest", str(store1), "--expected-active-revision", "3", "--evaluator-policy", "upgrade-evaluator"],
        )
        snap_after = _snapshot_tree_full(store1)
        _check(
            rc_ref == 2
            and out_ref.get("error_code") == "INCOMPATIBLE_EVALUATOR_FOR_REVIEWED_RESTORE"
            and out_ref.get("commit_outcome") == "DEFINITELY_UNCOMMITTED",
            f"S1 refusal failed: rc={rc_ref} out={out_ref}",
        )
        _check(snap_before == snap_after, f"S1 mutated store or staging on refusal! before={snap_before} after={snap_after}")

        # Idempotent replay of ep1:upd3 still works cleanly after refusal
        rc_rep, out_rep = _run_cli(
            repo_root, py_flags,
            [
                "publish", "--registry", str(reg2), "--dest", str(store1), "--evaluator-version", "54.0.0",
                "--expected-prior-hash", p2["active_state_hash"], "--expected-prior-revision", "2",
                "--idempotency-key", "ep1:upd3",
            ],
        )
        _check(rc_rep == 0 and out_rep.get("commit_outcome") == "IDEMPOTENT_REPLAY" and out_rep.get("revision") == 3, f"S1 replay failed: {out_rep}")

        # Fresh reopen after refusal
        rc_reopen, exp3 = _run_cli(repo_root, py_flags, ["explain-active", "--dest", str(store1)])
        _check(rc_reopen == 0 and exp3["revision"] == 3 and exp3["has_active_reviewed_correction"] is False, f"S1 reopen failed: {exp3}")

        out_scenarios["scenario_1_refuse_incompatible_reviewed_restore"] = {
            "ok": True,
            "refusal_rc": rc_ref,
            "refusal_error_code": out_ref["error_code"],
            "before_after_byte_and_staging_identical": snap_before == snap_after,
            "idempotent_replay_after_refusal": out_rep["commit_outcome"],
            "fresh_reopen_revision": exp3["revision"],
        }

        # =====================================================================
        # SCENARIO 2: Preserve pin-persisted rollback & ordinary unreviewed upgrade-evaluator rollback
        # =====================================================================
        rc_pin, rb_pin = _run_cli(
            repo_root, py_flags,
            ["rollback", "--dest", str(store1), "--expected-active-revision", "3", "--evaluator-policy", "pin-persisted"],
        )
        _check(
            rc_pin == 0
            and rb_pin["revision"] == 4
            and rb_pin["restored_revision"] == 2
            and rb_pin["effective_evaluator_version"] == "54.0.0"
            and rb_pin["effective_evaluator_semantics"] == "strict_unicode_control_v54"
            and rb_pin["active_reviewed_correction"] == p2["active_reviewed_correction"],
            f"S2 pin-persisted rollback failed: {rb_pin}",
        )
        rc_exp4, exp4 = _run_cli(repo_root, py_flags, ["explain-active", "--dest", str(store1)])
        _check(rc_exp4 == 0 and exp4["has_active_reviewed_correction"] is True and "TCK-V63-NBSP-01" in exp4["explanation"], f"S2 explain4 failed: {exp4}")
        insp_pin = _run_all_inspectors(repo_root, py_flags, store1)
        _check(
            insp_pin["inspector_v58"]["rc"] == 0
            and insp_pin["crash_inspector_v60"]["rc"] == 0
            and insp_pin["raw_oracle_v62"]["rc"] == 0,
            f"S2 pin-persisted inspectors failed: {insp_pin}",
        )

        # Ordinary unreviewed rollback with upgrade-evaluator (25.0.0 -> 54.0.0 -> rollback upgrade-evaluator -> 49.0.0)
        store_ord = td / "store_ordinary_upgrade_rb"
        rc_o1, o1 = _run_cli(
            repo_root, py_flags,
            ["publish", "--registry", str(reg1), "--dest", str(store_ord), "--evaluator-version", "25.0.0", "--idempotency-key", "ep1:o1"],
        )
        _check(rc_o1 == 0 and o1["effective_evaluator_version"] == "25.0.0", f"S2 ord1 failed: {o1}")
        rc_o2, o2 = _run_cli(
            repo_root, py_flags,
            [
                "publish", "--registry", str(reg2), "--dest", str(store_ord), "--evaluator-version", "54.0.0",
                "--expected-prior-hash", o1["active_state_hash"], "--expected-prior-revision", "1",
                "--idempotency-key", "ep1:o2",
            ],
        )
        _check(rc_o2 == 0 and o2["effective_evaluator_version"] == "54.0.0", f"S2 ord2 failed: {o2}")
        rc_o3, o3 = _run_cli(
            repo_root, py_flags,
            ["rollback", "--dest", str(store_ord), "--expected-active-revision", "2", "--evaluator-policy", "upgrade-evaluator"],
        )
        _check(
            rc_o3 == 0
            and o3["revision"] == 3
            and o3["restored_revision"] == 1
            and o3["effective_evaluator_version"] == "49.0.0"
            and o3["effective_evaluator_semantics"] == "identity_precedent_v37"
            and o3["active_reviewed_correction"] is None,
            f"S2 ordinary upgrade-evaluator rollback failed: {o3}",
        )
        insp_ord = _run_all_inspectors(repo_root, py_flags, store_ord)
        _check(
            insp_ord["inspector_v58"]["rc"] == 0
            and insp_ord["crash_inspector_v60"]["rc"] == 0
            and insp_ord["raw_oracle_v62"]["rc"] == 0,
            f"S2 ordinary inspectors failed: {insp_ord}",
        )

        out_scenarios["scenario_2_preserved_pin_and_ordinary_rollback"] = {
            "ok": True,
            "pin_persisted_revision": rb_pin["revision"],
            "pin_persisted_evaluator": rb_pin["effective_evaluator_version"],
            "pin_persisted_ticket": exp4["active_reviewed_correction_receipt"]["provenance"]["audit_ticket"],
            "ordinary_upgrade_revision": o3["revision"],
            "ordinary_upgrade_evaluator": o3["effective_evaluator_version"],
            "ordinary_upgrade_semantics": o3["effective_evaluator_semantics"],
            "all_three_inspectors_agree": True,
        }

        # =====================================================================
        # SCENARIO 3: Independently verify supported evaluator semantics (25, 49, 52, 53, 54 + all families)
        # & compare inspectors across stores created with each supported evaluator
        # =====================================================================
        rc_pre, pre = _run_cli(repo_root, py_flags, ["preflight"])
        _check(rc_pre == 0 and "supported_evaluator_versions" in pre, f"preflight failed: {pre}")
        sup_map = pre["supported_evaluator_versions"]
        _check(sup_map.get("25.0.0") == "domain_agnostic_id_v24", f"25.0.0 semantics mismatch: {sup_map.get('25.0.0')}")
        _check(sup_map.get("49.0.0") == "identity_precedent_v37", f"49.0.0 semantics mismatch: {sup_map.get('49.0.0')}")
        _check(sup_map.get("52.0.0") == "unicode_norm_dup_guard_v52", f"52.0.0 semantics mismatch: {sup_map.get('52.0.0')}")
        _check(sup_map.get("53.0.0") == "physical_bounds_v53", f"53.0.0 semantics mismatch: {sup_map.get('53.0.0')}")
        _check(sup_map.get("54.0.0") == "strict_unicode_control_v54", f"54.0.0 semantics mismatch: {sup_map.get('54.0.0')}")

        eval_matrix: Dict[str, Any] = {}
        tested_versions = ["17.0.0", "25.0.0", "34.0.0", "35.0.0", "36.0.0", "49.0.0", "52.0.0", "53.0.0", "54.0.0"]
        for ver in tested_versions:
            es = td / f"eval_store_{ver.replace('.', '_')}"
            rc_ev, ev_pub = _run_cli(
                repo_root, py_flags,
                ["publish", "--registry", str(reg1), "--dest", str(es), "--evaluator-version", ver, "--idempotency-key", f"ep1:ev_{ver}"],
            )
            _check(
                rc_ev == 0
                and ev_pub["effective_evaluator_version"] == ver
                and ev_pub["effective_evaluator_semantics"] == sup_map[ver],
                f"Evaluator {ver} publish failed: {ev_pub}",
            )
            ins = _run_all_inspectors(repo_root, py_flags, es)
            _check(
                ins["inspector_v58"]["rc"] == 0
                and ins["crash_inspector_v60"]["rc"] == 0
                and ins["raw_oracle_v62"]["rc"] == 0,
                f"Inspector disagreement on evaluator {ver}: {ins}",
            )
            rc_dr, dr = _run_cli(
                repo_root, py_flags,
                ["dry-run", "--dest", str(es), "--input", str(probe_p), "--expected-evaluator-version", ver],
            )
            _check(rc_dr == 0 and dr["registry"]["evaluator_version"] == ver and dr["registry"]["evaluator_semantics"] == sup_map[ver], f"dry-run {ver} failed: {dr}")
            decisions = {r["source_key"]: r["status"] for r in dr["results"]}
            if ver == "54.0.0":
                _check(decisions["pressure\u00a0kpa"] == "REJECT", f"54.0.0 must reject NBSP: {decisions}")
                _check(decisions["temp\tcelsius"] == "REJECT", f"54.0.0 must reject tab: {decisions}")
            elif ver == "52.0.0":
                _check(decisions["pressure\u00a0kpa"] == "MAPPED", f"52.0.0 NFKC must map NBSP: {decisions}")
            eval_matrix[ver] = {
                "semantics": sup_map[ver],
                "inspectors_all_ok": True,
                "probe_statuses": decisions,
            }

        out_scenarios["scenario_3_supported_evaluator_semantics_and_inspector_parity"] = {
            "ok": True,
            "tested_versions_count": len(tested_versions),
            "evaluator_matrix": eval_matrix,
        }

        # =====================================================================
        # SCENARIO 4: Stale reader racing attempted rollback (4a refused, 4b real pin-persisted)
        # =====================================================================
        store_race = td / "store_stale_reader_race"
        rc_r1, r1 = _run_cli(
            repo_root, py_flags,
            ["publish", "--registry", str(reg1), "--dest", str(store_race), "--evaluator-version", "54.0.0", "--idempotency-key", "ep1:r1"],
        )
        _check(rc_r1 == 0, f"S4 r1 failed: {r1}")
        rev_r = td / "review_race.json"
        _write_review(rev_r, orig_spec, r1["active_config_hash"], "TCK-V63-RACE-01")
        rc_r2, r2 = _run_cli(
            repo_root, py_flags,
            [
                "publish-reviewed-correction", "--dest", str(store_race), "--input", str(batch_p), "--review", str(rev_r),
                "--expected-prior-hash", r1["active_state_hash"], "--expected-prior-revision", "1",
                "--idempotency-key", "ep1:r2",
            ],
        )
        _check(rc_r2 == 0, f"S4 r2 failed: {r2}")
        rc_r3, r3 = _run_cli(
            repo_root, py_flags,
            [
                "publish", "--registry", str(reg2), "--dest", str(store_race), "--evaluator-version", "54.0.0",
                "--expected-prior-hash", r2["active_state_hash"], "--expected-prior-revision", "2",
                "--idempotency-key", "ep1:r3",
            ],
        )
        _check(rc_r3 == 0 and r3["revision"] == 3, f"S4 r3 failed: {r3}")

        # 4a: Stale reader pinned to rev 3 racing refused upgrade-evaluator rollback -> reader succeeds, writer refused, 0 bytes changed
        snap_r4a_before = _snapshot_tree_full(store_race)
        ready_r = td / "ready_4a_r.flag"
        ready_w = td / "ready_4a_w.flag"
        go_4a = td / "go_4a.flag"
        reader_code = (
            "import time\nfrom pathlib import Path\nfrom tck_v0.cli_onboard_v58 import main\n"
            f"Path({str(ready_r)!r}).write_text('1')\n"
            f"while not Path({str(go_4a)!r}).exists(): time.sleep(0.005)\n"
            f"raise SystemExit(main(['explain-active', '--dest', {str(store_race)!r}, '--expected-revision', '3', '--expected-commit-sha256', {r3['commit_sha256']!r}]))\n"
        )
        writer_ref_code = (
            "import time\nfrom pathlib import Path\nfrom tck_v0.cli_onboard_v58 import main\n"
            f"Path({str(ready_w)!r}).write_text('1')\n"
            f"while not Path({str(go_4a)!r}).exists(): time.sleep(0.005)\n"
            f"raise SystemExit(main(['rollback', '--dest', {str(store_race)!r}, '--expected-active-revision', '3', '--evaluator-policy', 'upgrade-evaluator']))\n"
        )
        pr = subprocess.Popen([sys.executable, *py_flags, "-c", reader_code], cwd=str(repo_root), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        pw = subprocess.Popen([sys.executable, *py_flags, "-c", writer_ref_code], cwd=str(repo_root), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        dl = time.time() + 15.0
        while not (ready_r.exists() and ready_w.exists()):
            _check(time.time() < dl, "4a barrier timeout")
            time.sleep(0.01)
        go_4a.write_text("GO", encoding="utf-8")
        pr_out, pr_err = pr.communicate(timeout=30)
        pw_out, pw_err = pw.communicate(timeout=30)
        snap_r4a_after = _snapshot_tree_full(store_race)
        _check(pr.returncode == 0 and pw.returncode == 2, f"4a unexpected rcs: reader={pr.returncode} writer={pw.returncode} {pw_err}")
        _check(snap_r4a_before == snap_r4a_after, "4a mutated store during refused rollback race!")

        # 4b: Stale reader pinned to rev 3 racing REAL pin-persisted rollback (rev 3 -> rev 4)
        ready_r2 = td / "ready_4b_r.flag"
        ready_w2 = td / "ready_4b_w.flag"
        go_4b = td / "go_4b.flag"
        reader2_code = (
            "import time\nfrom pathlib import Path\nfrom tck_v0.cli_onboard_v58 import main\n"
            f"Path({str(ready_r2)!r}).write_text('1')\n"
            f"while not Path({str(go_4b)!r}).exists(): time.sleep(0.005)\n"
            f"raise SystemExit(main(['explain-active', '--dest', {str(store_race)!r}, '--expected-revision', '3', '--expected-commit-sha256', {r3['commit_sha256']!r}]))\n"
        )
        writer_pin_code = (
            "import time\nfrom pathlib import Path\nfrom tck_v0.cli_onboard_v58 import main\n"
            f"Path({str(ready_w2)!r}).write_text('1')\n"
            f"while not Path({str(go_4b)!r}).exists(): time.sleep(0.005)\n"
            f"raise SystemExit(main(['rollback', '--dest', {str(store_race)!r}, '--expected-active-revision', '3', '--evaluator-policy', 'pin-persisted']))\n"
        )
        pr2 = subprocess.Popen([sys.executable, *py_flags, "-c", reader2_code], cwd=str(repo_root), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        pw2 = subprocess.Popen([sys.executable, *py_flags, "-c", writer_pin_code], cwd=str(repo_root), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        dl2 = time.time() + 15.0
        while not (ready_r2.exists() and ready_w2.exists()):
            _check(time.time() < dl2, "4b barrier timeout")
            time.sleep(0.01)
        go_4b.write_text("GO", encoding="utf-8")
        pr2_out, pr2_err = pr2.communicate(timeout=30)
        pw2_out, pw2_err = pw2.communicate(timeout=30)
        _check(pw2.returncode == 0, f"4b pin-persisted rollback writer failed: {pw2.returncode} {pw2_err}")
        _check(pr2.returncode in (0, 2, 4, 6), f"4b concurrent reader unexpected rc={pr2.returncode}: {pr2_err}")

        # Post-rollback stale reader pinned to rev 3 MUST fail closed cleanly
        rc_stale_post, stale_post = _run_cli(
            repo_root, py_flags,
            ["explain-active", "--dest", str(store_race), "--expected-revision", "3", "--expected-commit-sha256", r3["commit_sha256"]],
        )
        _check(rc_stale_post != 0 and stale_post.get("ok") is False, f"4b post-rollback stale reader unexpectedly succeeded: {stale_post}")

        # Fresh unpinned reopen sees coherent rev 4 with TCK-V63-RACE-01 restored
        rc_fresh, fresh4 = _run_cli(repo_root, py_flags, ["explain-active", "--dest", str(store_race)])
        _check(rc_fresh == 0 and fresh4["revision"] == 4 and fresh4["has_active_reviewed_correction"] is True, f"4b fresh reopen failed: {fresh4}")
        insp_race = _run_all_inspectors(repo_root, py_flags, store_race)
        _check(
            insp_race["inspector_v58"]["rc"] == 0
            and insp_race["crash_inspector_v60"]["rc"] == 0
            and insp_race["raw_oracle_v62"]["rc"] == 0,
            f"4b inspectors failed: {insp_race}",
        )

        out_scenarios["scenario_4_stale_reader_racing_rollback"] = {
            "ok": True,
            "race_4a_refused_rollback": {
                "reader_rc": pr.returncode,
                "writer_rc": pw.returncode,
                "zero_bytes_changed": snap_r4a_before == snap_r4a_after,
            },
            "race_4b_real_pin_persisted_rollback": {
                "concurrent_reader_rc": pr2.returncode,
                "writer_rc": pw2.returncode,
                "post_rollback_stale_reader_rc": rc_stale_post,
                "fresh_reopen_revision": fresh4["revision"],
                "fresh_reopen_has_correction": fresh4["has_active_reviewed_correction"],
            },
        }

    return {"semantic_ok": True, "scenarios": out_scenarios}


def main(argv: Optional[List[str]] = None) -> int:
    repo_root = Path(__file__).resolve().parent.parent
    normal = run_v63_mode(repo_root, ["-B", "-S"])
    opt = run_v63_mode(repo_root, ["-B", "-S", "-O"])
    clean_ok, bad = _check_clean_packaging(repo_root)
    semantic_ok = bool(normal["semantic_ok"] and opt["semantic_ok"])
    report = {
        "ok": semantic_ok and clean_ok,
        "verifier": "verify_v63_rollback_policy_and_evaluators",
        "platform": sys.platform,
        "python_version": sys.version.split()[0],
        "semantic_ok": semantic_ok,
        "clean_packaging_ok": clean_ok,
        "clean_packaging_violations": bad,
        "modes": {
            "normal_B_S": normal,
            "optimized_B_S_O": opt,
        },
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
