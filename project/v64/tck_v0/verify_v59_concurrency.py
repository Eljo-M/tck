"""TCK v59 Real-OS-Process Concurrency, Lost-ACK Duplicate & Independent Inspector Audit (100% stdlib).

Challenges the real v58 release and verifies the minimal production boundary fixes
under BOTH normal (`-B -S`) and optimized (`-B -S -O`) Python modes using only
temporary generated test stores and zero external serialization wrappers:

1. Concurrent different-header race:
   - Two independent OS processes start from the exact same reviewed base revision,
     synchronize at an explicit filesystem barrier between pre-validation and durable
     publication, and execute `cli_onboard_v58 publish-reviewed-correction` concurrently.
   - Verifies one coherent winner (`COMMITTED`, rev 2), one clean refusal
     (`STALE_VERSION_CONFLICT`, exit 4), zero irreversible side effects on refusal,
     and exact independent parent verification via `independent_store_inspector_v58`
     after both children exit and cold restart.
   - Also verifies hash-only `publish-reviewed-correction` (missing `--expected-prior-revision`)
     fails closed (exit 2, zero publication).
2. Concurrent identical-request + lost-ACK race:
   - Two independent OS processes send the exact same `idempotency_key` and reviewed
     correction from the same base revision across the explicit barrier, with one
     child injecting `TCK_V20_INJECT_FAULT=after_replace`.
   - Verifies single durable commit (rev 2), no lost event, stable `IDEMPOTENT_REPLAY`
     on cold retry, and independent parent verification.
3. Stale rollback refusal:
   - Hash-only rollback (missing revision/commit guard) refused (exit 2, zero mutation).
   - Stale `--expected-active-revision` and stale `--expected-active-commit-sha256`
     against a newer revision refused (exit 4, zero mutation).
   - Exact-revision rollback succeeds while preserving all immutable receipts.
4. Independent inspector tamper/orphan/chain negative controls:
   - Detects tampered `active_reviewed_correction` summary in `current_commit.json`.
   - Detects unreferenced/orphan `revisions/correction_rev_*.json` receipts.
   - Detects broken `prior_revision` chain links.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple


def _check(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(f"V59_VERIFICATION_FAILED: {msg}")


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _spec_sha256(spec_dict: Dict[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(spec_dict, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _snapshot_store(store_dir: Path) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for p in sorted(store_dir.rglob("*")):
        if p.is_file() and p.name != ".tck_v21.lock":
            out[p.relative_to(store_dir).as_posix()] = _sha256_file(p)
    return out


def _base_env(root: Path, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(root)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env.pop("TCK_V20_INJECT_FAULT", None)
    if extra:
        env.update(extra)
    return env


def _run_py(
    root: Path,
    py_flags: Sequence[str],
    args: Sequence[str],
    *,
    extra_env: Optional[Dict[str, str]] = None,
) -> Tuple[int, str, str]:
    proc = subprocess.run(
        [sys.executable, *py_flags, *args],
        cwd=str(root),
        env=_base_env(root, extra_env),
        capture_output=True,
        text=True,
        timeout=60,
    )
    return proc.returncode, proc.stdout, proc.stderr


def _write_barrier_child_script(path: Path) -> None:
    # Child performs proposal validation BEFORE the barrier, synchronizes with peer OS
    # process at the barrier, and then enters the real `cli_onboard_v58` durable publish
    # concurrently with zero external lock or serialization wrapper.
    path.write_text(
        """import sys, time
from pathlib import Path
from tck_v0.cli_onboard_v58 import _load_review_proposal_v58, main

child_id = sys.argv[1]
peer_id = sys.argv[2]
barrier_dir = Path(sys.argv[3])
store = sys.argv[4]
batch = sys.argv[5]
rev_path = sys.argv[6]
prior_hash = sys.argv[7]
prior_rev = sys.argv[8]
prior_commit_sha = sys.argv[9]
idem_key = sys.argv[10]

# Phase 1: pre-validation before the explicit barrier
_load_review_proposal_v58(Path(rev_path))

# Phase 2: explicit rendezvous barrier between validation and durable operation
(barrier_dir / f"ready_{child_id}").write_text(str(time.monotonic_ns()), encoding="utf-8")
deadline = time.monotonic() + 15.0
while time.monotonic() < deadline:
    if (barrier_dir / f"ready_{peer_id}").exists():
        break
    time.sleep(0.002)
else:
    raise RuntimeError(f"Barrier timeout waiting for peer {peer_id}")

# Phase 3: real concurrent durable CLI publication
rc = main([
    "publish-reviewed-correction",
    "--dest", store,
    "--input", batch,
    "--review", rev_path,
    "--expected-prior-hash", prior_hash,
    "--expected-prior-revision", prior_rev,
    "--expected-prior-commit-sha256", prior_commit_sha,
    "--idempotency-key", idem_key,
])
raise SystemExit(rc)
""",
        encoding="utf-8",
    )


def _run_mode_v59(root: Path, mode_label: str, py_flags: Sequence[str]) -> Dict[str, Any]:
    reg = root / "tck_v0" / "fixtures_v39" / "rev1_base_v39.json"
    with tempfile.TemporaryDirectory(prefix=f"tck_v59_{mode_label}_") as td_str:
        work = Path(td_str)
        child_script = work / "barrier_child.py"
        _write_barrier_child_script(child_script)

        nbsp_spec = {
            "source_key": "pressure\u00a0kpa",
            "value_type": "float",
            "unit": "kPa",
            "nullable": False,
            "schema_version": "v2",
            "sample_value_pattern": "101.3",
        }
        sibling_spec = {
            "source_key": "temp_celsius",
            "value_type": "float",
            "unit": "degC",
            "nullable": False,
            "schema_version": "v2",
            "sample_value_pattern": "24.5",
        }
        batch_path = work / "batch.json"
        batch_path.write_text(
            json.dumps({"batch_id": "v59_race_batch", "fields": [sibling_spec, nbsp_spec]}, indent=2, sort_keys=True),
            encoding="utf-8",
        )
        spec_sha = _spec_sha256(nbsp_spec)

        # =====================================================================
        # Scenario 1: Two OS processes, same base rev 1, DIFFERENT headers
        # =====================================================================
        store_diff = work / "store_diff_race"
        rc_b1, out_b1, err_b1 = _run_py(
            root, py_flags,
            [
                "-m", "tck_v0.cli_onboard_v58", "publish",
                "--registry", str(reg), "--dest", str(store_diff),
                "--evaluator-version", "54.0.0", "--idempotency-key", "ep1:v59_diff_base",
            ],
        )
        _check(rc_b1 == 0, f"diff base publish failed: {err_b1}")
        base1 = json.loads(out_b1)

        prop_a = {
            "policy_version": "58.0.0",
            "reviewer_id": "reviewer_alice",
            "audit_ticket": "TCK-5901A",
            "rationale": "Replace NBSP with canonical pressure_kpa",
            "target_index": 1,
            "original_source_key": "pressure\u00a0kpa",
            "original_spec_sha256": spec_sha,
            "corrected_source_key": "pressure_kpa",
            "expected_scope_config_hash": base1["active_config_hash"],
            "expected_evaluator_version": "54.0.0",
            "expected_evaluator_semantics": "strict_unicode_control_v54",
        }
        prop_b = dict(
            prop_a,
            reviewer_id="reviewer_bob",
            audit_ticket="TCK-5901B",
            rationale="Replace NBSP with alternate pressure_kpa_sensor",
            corrected_source_key="pressure_kpa_sensor",
        )
        pa_path = work / "prop_a.json"
        pb_path = work / "prop_b.json"
        pa_path.write_text(json.dumps(prop_a, indent=2, sort_keys=True), encoding="utf-8")
        pb_path.write_text(json.dumps(prop_b, indent=2, sort_keys=True), encoding="utf-8")

        # 1a. Verify hash-only publish-reviewed-correction (omitting --expected-prior-revision) is now refused
        snap_before_hash_only = _snapshot_store(store_diff)
        rc_ho, _, err_ho = _run_py(
            root, py_flags,
            [
                "-m", "tck_v0.cli_onboard_v58", "publish-reviewed-correction",
                "--dest", str(store_diff), "--input", str(batch_path), "--review", str(pa_path),
                "--expected-prior-hash", base1["active_state_hash"],
                "--idempotency-key", "ep1:v59_hash_only_refuse",
            ],
        )
        _check(rc_ho == 2, f"Expected exit 2 for missing --expected-prior-revision, got {rc_ho}: {err_ho}")
        _check(_snapshot_store(store_diff) == snap_before_hash_only, "Hash-only refusal mutated store")

        # 1b. Concurrent barrier race between Child A and Child B
        bdir1 = work / "barrier_diff"
        bdir1.mkdir()
        env1 = _base_env(root)
        proc_a = subprocess.Popen(
            [
                sys.executable, *py_flags, str(child_script),
                "A", "B", str(bdir1), str(store_diff), str(batch_path), str(pa_path),
                base1["active_state_hash"], str(base1["revision"]), base1["commit_sha256"], "ep1:v59_race_A",
            ],
            cwd=str(root), env=env1, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        proc_b = subprocess.Popen(
            [
                sys.executable, *py_flags, str(child_script),
                "B", "A", str(bdir1), str(store_diff), str(batch_path), str(pb_path),
                base1["active_state_hash"], str(base1["revision"]), base1["commit_sha256"], "ep1:v59_race_B",
            ],
            cwd=str(root), env=env1, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        out_a, err_a = proc_a.communicate(timeout=30)
        out_b, err_b = proc_b.communicate(timeout=30)

        outcomes_1 = [
            ("A", proc_a.returncode, out_a, err_a),
            ("B", proc_b.returncode, out_b, err_b),
        ]
        winners_1 = [x for x in outcomes_1 if x[1] == 0]
        losers_1 = [x for x in outcomes_1 if x[1] != 0]
        _check(len(winners_1) == 1 and len(losers_1) == 1, f"Expected 1 winner & 1 loser, got {[(x[0], x[1]) for x in outcomes_1]}")
        win_id, _, win_out, _ = winners_1[0]
        lose_id, lose_rc, _, lose_err = losers_1[0]
        win_json = json.loads(win_out)
        lose_json = json.loads(lose_err)
        _check(win_json["commit_outcome"] == "COMMITTED" and win_json["revision"] == 2, f"Unexpected winner: {win_json}")
        _check(lose_rc == 4 and lose_json["error_code"] == "STALE_VERSION_CONFLICT", f"Unexpected loser: {lose_rc} {lose_json}")
        _check(lose_json["commit_outcome"] == "DEFINITELY_UNCOMMITTED", "Loser was not DEFINITELY_UNCOMMITTED")

        # Independent parent cold-restart inspection
        rc_ind1, out_ind1, err_ind1 = _run_py(
            root, py_flags, ["-m", "tck_v0.independent_store_inspector_v58", "--dest", str(store_diff)]
        )
        _check(rc_ind1 == 0, f"Independent inspector failed after diff race: {err_ind1}")
        ind1 = json.loads(out_ind1)
        _check(ind1["ok"] is True and ind1["mapper_modules_loaded"] == [], f"Inspector errors: {ind1}")
        _check(ind1["revision"] == 2 and ind1["commit_sha256"] == win_json["commit_sha256"], "Inspector rev/sha mismatch")
        _check(len(ind1["revisions_inventory"]["correction_receipts"]) == 1, "Expected exactly 1 correction receipt on disk")
        _check(ind1["orphan_correction_receipts"] == [], f"Orphan receipts found: {ind1['orphan_correction_receipts']}")
        _check(ind1["active_reviewed_correction"]["valid"] is True, "Active correction invalid")
        _check(
            ind1["active_reviewed_correction"]["provenance"]["audit_ticket"]
            == win_json["active_reviewed_correction"]["audit_ticket"],
            "Winner audit_ticket disagrees with independent inspector",
        )

        # =====================================================================
        # Scenario 2: Two OS processes, IDENTICAL request + ONE lost ACK
        # =====================================================================
        store_dup = work / "store_dup_lost_ack"
        rc_b2, out_b2, err_b2 = _run_py(
            root, py_flags,
            [
                "-m", "tck_v0.cli_onboard_v58", "publish",
                "--registry", str(reg), "--dest", str(store_dup),
                "--evaluator-version", "54.0.0", "--idempotency-key", "ep1:v59_dup_base",
            ],
        )
        _check(rc_b2 == 0, f"dup base publish failed: {err_b2}")
        base2 = json.loads(out_b2)
        prop_dup = dict(prop_a, expected_scope_config_hash=base2["active_config_hash"])
        pdup_path = work / "prop_dup.json"
        pdup_path.write_text(json.dumps(prop_dup, indent=2, sort_keys=True), encoding="utf-8")

        bdir2 = work / "barrier_dup"
        bdir2.mkdir()
        # Both OS processes race freely from the barrier with `after_replace` armed:
        # whichever process wins the OS lock commits atomically then suffers the lost ACK (exit 5),
        # while the second process observes the committed record and returns IDEMPOTENT_REPLAY (exit 0).
        env_faulted = _base_env(root, {"TCK_V20_INJECT_FAULT": "after_replace"})
        proc_d1 = subprocess.Popen(
            [
                sys.executable, *py_flags, str(child_script),
                "D1", "D2", str(bdir2), str(store_dup), str(batch_path), str(pdup_path),
                base2["active_state_hash"], str(base2["revision"]), base2["commit_sha256"], "ep1:v59_dup_key",
            ],
            cwd=str(root), env=env_faulted, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        proc_d2 = subprocess.Popen(
            [
                sys.executable, *py_flags, str(child_script),
                "D2", "D1", str(bdir2), str(store_dup), str(batch_path), str(pdup_path),
                base2["active_state_hash"], str(base2["revision"]), base2["commit_sha256"], "ep1:v59_dup_key",
            ],
            cwd=str(root), env=env_faulted, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        out_d1, err_d1 = proc_d1.communicate(timeout=30)
        out_d2, err_d2 = proc_d2.communicate(timeout=30)

        dup_outcomes = [
            ("D1", proc_d1.returncode, out_d1, err_d1),
            ("D2", proc_d2.returncode, out_d2, err_d2),
        ]
        lost_ack_children = [x for x in dup_outcomes if x[1] == 5]
        replayed_children = [x for x in dup_outcomes if x[1] == 0]
        _check(
            len(lost_ack_children) == 1 and len(replayed_children) == 1,
            f"Expected 1 lost-ACK winner (exit 5) & 1 IDEMPOTENT_REPLAY peer (exit 0), got {[(x[0], x[1]) for x in dup_outcomes]}",
        )
        lost_id, _, _, lost_err = lost_ack_children[0]
        rep_id, _, rep_out, _ = replayed_children[0]
        lost_err_json = json.loads(lost_err)
        _check(lost_err_json["error_code"] == "INJECTED_FAULT", f"Unexpected lost-ACK error: {lost_err_json}")
        d2_json = json.loads(rep_out)
        _check(
            d2_json["commit_outcome"] == "IDEMPOTENT_REPLAY" and d2_json["revision"] == 2,
            f"Expected IDEMPOTENT_REPLAY rev 2 from {rep_id}, got {d2_json}",
        )
        dup_winner = f"{lost_id}_committed_with_lost_ack_then_{rep_id}_replayed"

        # Cold retry after both children exit -> MUST return stable IDEMPOTENT_REPLAY with identical commit_id/sha
        snap_before_retry = _snapshot_store(store_dup)
        rc_ret, out_ret, err_ret = _run_py(
            root, py_flags,
            [
                "-m", "tck_v0.cli_onboard_v58", "publish-reviewed-correction",
                "--dest", str(store_dup), "--input", str(batch_path), "--review", str(pdup_path),
                "--expected-prior-hash", base2["active_state_hash"],
                "--expected-prior-revision", str(base2["revision"]),
                "--expected-prior-commit-sha256", base2["commit_sha256"],
                "--idempotency-key", "ep1:v59_dup_key",
            ],
        )
        _check(rc_ret == 0, f"Cold retry failed: {err_ret}")
        ret_json = json.loads(out_ret)
        _check(ret_json["commit_outcome"] == "IDEMPOTENT_REPLAY", f"Expected IDEMPOTENT_REPLAY, got {ret_json}")
        _check(ret_json["commit_id"] == d2_json["commit_id"] and ret_json["commit_sha256"] == d2_json["commit_sha256"], "Retry commit mismatch")
        _check(_snapshot_store(store_dup) == snap_before_retry, "Cold retry mutated store")

        # Independent parent cold-restart inspection on dup store
        rc_ind2, out_ind2, err_ind2 = _run_py(
            root, py_flags, ["-m", "tck_v0.independent_store_inspector_v58", "--dest", str(store_dup)]
        )
        _check(rc_ind2 == 0, f"Independent inspector failed on dup store: {err_ind2}")
        ind2 = json.loads(out_ind2)
        _check(ind2["ok"] is True and ind2["mapper_modules_loaded"] == [], f"Dup inspector errors: {ind2}")
        _check(ind2["revision"] == 2 and ind2["commit_sha256"] == d2_json["commit_sha256"], "Dup inspector rev/sha mismatch")
        _check(len(ind2["revisions_inventory"]["correction_receipts"]) == 1, "Expected 1 correction receipt in dup store")
        _check(ind2["orphan_correction_receipts"] == [], "Orphan receipts in dup store")

        # =====================================================================
        # Scenario 3: Stale rollback cannot overwrite a newer revision
        # =====================================================================
        # Advance store_dup from rev 2 -> rev 3 with a second valid correction
        prop_rev3 = dict(prop_b, expected_scope_config_hash=base2["active_config_hash"], audit_ticket="TCK-5903")
        p3_path = work / "prop_rev3.json"
        p3_path.write_text(json.dumps(prop_rev3, indent=2, sort_keys=True), encoding="utf-8")
        rc_r3, out_r3, err_r3 = _run_py(
            root, py_flags,
            [
                "-m", "tck_v0.cli_onboard_v58", "publish-reviewed-correction",
                "--dest", str(store_dup), "--input", str(batch_path), "--review", str(p3_path),
                "--expected-prior-hash", d2_json["active_state_hash"],
                "--expected-prior-revision", "2",
                "--expected-prior-commit-sha256", d2_json["commit_sha256"],
                "--idempotency-key", "ep1:v59_rev3_next",
            ],
        )
        _check(rc_r3 == 0, f"rev 3 publish failed: {err_r3}")
        rev3 = json.loads(out_r3)
        snap_at_rev3 = _snapshot_store(store_dup)

        # 3a. Hash-only rollback -> refused (exit 2, zero mutation)
        rc_rb_ho, _, err_rb_ho = _run_py(
            root, py_flags,
            [
                "-m", "tck_v0.cli_onboard_v58", "rollback",
                "--dest", str(store_dup),
                "--expected-active-hash", rev3["active_state_hash"],
                "--evaluator-policy", "pin-persisted",
            ],
        )
        _check(rc_rb_ho == 2, f"Expected exit 2 for hash-only rollback, got {rc_rb_ho}: {err_rb_ho}")
        _check(_snapshot_store(store_dup) == snap_at_rev3, "Hash-only rollback mutated store")

        # 3b. Stale revision rollback (expects rev 2 while head is rev 3) -> refused (exit 4, zero mutation)
        rc_rb_sr, _, err_rb_sr = _run_py(
            root, py_flags,
            [
                "-m", "tck_v0.cli_onboard_v58", "rollback",
                "--dest", str(store_dup),
                "--expected-active-hash", rev3["active_state_hash"],
                "--expected-active-revision", "2",
                "--evaluator-policy", "pin-persisted",
            ],
        )
        _check(rc_rb_sr == 4 and json.loads(err_rb_sr)["error_code"] == "STALE_VERSION_CONFLICT", f"Stale rev rollback not refused: {rc_rb_sr} {err_rb_sr}")
        _check(_snapshot_store(store_dup) == snap_at_rev3, "Stale rev rollback mutated store")

        # 3c. Stale commit-SHA rollback (expects rev 2 sha while head is rev 3) -> refused (exit 4, zero mutation)
        rc_rb_sc, _, err_rb_sc = _run_py(
            root, py_flags,
            [
                "-m", "tck_v0.cli_onboard_v58", "rollback",
                "--dest", str(store_dup),
                "--expected-active-commit-sha256", d2_json["commit_sha256"],
                "--evaluator-policy", "pin-persisted",
            ],
        )
        _check(rc_rb_sc == 4 and json.loads(err_rb_sc)["error_code"] == "STALE_VERSION_CONFLICT", f"Stale sha rollback not refused: {rc_rb_sc} {err_rb_sc}")
        _check(_snapshot_store(store_dup) == snap_at_rev3, "Stale sha rollback mutated store")

        # 3d. Valid rollback with exact rev 3 + sha -> succeeds (rev 4 restoring rev 2), receipts intact
        rc_rb_ok, out_rb_ok, err_rb_ok = _run_py(
            root, py_flags,
            [
                "-m", "tck_v0.cli_onboard_v58", "rollback",
                "--dest", str(store_dup),
                "--expected-active-hash", rev3["active_state_hash"],
                "--expected-active-revision", "3",
                "--expected-active-commit-sha256", rev3["commit_sha256"],
                "--evaluator-policy", "pin-persisted",
            ],
        )
        _check(rc_rb_ok == 0, f"Exact rollback failed: {err_rb_ok}")
        rb_ok = json.loads(out_rb_ok)
        _check(rb_ok["revision"] == 4 and rb_ok["restored_revision"] == 2, f"Unexpected rollback result: {rb_ok}")

        rc_ind_rb, out_ind_rb, err_ind_rb = _run_py(
            root, py_flags, ["-m", "tck_v0.independent_store_inspector_v58", "--dest", str(store_dup)]
        )
        _check(rc_ind_rb == 0, f"Independent inspector failed after rollback: {err_ind_rb}")
        ind_rb = json.loads(out_ind_rb)
        _check(ind_rb["ok"] is True and ind_rb["orphan_correction_receipts"] == [], f"Rollback inspector errors: {ind_rb}")

        # =====================================================================
        # Scenario 4: Hardened independent_store_inspector_v58 negative controls
        # =====================================================================
        # 4a. Tampered active_reviewed_correction summary in current_commit.json
        cpath = store_diff / "current_commit.json"
        orig_commit_bytes = cpath.read_bytes()
        tampered = json.loads(orig_commit_bytes.decode("utf-8"))
        tampered["active_reviewed_correction"]["after_target"] = "FAKE_TAMPERED_TARGET"
        cpath.write_text(json.dumps(tampered, indent=2, sort_keys=True), encoding="utf-8")
        rc_t1, out_t1, _ = _run_py(
            root, py_flags, ["-m", "tck_v0.independent_store_inspector_v58", "--dest", str(store_diff)]
        )
        t1_json = json.loads(out_t1)
        _check(rc_t1 == 1 and t1_json["ok"] is False, "Inspector missed tampered summary")
        _check(any("summary mismatch" in e for e in t1_json["errors"]), f"Missing summary mismatch error: {t1_json['errors']}")

        # Restore commit and test 4b: orphan unreferenced correction receipt
        cpath.write_bytes(orig_commit_bytes)
        orphan_path = store_diff / "revisions" / "correction_rev_0099_deadbeef0000.json"
        orphan_path.write_text('{"orphan": true}\n', encoding="utf-8")
        rc_t2, out_t2, _ = _run_py(
            root, py_flags, ["-m", "tck_v0.independent_store_inspector_v58", "--dest", str(store_diff)]
        )
        t2_json = json.loads(out_t2)
        _check(rc_t2 == 1 and t2_json["ok"] is False, "Inspector missed orphan receipt")
        _check(
            "revisions/correction_rev_0099_deadbeef0000.json" in t2_json["orphan_correction_receipts"],
            f"Orphan not listed: {t2_json}",
        )

        # Test 4c: broken prior_revision chain link
        broken = json.loads(orig_commit_bytes.decode("utf-8"))
        broken["prior_revision"] = 999
        cpath.write_text(json.dumps(broken, indent=2, sort_keys=True), encoding="utf-8")
        rc_t3, out_t3, _ = _run_py(
            root, py_flags, ["-m", "tck_v0.independent_store_inspector_v58", "--dest", str(store_diff)]
        )
        t3_json = json.loads(out_t3)
        _check(rc_t3 == 1 and t3_json["ok"] is False, "Inspector missed broken prior_revision chain")
        _check(any("prior_revision disagrees" in e for e in t3_json["errors"]), f"Missing chain error: {t3_json['errors']}")

        return {
            "mode": mode_label,
            "python_flags": list(py_flags),
            "ok": True,
            "scenario_1_diff_header_race": {
                "hash_only_refusal_exit_code": rc_ho,
                "winner_child": win_id,
                "winner_revision": win_json["revision"],
                "winner_ticket": win_json["active_reviewed_correction"]["audit_ticket"],
                "loser_child": lose_id,
                "loser_exit_code": lose_rc,
                "loser_error_code": lose_json["error_code"],
                "independent_inspector_ok": ind1["ok"],
                "inspector_mapper_modules_loaded": ind1["mapper_modules_loaded"],
                "correction_receipt_count": len(ind1["revisions_inventory"]["correction_receipts"]),
                "orphan_receipt_count": len(ind1["orphan_correction_receipts"]),
            },
            "scenario_2_identical_request_lost_ack_race": {
                "observed_schedule": dup_winner,
                "lost_ack_winner_child": lost_id,
                "lost_ack_winner_exit_code": 5,
                "replayed_peer_child": rep_id,
                "replayed_peer_exit_code": 0,
                "replayed_peer_outcome": d2_json["commit_outcome"],
                "cold_retry_outcome": ret_json["commit_outcome"],
                "cold_retry_revision": ret_json["revision"],
                "commit_id_stable": ret_json["commit_id"] == d2_json["commit_id"],
                "independent_inspector_ok": ind2["ok"],
                "inspector_mapper_modules_loaded": ind2["mapper_modules_loaded"],
                "correction_receipt_count": len(ind2["revisions_inventory"]["correction_receipts"]),
            },
            "scenario_3_stale_rollback_refusal": {
                "hash_only_rollback_exit_code": rc_rb_ho,
                "stale_revision_rollback_exit_code": rc_rb_sr,
                "stale_commit_sha_rollback_exit_code": rc_rb_sc,
                "exact_rollback_revision": rb_ok["revision"],
                "exact_rollback_restored_revision": rb_ok["restored_revision"],
                "independent_inspector_ok_after_rollback": ind_rb["ok"],
            },
            "scenario_4_inspector_negative_controls": {
                "tampered_summary_detected": rc_t1 == 1 and t1_json["ok"] is False,
                "orphan_receipt_detected": rc_t2 == 1 and t2_json["ok"] is False,
                "broken_prior_chain_detected": rc_t3 == 1 and t3_json["ok"] is False,
            },
        }


def run_v59_concurrency_audit(root: Path) -> Dict[str, Any]:
    normal = _run_mode_v59(root, "normal_B_S", ["-B", "-S"])
    opt = _run_mode_v59(root, "optimized_B_S_O", ["-B", "-S", "-O"])
    cache_files = [
        p.relative_to(root).as_posix()
        for p in root.rglob("*")
        if p.name in ("__pycache__", ".pytest_cache") or p.suffix in (".pyc", ".pyo")
    ]
    return {
        "audit_version": "tck_v59_concurrency_and_inspector_audit",
        "ok": normal["ok"] and opt["ok"] and len(cache_files) == 0,
        "platform": sys.platform,
        "python_version": sys.version.split()[0],
        "cache_or_bytecode_files_found": cache_files,
        "modes": {
            "normal_B_S": normal,
            "optimized_B_S_O": opt,
        },
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="tck-verify-v59")
    p.add_argument("--root", default=".", help="Path to extracted TCK source root.")
    args = p.parse_args(argv)
    report = run_v59_concurrency_audit(Path(args.root).resolve())
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
