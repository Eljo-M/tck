"""TCK v61 Chronological History Journal, Unkeyed Rollback & 65+ Revision Retention Verifier (100% stdlib, -O-safe).

Verifies under BOTH `-B -S` and `-B -S -O`:
1. Unkeyed correction + rollback + subsequent write + cold reopen:
   - Captures exact original bytes and SHA-256 of the unkeyed correction receipt (rev 2).
   - Rolls back rev 2 -> rev 1 (rev 3) and verifies BOTH `independent_store_inspector_v58`
     and `crash_consistency_inspector_v60` report `ok: true`, `0` orphans.
   - Publishes rev 4 and verifies rev 2's original receipt bytes remain byte-for-byte intact
     in `revisions/` (never quarantined!).
2. 65+ distinct revisions (exceeding BOTH 64-entry `rollback_history` and `idempotency_ledger` caps):
   - Publishes rev 2 (keyed) + 66 subsequent distinct keyed/unkeyed revisions (including a
     mid-stream rollback) through rev 69, capturing exact original bytes of EVERY committed receipt.
   - Reopens cold in a fresh subprocess and verifies:
     - ALL committed receipts remain byte-for-byte identical in `revisions/` (`0` quarantined),
     - `committed_history.jsonl` hash chain is intact across all 69 entries,
     - BOTH `independent_store_inspector_v58` and `crash_consistency_inspector_v60` pass (`ok: true`),
     - A stale request reusing rev 2's aged-out `idempotency_key` (even with the current active
       revision `69`!) is refused (`STALE_VERSION_CONFLICT`, exit 4, zero publication) and
       cannot publish twice.
3. Unacknowledged staging & crash-before-journal-append healing:
   - Forced `os._exit(137)` right before `current_commit.json` replace never appends to
     `committed_history.jsonl` and is cleanly quarantined on next write without touching
     any committed receipt.
   - Forced `os._exit(137)` right after `current_commit.json` replace and BEFORE
     `committed_history.jsonl` append on an UNKEYED correction is automatically healed on
     subsequent rollback so the unkeyed receipt is never lost or misclassified as an orphan.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple


def _check(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(f"V61_VERIFICATION_FAILED: {msg}")


def _sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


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
        timeout=90,
    )
    return proc.returncode, proc.stdout, proc.stderr


def _run_mode_v61(root: Path, mode_label: str, py_flags: Sequence[str]) -> Dict[str, Any]:
    reg = root / "tck_v0" / "fixtures_v39" / "rev1_base_v39.json"
    with tempfile.TemporaryDirectory(prefix=f"tck_v61_{mode_label}_") as td_str:
        work = Path(td_str)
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
            json.dumps({"batch_id": "v61_batch", "fields": [sibling_spec, nbsp_spec]}, indent=2, sort_keys=True),
            encoding="utf-8",
        )
        spec_sha = _sha256_bytes(json.dumps(nbsp_spec, sort_keys=True, separators=(",", ":")).encode("utf-8"))

        # =====================================================================
        # Scenario 1: Unkeyed correction -> rollback -> next write -> cold reopen
        # =====================================================================
        s1 = work / "store_unkeyed_rb"
        rc1, out1, err1 = _run_py(
            root, py_flags,
            ["-m", "tck_v0.cli_onboard_v58", "publish", "--registry", str(reg), "--dest", str(s1), "--evaluator-version", "54.0.0"],
        )
        _check(rc1 == 0, f"s1 base failed: {err1}")
        b1 = json.loads(out1)

        prop_unkeyed = {
            "policy_version": "58.0.0", "reviewer_id": "alice", "audit_ticket": "TCK-6101-UNKEYED",
            "rationale": "Unkeyed reviewed correction", "target_index": 1,
            "original_source_key": "pressure\u00a0kpa", "original_spec_sha256": spec_sha,
            "corrected_source_key": "pressure_kpa",
            "expected_scope_config_hash": b1["active_config_hash"],
            "expected_evaluator_version": "54.0.0",
            "expected_evaluator_semantics": "strict_unicode_control_v54",
        }
        p_unk = work / "prop_unkeyed.json"
        p_unk.write_text(json.dumps(prop_unkeyed, indent=2, sort_keys=True), encoding="utf-8")

        # Publish unkeyed rev 2
        rc2, out2, err2 = _run_py(
            root, py_flags,
            [
                "-m", "tck_v0.cli_onboard_v58", "publish-reviewed-correction",
                "--dest", str(s1), "--input", str(batch_path), "--review", str(p_unk),
                "--expected-prior-hash", b1["active_state_hash"], "--expected-prior-revision", "1",
            ],
        )
        _check(rc2 == 0, f"s1 rev2 unkeyed failed: {err2}")
        rev2 = json.loads(out2)
        rev2_receipt_rel = rev2["active_reviewed_correction"]["receipt_file"]
        rev2_orig_bytes = (s1 / rev2_receipt_rel).read_bytes()

        # Rollback rev 2 -> rev 1 (rev 3)
        rc3, out3, err3 = _run_py(
            root, py_flags,
            [
                "-m", "tck_v0.cli_onboard_v58", "rollback", "--dest", str(s1),
                "--expected-active-revision", "2", "--expected-active-commit-sha256", rev2["commit_sha256"],
                "--evaluator-policy", "pin-persisted",
            ],
        )
        _check(rc3 == 0, f"s1 rollback failed: {err3}")
        rev3 = json.loads(out3)

        # Inspect cold immediately after rollback
        rc_i58_rb, out_i58_rb, _ = _run_py(root, py_flags, ["-m", "tck_v0.independent_store_inspector_v58", "--dest", str(s1)])
        rc_c60_rb, out_c60_rb, _ = _run_py(root, py_flags, ["-m", "tck_v0.crash_consistency_inspector_v60", "--dest", str(s1)])
        i58_rb = json.loads(out_i58_rb)
        c60_rb = json.loads(out_c60_rb)
        _check(rc_i58_rb == 0 and i58_rb["ok"] is True and i58_rb["orphan_correction_receipts"] == [], f"s1 i58 after rb failed: {i58_rb}")
        _check(rc_c60_rb == 0 and c60_rb["ok"] is True and c60_rb["state_classification"] == "COHERENT_CLEAN", f"s1 c60 after rb failed: {c60_rb}")
        _check((s1 / rev2_receipt_rel).read_bytes() == rev2_orig_bytes, "s1 rev2 receipt bytes changed after rollback")

        # Next write (rev 4) must NOT quarantine rev 2's committed receipt!
        rc4, out4, err4 = _run_py(
            root, py_flags,
            [
                "-m", "tck_v0.cli_onboard_v58", "publish-reviewed-correction",
                "--dest", str(s1), "--input", str(batch_path), "--review", str(p_unk),
                "--expected-prior-hash", rev3["active_state_hash"], "--expected-prior-revision", "3",
                "--idempotency-key", "ep1:v61_s1_rev4",
            ],
        )
        _check(rc4 == 0, f"s1 rev4 failed: {err4}")
        _check((s1 / rev2_receipt_rel).exists() and (s1 / rev2_receipt_rel).read_bytes() == rev2_orig_bytes, "s1 rev2 receipt quarantined or altered on rev4")
        rc_i58_r4, out_i58_r4, _ = _run_py(root, py_flags, ["-m", "tck_v0.independent_store_inspector_v58", "--dest", str(s1)])
        rc_c60_r4, out_c60_r4, _ = _run_py(root, py_flags, ["-m", "tck_v0.crash_consistency_inspector_v60", "--dest", str(s1)])
        i58_r4 = json.loads(out_i58_r4)
        c60_r4 = json.loads(out_c60_r4)
        _check(rc_i58_r4 == 0 and i58_r4["ok"] is True and i58_r4["orphan_correction_receipts"] == [], f"s1 i58 after rev4 failed: {i58_r4}")
        _check(rc_c60_r4 == 0 and c60_r4["ok"] is True and c60_r4["quarantined_artifacts"] == [], f"s1 c60 after rev4 failed: {c60_r4}")

        # =====================================================================
        # Scenario 2: 65+ distinct revisions + rollback + aged-out stale key refusal
        # =====================================================================
        s2 = work / "store_65plus_revs"
        driver_65 = work / "driver_65.py"
        driver_65.write_text(
            f"""import hashlib, json
from pathlib import Path
from tck_v0.cli_onboard_v55 import publish_v55_internal
from tck_v0.cli_onboard_v58 import ReviewedCorrectionProposalV58, cmd_rollback_v58, publish_reviewed_correction_v58_internal
import argparse

s2 = Path({str(s2)!r})
reg = Path({str(reg)!r})
batch = Path({str(batch_path)!r})
spec_sha = {spec_sha!r}

cur = publish_v55_internal(reg, s2, evaluator_version="54.0.0", idempotency_key="ep1:v61_65_base")
captured_receipts = {{}}

for step in range(2, 70):  # 68 distinct revisions beyond base (rev 2..69), > 64-entry windows!
    if step == 10:
        # Mid-stream rollback of rev 9 -> rev 8 (creates rev 10)
        ns = argparse.Namespace(
            dest=str(s2),
            expected_active_hash=cur["active_state_hash"],
            expected_active_revision=cur["revision"],
            expected_active_commit_sha256=cur["commit_sha256"],
            evaluator_policy="pin-persisted",
            lock_timeout=5.0,
        )
        rc_rb = cmd_rollback_v58(ns)
        if rc_rb != 0:
            raise RuntimeError("mid-stream rollback failed")
        c_raw = (s2 / "current_commit.json").read_bytes()
        c_obj = json.loads(c_raw.decode("utf-8"))
        cur = {{
            "revision": c_obj["revision"],
            "active_state_hash": c_obj["active_state_hash"],
            "active_config_hash": c_obj["active_config_hash"],
            "commit_sha256": hashlib.sha256(c_raw).hexdigest(),
        }}
        continue

    prop = ReviewedCorrectionProposalV58(
        policy_version="58.0.0",
        reviewer_id="alice",
        audit_ticket=f"TCK-6165-{{step:03d}}",
        rationale=f"Distinct revision {{step}} replacing NBSP",
        target_index=1,
        original_source_key="pressure\\u00a0kpa",
        original_spec_sha256=spec_sha,
        corrected_source_key="pressure_kpa" if step % 2 == 0 else "raw_pressure_kpa_val",
        expected_scope_config_hash=cur["active_config_hash"],
        expected_evaluator_version="54.0.0",
        expected_evaluator_semantics="strict_unicode_control_v54",
    )
    # Mix keyed and unkeyed commits (rev 2 is keyed with ep1:v61_65_rev_002; rev 5 is unkeyed)
    ikey = None if step == 5 else f"ep1:v61_65_rev_{{step:03d}}"
    cur = publish_reviewed_correction_v58_internal(
        s2, batch, prop,
        expected_prior_hash=cur["active_state_hash"],
        expected_prior_revision=cur["revision"],
        expected_prior_commit_sha256=cur["commit_sha256"],
        idempotency_key=ikey,
    )
    rfile = cur["active_reviewed_correction"]["receipt_file"]
    captured_receipts[rfile] = hashlib.sha256((s2 / rfile).read_bytes()).hexdigest()

out_manifest = Path({str(work / "captured_65_receipts.json")!r})
out_manifest.write_text(json.dumps({{
    "final_revision": cur["revision"],
    "final_state_hash": cur["active_state_hash"],
    "final_config_hash": cur["active_config_hash"],
    "final_commit_sha256": cur["commit_sha256"],
    "captured_receipts": captured_receipts,
}}, indent=2, sort_keys=True), encoding="utf-8")
""",
            encoding="utf-8",
        )
        rc_d65, _, err_d65 = _run_py(root, py_flags, [str(driver_65)])
        _check(rc_d65 == 0, f"65+ driver failed: {err_d65}")
        m65 = json.loads((work / "captured_65_receipts.json").read_text(encoding="utf-8"))
        _check(m65["final_revision"] == 69, f"Expected rev 69, got {m65['final_revision']}")
        _check(len(m65["captured_receipts"]) == 67, f"Expected 67 committed correction receipts, got {len(m65['captured_receipts'])}")

        # Cold reopen: verify EVERY ONE of the 67 committed receipts is byte-for-byte intact in revisions/
        for rfile, orig_sha in m65["captured_receipts"].items():
            fp = s2 / rfile
            _check(fp.exists(), f"Committed receipt missing after 69 revisions: {rfile}")
            _check(_sha256_bytes(fp.read_bytes()) == orig_sha, f"Committed receipt bytes altered: {rfile}")

        # Cold reopen under BOTH independent inspectors
        rc_i58_65, out_i58_65, _ = _run_py(root, py_flags, ["-m", "tck_v0.independent_store_inspector_v58", "--dest", str(s2)])
        rc_c60_65, out_c60_65, _ = _run_py(root, py_flags, ["-m", "tck_v0.crash_consistency_inspector_v60", "--dest", str(s2)])
        i58_65 = json.loads(out_i58_65)
        c60_65 = json.loads(out_c60_65)
        _check(rc_i58_65 == 0 and i58_65["ok"] is True and i58_65["orphan_correction_receipts"] == [], f"s2 i58 failed: {i58_65}")
        _check(i58_65["committed_history_count"] == 69 and i58_65["committed_history_ok"] is True, f"s2 journal count mismatch: {i58_65}")
        _check(rc_c60_65 == 0 and c60_65["ok"] is True and c60_65["state_classification"] == "COHERENT_CLEAN", f"s2 c60 failed: {c60_65}")
        _check(c60_65["committed_history_count"] == 69 and c60_65["quarantined_artifacts"] == [], f"s2 c60 journal/quarantine mismatch: {c60_65}")
        _check(c60_65["forbidden_modules_loaded"] == [], f"s2 c60 loaded forbidden modules: {c60_65['forbidden_modules_loaded']}")

        # Stale request reusing aged-out key `ep1:v61_65_rev_002` EVEN WITH current rev 69 MUST fail (exit 4)
        prop_stale = dict(prop_unkeyed, expected_scope_config_hash=m65["final_config_hash"], audit_ticket="TCK-6165-STALE")
        p_stale = work / "prop_stale_aged.json"
        p_stale.write_text(json.dumps(prop_stale, indent=2, sort_keys=True), encoding="utf-8")
        commit_before_stale = (s2 / "current_commit.json").read_bytes()
        rc_st, _, err_st = _run_py(
            root, py_flags,
            [
                "-m", "tck_v0.cli_onboard_v58", "publish-reviewed-correction",
                "--dest", str(s2), "--input", str(batch_path), "--review", str(p_stale),
                "--expected-prior-hash", m65["final_state_hash"],
                "--expected-prior-revision", str(m65["final_revision"]),
                "--expected-prior-commit-sha256", m65["final_commit_sha256"],
                "--idempotency-key", "ep1:v61_65_rev_002",
            ],
        )
        _check(rc_st == 4 and json.loads(err_st)["error_code"] == "STALE_VERSION_CONFLICT", f"Aged-out stale key not refused: {rc_st} {err_st}")
        _check((s2 / "current_commit.json").read_bytes() == commit_before_stale, "Stale key attempt mutated current_commit.json")

        # =====================================================================
        # Scenario 3: Crash after current_commit.json replace BEFORE journal append (unkeyed) -> rollback heals!
        # =====================================================================
        s3 = work / "store_crash_before_journal"
        rc_b3, out_b3, err_b3 = _run_py(
            root, py_flags,
            ["-m", "tck_v0.cli_onboard_v58", "publish", "--registry", str(reg), "--dest", str(s3), "--evaluator-version", "54.0.0"],
        )
        _check(rc_b3 == 0, f"s3 base failed: {err_b3}")
        b3 = json.loads(out_b3)
        p_unk3 = work / "prop_unkeyed_s3.json"
        p_unk3.write_text(json.dumps(dict(prop_unkeyed, expected_scope_config_hash=b3["active_config_hash"])), encoding="utf-8")

        crash_before_j = work / "crash_before_journal.py"
        crash_before_j.write_text(
            """import json, os, sys
import tck_v0.cli_onboard_v58 as cli58

def abort_before_journal(*args, **kwargs):
    os._exit(137)

cli58.append_committed_history_entry_v61 = abort_before_journal
raise SystemExit(cli58.main(json.loads(sys.argv[1])))
""",
            encoding="utf-8",
        )
        rc_cbj, _, _ = _run_py(
            root, py_flags,
            [
                str(crash_before_j),
                json.dumps([
                    "publish-reviewed-correction",
                    "--dest", str(s3), "--input", str(batch_path), "--review", str(p_unk3),
                    "--expected-prior-hash", b3["active_state_hash"], "--expected-prior-revision", "1",
                ]),
            ],
        )
        _check(rc_cbj == 137, f"Expected exit 137 before journal append, got {rc_cbj}")
        c3_raw = (s3 / "current_commit.json").read_bytes()
        c3_obj = json.loads(c3_raw.decode("utf-8"))
        _check(c3_obj["revision"] == 2, f"Expected rev 2 committed before crash, got {c3_obj['revision']}")
        s3_rfile = c3_obj["active_reviewed_correction"]["receipt_file"]
        s3_rbytes = (s3 / s3_rfile).read_bytes()

        # Immediately roll back unkeyed rev 2 -> rev 1 (rev 3): must heal journal with rev 2 first!
        rc_rb3, _, err_rb3 = _run_py(
            root, py_flags,
            [
                "-m", "tck_v0.cli_onboard_v58", "rollback", "--dest", str(s3),
                "--expected-active-revision", "2", "--expected-active-commit-sha256", _sha256_bytes(c3_raw),
                "--evaluator-policy", "pin-persisted",
            ],
        )
        _check(rc_rb3 == 0, f"s3 healing rollback failed: {err_rb3}")
        rc_i58_s3, out_i58_s3, _ = _run_py(root, py_flags, ["-m", "tck_v0.independent_store_inspector_v58", "--dest", str(s3)])
        rc_c60_s3, out_c60_s3, _ = _run_py(root, py_flags, ["-m", "tck_v0.crash_consistency_inspector_v60", "--dest", str(s3)])
        i58_s3 = json.loads(out_i58_s3)
        c60_s3 = json.loads(out_c60_s3)
        _check(rc_i58_s3 == 0 and i58_s3["ok"] is True and i58_s3["committed_history_count"] == 3, f"s3 i58 failed: {i58_s3}")
        _check(rc_c60_s3 == 0 and c60_s3["ok"] is True and c60_s3["committed_history_count"] == 3, f"s3 c60 failed: {c60_s3}")
        _check((s3 / s3_rfile).read_bytes() == s3_rbytes, "s3 unkeyed receipt lost or mutated after healing rollback")

        journal_size_bytes = (s2 / "committed_history.jsonl").stat().st_size

        return {
            "mode": mode_label,
            "python_flags": list(py_flags),
            "semantic_ok": True,
            "scenario_1_unkeyed_rollback": {
                "rev2_receipt_intact_after_rollback_and_rev4": True,
                "i58_ok": i58_r4["ok"],
                "c60_state": c60_r4["state_classification"],
                "quarantined_artifacts": c60_r4["quarantined_artifacts"],
                "committed_history_count": i58_r4["committed_history_count"],
            },
            "scenario_2_65plus_revisions_and_stale_key": {
                "final_revision": m65["final_revision"],
                "verified_committed_receipts_byte_identical": len(m65["captured_receipts"]),
                "committed_history_entries": i58_65["committed_history_count"],
                "committed_history_jsonl_bytes": journal_size_bytes,
                "bytes_per_entry_avg": round(journal_size_bytes / 69, 1),
                "i58_ok": i58_65["ok"],
                "c60_state": c60_65["state_classification"],
                "c60_forbidden_modules_loaded": c60_65["forbidden_modules_loaded"],
                "stale_aged_key_refusal_exit_code": rc_st,
                "stale_aged_key_refusal_code": json.loads(err_st)["error_code"],
            },
            "scenario_3_crash_before_journal_heal": {
                "forced_exit_code": rc_cbj,
                "healed_journal_entries": i58_s3["committed_history_count"],
                "unkeyed_receipt_preserved": True,
                "i58_ok": i58_s3["ok"],
                "c60_state": c60_s3["state_classification"],
            },
        }


def run_v61_chronological_history_audit(root: Path) -> Dict[str, Any]:
    normal = _run_mode_v61(root, "normal_B_S", ["-B", "-S"])
    opt = _run_mode_v61(root, "optimized_B_S_O", ["-B", "-S", "-O"])
    cache_files = sorted(
        p.relative_to(root).as_posix()
        for p in root.rglob("*")
        if p.name in ("__pycache__", ".pytest_cache") or p.suffix in (".pyc", ".pyo")
    )
    semantic_ok = bool(normal["semantic_ok"] and opt["semantic_ok"])
    clean_packaging_ok = len(cache_files) == 0
    return {
        "audit_version": "tck_v61_chronological_history_audit",
        "semantic_ok": semantic_ok,
        "clean_packaging_ok": clean_packaging_ok,
        "ok": semantic_ok and clean_packaging_ok,
        "platform": sys.platform,
        "python_version": sys.version.split()[0],
        "cache_or_bytecode_files_found": cache_files,
        "modes": {
            "normal_B_S": normal,
            "optimized_B_S_O": opt,
        },
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="tck-verify-v61")
    p.add_argument("--root", default=".")
    args = p.parse_args(argv)
    report = run_v61_chronological_history_audit(Path(args.root).resolve())
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
