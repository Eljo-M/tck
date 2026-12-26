"""TCK v64 Verifier: `committed_history.jsonl` Interrupted-Append Durability & Fresh-Copy Recovery.

Pure stdlib, -O-explicit (zero bare `assert` statements), runs under both `-B -S` and `-B -S -O`.
Keeps `semantic_ok` and `clean_packaging_ok` visibly separated.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from tck_v0.committed_history_v61 import (
    GENESIS_PREV_SHA256,
    HISTORY_JOURNAL_FILENAME,
    _canonical_sha256,
    read_and_verify_committed_history_v61,
)
from tck_v0.crash_consistency_inspector_v60 import inspect_crash_consistency_v60
from tck_v0.independent_store_inspector_v58 import inspect_store_on_disk_independently_v58
from tck_v0.policy_conflict_audit_v56 import spec_sha256_v56
from tck_v0.recover_history_v64 import recover_history_to_fresh_copy_v64
from tck_v0.semantic_contract_v4 import UnlabeledFieldSpec


def _check(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(f"CHECK_FAILED: {msg}")


def _sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _snapshot_tree_full(store_dir: Path) -> Dict[str, Any]:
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


def _run_standalone_readers_and_verify_readonly(
    repo_root: Path,
    py_flags: List[str],
    store_dir: Path,
    probe_batch: Path,
) -> Dict[str, Any]:
    before = _snapshot_tree_full(store_dir)
    rc_exp, _ = _run_cli(repo_root, py_flags, ["explain-active", "--dest", str(store_dir)])
    rc_dr, _ = _run_cli(repo_root, py_flags, ["dry-run", "--dest", str(store_dir), "--input", str(probe_batch)])
    rc58, out58, _ = _run_py(repo_root, py_flags, ["tck_v0.independent_store_inspector_v58", "--dest", str(store_dir)])
    rc60, out60, _ = _run_py(repo_root, py_flags, ["tck_v0.crash_consistency_inspector_v60", "--dest", str(store_dir)])
    rc62, out62, _ = _run_py(repo_root, py_flags, ["tck_v0.raw_store_oracle_v62", "--dest", str(store_dir)])
    after = _snapshot_tree_full(store_dir)
    _check(before == after, f"Reader mutated store {store_dir}!")
    return {
        "reader_zero_mutation": before == after,
        "explain_rc": rc_exp,
        "dry_run_rc": rc_dr,
        "inspector_v58_rc": rc58,
        "crash_inspector_v60_rc": rc60,
        "raw_oracle_v62_rc": rc62,
        "raw_oracle_v62_report": json.loads(out62) if out62.strip() else {},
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
        "batch_id": "v64_nbsp_batch",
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


def _write_review(path: Path, orig_spec: UnlabeledFieldSpec, scope_config_hash: str, ticket: str) -> None:
    review = {
        "policy_version": "58.0.0",
        "reviewer_id": "reviewer_v64",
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


def run_v64_mode(repo_root: Path, py_flags: List[str]) -> Dict[str, Any]:
    results: Dict[str, Any] = {}
    env = dict(os.environ)
    env["PYTHONPATH"] = str(repo_root)
    env["PYTHONDONTWRITEBYTECODE"] = "1"

    with tempfile.TemporaryDirectory(prefix="tck_v64_run_") as td_str:
        td = Path(td_str)
        reg1 = td / "reg1.json"
        reg2 = td / "reg2.json"
        reg_other = td / "reg_other.json"
        batch_p = td / "nbsp_batch.json"
        _write_registry(repo_root, reg1, "39.0.0")
        _write_registry(repo_root, reg2, "39.0.1")
        _write_registry(repo_root, reg_other, "39.9.9")
        orig_spec = _write_nbsp_batch(batch_p)

        # Build clean 3-revision golden store: rev 1 (54.0.0) -> rev 2 (ordinary update) -> rev 3 (reviewed correction)
        golden = td / "golden_store"
        rc1, p1 = _run_cli(
            repo_root, py_flags,
            ["publish", "--registry", str(reg1), "--dest", str(golden), "--evaluator-version", "54.0.0", "--idempotency-key", "ep1:g1"],
        )
        _check(rc1 == 0 and p1["revision"] == 1, f"g1 failed: {p1}")
        rc2, p2 = _run_cli(
            repo_root, py_flags,
            [
                "publish", "--registry", str(reg2), "--dest", str(golden), "--evaluator-version", "54.0.0",
                "--expected-prior-hash", p1["active_state_hash"], "--expected-prior-revision", "1",
                "--idempotency-key", "ep1:g2",
            ],
        )
        _check(rc2 == 0 and p2["revision"] == 2, f"g2 failed: {p2}")
        rev_p = td / "review_g3.json"
        _write_review(rev_p, orig_spec, p2["active_config_hash"], "TCK-V64-NBSP-01")
        rc3, p3 = _run_cli(
            repo_root, py_flags,
            [
                "publish-reviewed-correction", "--dest", str(golden), "--input", str(batch_p), "--review", str(rev_p),
                "--expected-prior-hash", p2["active_state_hash"], "--expected-prior-revision", "2",
                "--idempotency-key", "ep1:g3",
            ],
        )
        _check(rc3 == 0 and p3["revision"] == 3, f"g3 failed: {p3}")

        golden_journal_bytes = (golden / HISTORY_JOURNAL_FILENAME).read_bytes()
        lines = golden_journal_bytes.splitlines(keepends=True)
        _check(len(lines) == 3, f"Expected 3 journal lines, got {len(lines)}")
        prefix_2_bytes = lines[0] + lines[1]
        last_line_bytes = lines[2]
        last_line_len = len(last_line_bytes)

        # =====================================================================
        # SCENARIO 1: Exhaustive byte-by-byte truncation across EVERY byte of the last line
        # (k = 1 .. last_line_len - 1, plus k = 0)
        # =====================================================================
        trunc_base = td / "trunc_sweep_src"
        shutil.copytree(golden, trunc_base)
        trunc_jpath = trunc_base / HISTORY_JOURNAL_FILENAME
        checked_offsets = 0
        cli_boundary_offsets = [0, 1, last_line_len // 2, last_line_len - 1]

        for k in range(0, last_line_len):
            trunc_bytes = prefix_2_bytes + last_line_bytes[:k]
            trunc_jpath.write_bytes(trunc_bytes)

            # In-process exhaustive check at EVERY byte offset k:
            # 1) For k >= 1 (strictly partial/unterminated last line), journal verifier & inspectors MUST reject
            jstate = read_and_verify_committed_history_v61(trunc_base)
            i58 = inspect_store_on_disk_independently_v58(trunc_base)
            i60 = inspect_crash_consistency_v60(trunc_base)
            if k >= 1:
                _check(jstate["ok"] is False, f"Offset k={k}: journal verifier failed to reject truncated line!")
                _check(i58["ok"] is False, f"Offset k={k}: inspector_v58 failed to reject truncated line!")
                _check(i60["ok"] is False, f"Offset k={k}: crash_inspector_v60 failed to reject truncated line!")
            # Verify readers mutated zero bytes
            _check(trunc_jpath.read_bytes() == trunc_bytes, f"Offset k={k}: reader mutated journal!")

            # 2) Recover to fresh copy -> MUST succeed, leave source identical, match golden journal byte-for-byte
            fresh_dir = td / f"fresh_k_{k}"
            rec = recover_history_to_fresh_copy_v64(trunc_base, fresh_dir)
            _check(
                rec["ok"] is True
                and rec["tail_bytes_matched"] == k
                and rec["recovered_revision"] == 3
                and rec["effective_evaluator_version"] == "54.0.0",
                f"Offset k={k}: recovery failed: {rec}",
            )
            _check(trunc_jpath.read_bytes() == trunc_bytes, f"Offset k={k}: recovery mutated source!")
            _check((fresh_dir / HISTORY_JOURNAL_FILENAME).read_bytes() == golden_journal_bytes, f"Offset k={k}: recovered journal bytes != golden!")
            checked_offsets += 1

        # Full fresh-process CLI verification on boundary offsets (0, 1, mid, last_line_len - 1 [missing only LF])
        cli_boundary_results: Dict[str, Any] = {}
        for k in cli_boundary_offsets:
            bsrc = td / f"cli_trunc_k_{k}"
            shutil.copytree(golden, bsrc)
            (bsrc / HISTORY_JOURNAL_FILENAME).write_bytes(prefix_2_bytes + last_line_bytes[:k])
            rd = _run_standalone_readers_and_verify_readonly(repo_root, py_flags, bsrc, batch_p)
            if k >= 1:
                _check(
                    rd["inspector_v58_rc"] == 1 and rd["crash_inspector_v60_rc"] == 1 and rd["raw_oracle_v62_rc"] == 1,
                    f"CLI boundary k={k}: inspectors did not all reject: {rd}",
                )
            bfresh = td / f"cli_fresh_k_{k}"
            before_src = _snapshot_tree_full(bsrc)
            rc_rec, out_rec = _run_cli(repo_root, py_flags, ["recover-history", "--source", str(bsrc), "--dest", str(bfresh)])
            after_src = _snapshot_tree_full(bsrc)
            _check(rc_rec == 0 and out_rec.get("ok") is True and out_rec.get("tail_bytes_matched") == k, f"CLI recover k={k} failed: {out_rec}")
            _check(before_src == after_src, f"CLI recover k={k} mutated source!")
            rd_fresh = _run_standalone_readers_and_verify_readonly(repo_root, py_flags, bfresh, batch_p)
            _check(
                rd_fresh["explain_rc"] == 0
                and rd_fresh["dry_run_rc"] == 0
                and rd_fresh["inspector_v58_rc"] == 0
                and rd_fresh["crash_inspector_v60_rc"] == 0
                and rd_fresh["raw_oracle_v62_rc"] == 0
                and rd_fresh["raw_oracle_v62_report"].get("journal_synced_with_current") is True,
                f"CLI fresh copy k={k} failed verification: {rd_fresh}",
            )
            cli_boundary_results[f"k_{k}"] = {"recovered_ok": True, "source_untouched": True, "all_inspectors_ok": True}

        results["scenario_1_exhaustive_last_line_truncations"] = {
            "ok": True,
            "last_line_byte_length": last_line_len,
            "offsets_tested_count": checked_offsets,
            "offsets_range": f"0..{last_line_len - 1}",
            "all_k_ge_1_rejected_by_inspectors": True,
            "all_offsets_recovered_byte_identical_to_golden": True,
            "cli_boundary_checks": cli_boundary_results,
        }

        # =====================================================================
        # SCENARIO 2: Adversarial negative controls (MUST refuse, 0 bytes mutated, dest not created)
        # =====================================================================
        # Create an unrelated store for Neg 4
        other_store = td / "unrelated_other_store"
        rc_o1, o1 = _run_cli(
            repo_root, py_flags,
            ["publish", "--registry", str(reg1), "--dest", str(other_store), "--evaluator-version", "54.0.0", "--idempotency-key", "ep1:oth1"],
        )
        _check(rc_o1 == 0, f"other1 failed: {o1}")
        rc_o2, o2 = _run_cli(
            repo_root, py_flags,
            [
                "publish", "--registry", str(reg2), "--dest", str(other_store), "--evaluator-version", "54.0.0",
                "--expected-prior-hash", o1["active_state_hash"], "--expected-prior-revision", "1",
                "--idempotency-key", "ep1:oth2",
            ],
        )
        _check(rc_o2 == 0, f"other2 failed: {o2}")
        unrelated_prefix_bytes = (other_store / HISTORY_JOURNAL_FILENAME).read_bytes()

        # Construct the 4 adversarial journal byte payloads
        e1 = json.loads(lines[0].decode("utf-8"))
        e2 = json.loads(lines[1].decode("utf-8"))
        e3 = json.loads(lines[2].decode("utf-8"))

        # Neg 1: Complete wrong predecessor on line 2 (re-signed entry_sha256 with bogus prev_entry_sha256)
        e2_wrong_prev = dict(e2)
        e2_wrong_prev["prev_entry_sha256"] = "f" * 64
        e2_wrong_prev.pop("entry_sha256", None)
        e2_wrong_prev["entry_sha256"] = _canonical_sha256(e2_wrong_prev)
        neg1_bytes = lines[0] + (json.dumps(e2_wrong_prev, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")

        # Neg 2a: Omitted middle line (raw: line 1 + line 3, omitting line 2)
        neg2_raw_bytes = lines[0] + lines[2]

        # Neg 2b: Omitted middle line EVEN IF re-chained (line 1 + re-signed rev 3 with seq=2 & prev=e1)
        e3_rechained = dict(e3)
        e3_rechained["seq"] = 2
        e3_rechained["prev_entry_sha256"] = e1["entry_sha256"]
        e3_rechained.pop("entry_sha256", None)
        e3_rechained["entry_sha256"] = _canonical_sha256(e3_rechained)
        neg2_rechained_bytes = lines[0] + (json.dumps(e3_rechained, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")

        # Neg 3: Same revision (rev 3), different commit_sha256 digest (validly chained & hashed!)
        e3_diff_digest = dict(e3)
        e3_diff_digest["commit_sha256"] = "a" * 64
        e3_diff_digest.pop("entry_sha256", None)
        e3_diff_digest["entry_sha256"] = _canonical_sha256(e3_diff_digest)
        neg3_bytes = prefix_2_bytes + (json.dumps(e3_diff_digest, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")

        neg_cases = [
            ("neg_1_complete_wrong_predecessor", neg1_bytes, "WRONG_PREDECESSOR_IN_PREFIX"),
            ("neg_2a_omitted_middle_line_raw", neg2_raw_bytes, "CORRUPTED_HISTORY_PREFIX"),
            ("neg_2b_omitted_middle_line_rechained", neg2_rechained_bytes, "OMITTED_MIDDLE_LINE"),
            ("neg_3_same_revision_different_digest", neg3_bytes, "SAME_REVISION_DIFFERENT_DIGEST"),
            ("neg_4_unrelated_store_prefix", unrelated_prefix_bytes, "UNRELATED_STORE_PREFIX"),
        ]
        neg_summary: Dict[str, Any] = {}
        for name, bad_jbytes, expected_err in neg_cases:
            nsrc = td / name
            shutil.copytree(golden, nsrc)
            (nsrc / HISTORY_JOURNAL_FILENAME).write_bytes(bad_jbytes)
            rd = _run_standalone_readers_and_verify_readonly(repo_root, py_flags, nsrc, batch_p)
            before_n = _snapshot_tree_full(nsrc)
            ndest = td / f"{name}_should_not_exist"
            rc_n, out_n = _run_cli(repo_root, py_flags, ["recover-history", "--source", str(nsrc), "--dest", str(ndest)])
            after_n = _snapshot_tree_full(nsrc)
            _check(rc_n == 2 and out_n.get("ok") is False, f"{name} was not refused: rc={rc_n} out={out_n}")
            _check(out_n.get("error_code") == expected_err, f"{name} expected {expected_err}, got {out_n.get('error_code')}")
            _check(before_n == after_n, f"{name} mutated source on refusal!")
            _check(not ndest.exists(), f"{name} created dest directory on refusal!")
            neg_summary[name] = {
                "refused_rc": rc_n,
                "error_code": out_n.get("error_code"),
                "reader_zero_mutation": rd["reader_zero_mutation"],
                "source_zero_mutation": before_n == after_n,
                "dest_not_created": not ndest.exists(),
            }

        # Neg 5: In-place recovery attempt MUST be refused
        inplace_src = td / "neg_5_inplace"
        shutil.copytree(golden, inplace_src)
        (inplace_src / HISTORY_JOURNAL_FILENAME).write_bytes(prefix_2_bytes + last_line_bytes[:40])
        before_ip = _snapshot_tree_full(inplace_src)
        rc_ip, out_ip = _run_cli(repo_root, py_flags, ["recover-history", "--source", str(inplace_src), "--dest", str(inplace_src)])
        after_ip = _snapshot_tree_full(inplace_src)
        _check(rc_ip == 2 and out_ip.get("error_code") == "DEST_MUST_BE_FRESH", f"in-place not refused: {out_ip}")
        _check(before_ip == after_ip, "in-place refusal mutated source!")
        neg_summary["neg_5_in_place_refusal"] = {
            "refused_rc": rc_ip,
            "error_code": out_ip.get("error_code"),
            "source_zero_mutation": before_ip == after_ip,
        }
        results["scenario_2_adversarial_negative_controls"] = {"ok": True, "cases": neg_summary}

        # =====================================================================
        # SCENARIO 3: Genuinely interrupted OS child process (os._exit(137)) mid-append
        # =====================================================================
        torn_store = td / "torn_child_store"
        rc_t1, t1 = _run_cli(
            repo_root, py_flags,
            ["publish", "--registry", str(reg1), "--dest", str(torn_store), "--evaluator-version", "54.0.0", "--idempotency-key", "ep1:t1"],
        )
        _check(rc_t1 == 0 and t1["revision"] == 1, f"t1 failed: {t1}")
        rev_t2 = td / "review_t2.json"
        _write_review(rev_t2, orig_spec, t1["active_config_hash"], "TCK-V64-TORN-01")

        # Child atomically replaces current_commit.json, writes first 127 bytes of committed_history.jsonl entry, flushes+fsyncs, then os._exit(137)
        torn_child_code = (
            "import json, os\n"
            "from pathlib import Path\n"
            "import tck_v0.cli_onboard_v58 as cli\n"
            "from tck_v0.committed_history_v61 import (\n"
            "    HISTORY_JOURNAL_FILENAME, _build_entry_from_commit, read_and_verify_committed_history_v61\n"
            ")\n"
            "def _torn_append(store_dir, commit, commit_sha256, *, event_type):\n"
            "    st = read_and_verify_committed_history_v61(Path(store_dir))\n"
            "    ent = _build_entry_from_commit(commit, commit_sha256, seq=st['entry_count'] + 1, prev_entry_sha256=st['last_entry_sha256'], event_type=event_type)\n"
            "    full_line = (json.dumps(ent, sort_keys=True, separators=(',', ':')) + '\\n').encode('utf-8')\n"
            "    with open(Path(store_dir) / HISTORY_JOURNAL_FILENAME, 'ab') as fh:\n"
            "        fh.write(full_line[:127])\n"
            "        fh.flush()\n"
            "        os.fsync(fh.fileno())\n"
            "    os._exit(137)\n"
            "cli.append_committed_history_entry_v61 = _torn_append\n"
            f"prop = cli._load_review_proposal_v58(Path({str(rev_t2)!r}))\n"
            "cli.publish_reviewed_correction_v58_internal(\n"
            f"    Path({str(torn_store)!r}),\n"
            f"    Path({str(batch_p)!r}),\n"
            "    prop,\n"
            f"    expected_prior_hash={t1['active_state_hash']!r},\n"
            "    expected_prior_revision=1,\n"
            "    idempotency_key='ep1:t2_torn',\n"
            ")\n"
        )
        p_torn = subprocess.run([sys.executable, *py_flags, "-c", torn_child_code], cwd=str(repo_root), env=env, capture_output=True, text=True, timeout=60)
        _check(p_torn.returncode == 137, f"Torn child expected exit 137, got {p_torn.returncode}: {p_torn.stderr}")

        rd_torn = _run_standalone_readers_and_verify_readonly(repo_root, py_flags, torn_store, batch_p)
        _check(
            rd_torn["inspector_v58_rc"] == 1
            and rd_torn["crash_inspector_v60_rc"] == 1
            and rd_torn["raw_oracle_v62_rc"] == 1,
            f"Torn store not rejected by all 3 inspectors: {rd_torn}",
        )

        # Recover torn store to fresh copy via CLI
        fresh_from_torn = td / "fresh_from_torn_store"
        before_torn = _snapshot_tree_full(torn_store)
        rc_ft, out_ft = _run_cli(repo_root, py_flags, ["recover-history", "--source", str(torn_store), "--dest", str(fresh_from_torn)])
        after_torn = _snapshot_tree_full(torn_store)
        _check(rc_ft == 0 and out_ft.get("ok") is True and out_ft.get("tail_bytes_matched") == 127, f"Torn recovery failed: {out_ft}")
        _check(before_torn == after_torn, "Torn recovery mutated source store!")

        # Verify fresh copy passes explain-active, dry-run, and all 3 standalone inspectors
        rc_exp_ft, exp_ft = _run_cli(repo_root, py_flags, ["explain-active", "--dest", str(fresh_from_torn)])
        _check(rc_exp_ft == 0 and exp_ft.get("has_active_reviewed_correction") is True and "TCK-V64-TORN-01" in exp_ft.get("explanation", ""), f"Recovered explain-active failed: {exp_ft}")
        rd_ft = _run_standalone_readers_and_verify_readonly(repo_root, py_flags, fresh_from_torn, batch_p)
        _check(
            rd_ft["inspector_v58_rc"] == 0
            and rd_ft["crash_inspector_v60_rc"] == 0
            and rd_ft["raw_oracle_v62_rc"] == 0
            and rd_ft["raw_oracle_v62_report"].get("journal_synced_with_current") is True
            and rd_ft["raw_oracle_v62_report"].get("forbidden_modules_loaded") == [],
            f"Recovered fresh copy failed inspectors: {rd_ft}",
        )

        results["scenario_3_genuine_interrupted_append_and_recovery"] = {
            "ok": True,
            "child_exit_code": p_torn.returncode,
            "torn_tail_bytes_written": 127,
            "torn_store_rejected_by_all_3_inspectors": True,
            "torn_store_reader_zero_mutation": rd_torn["reader_zero_mutation"],
            "torn_store_recovery_zero_mutation": before_torn == after_torn,
            "recovered_revision": out_ft["recovered_revision"],
            "recovered_evaluator": out_ft["effective_evaluator_version"],
            "recovered_ticket": exp_ft["active_reviewed_correction_receipt"]["provenance"]["audit_ticket"],
            "fresh_copy_all_inspectors_ok": True,
            "fresh_copy_journal_synced": rd_ft["raw_oracle_v62_report"]["journal_synced_with_current"],
        }

    return {"semantic_ok": True, "scenarios": results}


def main(argv: Optional[List[str]] = None) -> int:
    repo_root = Path(__file__).resolve().parent.parent
    normal = run_v64_mode(repo_root, ["-B", "-S"])
    opt = run_v64_mode(repo_root, ["-B", "-S", "-O"])
    clean_ok, bad = _check_clean_packaging(repo_root)
    semantic_ok = bool(normal["semantic_ok"] and opt["semantic_ok"])
    report = {
        "ok": semantic_ok and clean_ok,
        "verifier": "verify_v64_journal_durability_and_recovery",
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
