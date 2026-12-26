"""TCK v60 Abrupt-Failure (`os._exit(137)`) Crash-Recovery & Consistency Verifier (100% stdlib, -O-safe).

Exercises forced process exit (NO exception unwinding, NO `finally` blocks) in an isolated
child process after an explicit parent-observed failpoint at five exact durability boundaries:
1. `at_staged_flush`: after flushing staged correction receipt `.tmp` to disk, before rename.
2. `before_publication`: after promoting `revisions/correction_rev_*.json` and flushing
   `.commit.*.tmp`, right before atomic `current_commit.json` replacement.
3. `after_publication_before_ack`: right after atomic `current_commit.json` replacement +
   `_fsync_dir(dest)`, before returning stdout JSON ack.
4. `during_rollback_before_replace`: after flushing `.rollback_commit.*.tmp`, right before
   atomic `current_commit.json` replacement.
5. `during_rollback_after_replace_before_ack`: right after rollback atomically replaces
   `current_commit.json` + `_fsync_dir(dest)`, before returning stdout JSON ack.

Verifies under BOTH `-B -S` and `-B -S -O` (with explicit `_check`, zero bare `assert`):
- Reopen in an entirely new process via `crash_consistency_inspector_v60` (raw file reads,
  zero mapper/CLI imports) AND `cli_onboard_v58 explain-active`.
- Old or new coherent state, zero missing/corrupted required files.
- Idempotent retry without duplicated effect, plus unrelated-proposal recovery after
  `before_publication` crash (non-destructive quarantine -> `COHERENT_CLEAN` under BOTH
  `crash_consistency_inspector_v60` and strict `independent_store_inspector_v58`).
- Zero silent overwrite of unrelated revisions (all prior immutable snapshot/receipt SHA-256s
  verified byte-identical across crash and recovery).
- Visibly separates `semantic_ok` from `clean_packaging_ok` (so a precompiled tree failing
  packaging hygiene never obscures passing semantic checks).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple


def _check(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(f"V60_VERIFICATION_FAILED: {msg}")


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _spec_sha256(spec_dict: Dict[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(spec_dict, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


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


def _write_abrupt_crash_child(path: Path) -> None:
    path.write_text(
        """import json, os, sys
from pathlib import Path
import tck_v0.cli_onboard_v58 as cli58

boundary, marker_path, cli_args_json = sys.argv[1], Path(sys.argv[2]), sys.argv[3]
cli_args = json.loads(cli_args_json)

orig_write_tmp = cli58._write_all_fsync_temp
orig_replace = cli58._atomic_replace_cross_platform
orig_fsync_dir = cli58._fsync_dir

def _force_abrupt_exit(detail: str) -> None:
    payload = json.dumps({"boundary": boundary, "detail": detail, "pid": os.getpid()}, sort_keys=True)
    with open(marker_path, "w", encoding="utf-8") as fh:
        fh.write(payload)
        fh.flush()
        os.fsync(fh.fileno())
    # Forced abrupt process termination: zero Python exception unwinding, zero finally cleanup.
    os._exit(137)

def hooked_write_tmp(directory, prefix, payload, *, stage):
    res = orig_write_tmp(directory, prefix, payload, stage=stage)
    if boundary == "at_staged_flush" and stage == "correction_receipt":
        _force_abrupt_exit(f"after_staged_flush:{res.name}")
    return res

def hooked_replace(src, dst):
    if boundary == "before_publication" and dst.name == "current_commit.json":
        _force_abrupt_exit(f"before_publication:{src.name}->{dst.name}")
    if boundary == "during_rollback_before_replace" and dst.name == "current_commit.json":
        _force_abrupt_exit(f"during_rollback_before_replace:{src.name}->{dst.name}")
    orig_replace(src, dst)

def hooked_fsync_dir(d):
    orig_fsync_dir(d)
    if boundary == "after_publication_before_ack" and d.name != "revisions" and (d / "current_commit.json").exists():
        _force_abrupt_exit(f"after_publication_before_ack:{d.name}")
    if boundary == "during_rollback_after_replace_before_ack" and d.name != "revisions" and (d / "current_commit.json").exists():
        _force_abrupt_exit(f"during_rollback_after_replace_before_ack:{d.name}")

cli58._write_all_fsync_temp = hooked_write_tmp
cli58._atomic_replace_cross_platform = hooked_replace
cli58._fsync_dir = hooked_fsync_dir

raise SystemExit(cli58.main(cli_args))
""",
        encoding="utf-8",
    )


def _run_mode_v60(
    root: Path,
    mode_label: str,
    py_flags: Sequence[str],
    *,
    preserve_root: Optional[Path] = None,
) -> Dict[str, Any]:
    reg = root / "tck_v0" / "fixtures_v39" / "rev1_base_v39.json"
    with tempfile.TemporaryDirectory(prefix=f"tck_v60_{mode_label}_") as td_str:
        work = Path(td_str)
        child_script = work / "abrupt_crash_child.py"
        _write_abrupt_crash_child(child_script)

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
            json.dumps({"batch_id": "v60_crash_batch", "fields": [sibling_spec, nbsp_spec]}, indent=2, sort_keys=True),
            encoding="utf-8",
        )
        spec_sha = _spec_sha256(nbsp_spec)

        boundaries = (
            ("at_staged_flush", "publish", 1, 2, "OLD_COHERENT_STATE"),
            ("before_publication", "publish", 1, 2, "OLD_COHERENT_STATE"),
            ("after_publication_before_ack", "publish", 1, 2, "NEW_COHERENT_STATE"),
            ("during_rollback_before_replace", "rollback", 2, 3, "OLD_COHERENT_STATE"),
            ("during_rollback_after_replace_before_ack", "rollback", 2, 3, "NEW_COHERENT_STATE"),
        )

        scenario_results: Dict[str, Any] = {}
        for bname, op_kind, old_rev, new_rev, expected_transition in boundaries:
            sdir = work / f"store_{bname}"
            sdir.mkdir(parents=True, exist_ok=True)
            rc1, out1, err1 = _run_py(
                root, py_flags,
                [
                    "-m", "tck_v0.cli_onboard_v58", "publish",
                    "--registry", str(reg), "--dest", str(sdir),
                    "--evaluator-version", "54.0.0", "--idempotency-key", f"ep1:v60_base_{bname}",
                ],
            )
            _check(rc1 == 0, f"{bname} base publish failed: {err1}")
            base = json.loads(out1)

            prop_a = {
                "policy_version": "58.0.0",
                "reviewer_id": "reviewer_alice",
                "audit_ticket": f"TCK-6001-{bname}",
                "rationale": "Replace NBSP with pressure_kpa",
                "target_index": 1,
                "original_source_key": "pressure\u00a0kpa",
                "original_spec_sha256": spec_sha,
                "corrected_source_key": "pressure_kpa",
                "expected_scope_config_hash": base["active_config_hash"],
                "expected_evaluator_version": "54.0.0",
                "expected_evaluator_semantics": "strict_unicode_control_v54",
            }
            pa_path = work / f"prop_a_{bname}.json"
            pa_path.write_text(json.dumps(prop_a, indent=2, sort_keys=True), encoding="utf-8")

            if op_kind == "rollback":
                rc2, out2, err2 = _run_py(
                    root, py_flags,
                    [
                        "-m", "tck_v0.cli_onboard_v58", "publish-reviewed-correction",
                        "--dest", str(sdir), "--input", str(batch_path), "--review", str(pa_path),
                        "--expected-prior-hash", base["active_state_hash"],
                        "--expected-prior-revision", "1",
                        "--expected-prior-commit-sha256", base["commit_sha256"],
                        "--idempotency-key", f"ep1:v60_rev2_{bname}",
                    ],
                )
                _check(rc2 == 0, f"{bname} rev2 setup failed: {err2}")
                rev2 = json.loads(out2)
                cli_args = [
                    "rollback", "--dest", str(sdir),
                    "--expected-active-hash", rev2["active_state_hash"],
                    "--expected-active-revision", "2",
                    "--expected-active-commit-sha256", rev2["commit_sha256"],
                    "--evaluator-policy", "pin-persisted",
                ]
            else:
                cli_args = [
                    "publish-reviewed-correction",
                    "--dest", str(sdir), "--input", str(batch_path), "--review", str(pa_path),
                    "--expected-prior-hash", base["active_state_hash"],
                    "--expected-prior-revision", "1",
                    "--expected-prior-commit-sha256", base["commit_sha256"],
                    "--idempotency-key", f"ep1:v60_corr_{bname}",
                ]

            # Record prior immutable revision files BEFORE crash to verify zero silent overwrite
            prior_rev_hashes = {
                p.relative_to(sdir).as_posix(): _sha256_file(p)
                for p in sorted((sdir / "revisions").iterdir())
                if p.is_file() and (p.name.startswith("rev_") or p.name.startswith("correction_rev_"))
            }

            marker = work / f"marker_{bname}.json"
            c_rc, _, _ = _run_py(root, py_flags, [str(child_script), bname, str(marker), json.dumps(cli_args)])
            _check(c_rc == 137, f"{bname} expected forced exit 137, got {c_rc}")
            _check(marker.exists(), f"{bname} parent-observed failpoint marker missing")
            marker_json = json.loads(marker.read_text(encoding="utf-8"))

            # Preserve exact post-crash store copy for forensic analysis if preserve_root provided
            if preserve_root is not None:
                snap_dst = preserve_root / f"{mode_label}__{bname}"
                if not snap_dst.exists():
                    shutil.copytree(sdir, snap_dst)

            # Clone before_publication crashed store to also test unrelated Proposal B recovery
            alt_branch_summary: Optional[Dict[str, Any]] = None
            if bname == "before_publication":
                sdir_alt = work / "store_before_publication_unrelated_B"
                shutil.copytree(sdir, sdir_alt)
                prop_b = dict(
                    prop_a,
                    reviewer_id="reviewer_bob",
                    audit_ticket="TCK-6002-ALT-B",
                    rationale="Unrelated replacement pressure_kpa_alt after prior aborted publish",
                    corrected_source_key="pressure_kpa_alt",
                )
                pb_path = work / "prop_b_alt.json"
                pb_path.write_text(json.dumps(prop_b, indent=2, sort_keys=True), encoding="utf-8")
                rc_alt, out_alt, err_alt = _run_py(
                    root, py_flags,
                    [
                        "-m", "tck_v0.cli_onboard_v58", "publish-reviewed-correction",
                        "--dest", str(sdir_alt), "--input", str(batch_path), "--review", str(pb_path),
                        "--expected-prior-hash", base["active_state_hash"],
                        "--expected-prior-revision", "1",
                        "--expected-prior-commit-sha256", base["commit_sha256"],
                        "--idempotency-key", "ep1:v60_alt_B",
                    ],
                )
                _check(rc_alt == 0, f"Unrelated B recovery failed: {err_alt}")
                alt_json = json.loads(out_alt)
                rc_alt_c60, out_alt_c60, _ = _run_py(
                    root, py_flags, ["-m", "tck_v0.crash_consistency_inspector_v60", "--dest", str(sdir_alt)]
                )
                rc_alt_i58, out_alt_i58, _ = _run_py(
                    root, py_flags, ["-m", "tck_v0.independent_store_inspector_v58", "--dest", str(sdir_alt)]
                )
                c60_alt = json.loads(out_alt_c60)
                i58_alt = json.loads(out_alt_i58)
                _check(rc_alt_c60 == 0 and c60_alt["state_classification"] == "COHERENT_CLEAN", f"Alt B c60 failed: {c60_alt}")
                _check(rc_alt_i58 == 0 and i58_alt["ok"] is True and i58_alt["orphan_correction_receipts"] == [], f"Alt B i58 failed: {i58_alt}")
                alt_branch_summary = {
                    "revision": alt_json["revision"],
                    "audit_ticket": alt_json["active_reviewed_correction"]["audit_ticket"],
                    "quarantined_count": len(c60_alt["quarantined_artifacts"]),
                    "c60_state": c60_alt["state_classification"],
                    "i58_ok": i58_alt["ok"],
                }

            # Reopen crashed store in an entirely new process via independent raw-file inspector v60 + explain-active
            rc_c60, out_c60, err_c60 = _run_py(
                root, py_flags,
                [
                    "-m", "tck_v0.crash_consistency_inspector_v60",
                    "--dest", str(sdir),
                    "--expected-old-rev", str(old_rev),
                    "--expected-new-rev", str(new_rev),
                ],
            )
            _check(rc_c60 == 0, f"{bname} post-crash raw inspector failed: {err_c60} {out_c60}")
            c60 = json.loads(out_c60)
            _check(c60["coherent"] is True and c60["forbidden_modules_loaded"] == [], f"{bname} c60 invalid: {c60}")
            _check(c60["transition_state"] == expected_transition, f"{bname} expected {expected_transition}, got {c60['transition_state']}")
            _check(c60["missing_required_files"] == [] and c60["corrupted_required_files"] == [], f"{bname} missing/corrupted files")

            rc_exp, out_exp, err_exp = _run_py(
                root, py_flags, ["-m", "tck_v0.cli_onboard_v58", "explain-active", "--dest", str(sdir)]
            )
            _check(rc_exp == 0, f"{bname} explain-active failed after crash: {err_exp}")
            exp_after_crash = json.loads(out_exp)
            _check(exp_after_crash["revision"] == c60["revision"], f"{bname} explain-active rev != inspector rev")

            # Verify zero silent overwrite of prior immutable revisions after crash
            for rel, expected_sha in prior_rev_hashes.items():
                _check((sdir / rel).exists() and _sha256_file(sdir / rel) == expected_sha, f"{bname} prior revision mutated after crash: {rel}")

            # Retry the exact interrupted operation in a fresh process
            rc_retry, out_retry, err_retry = _run_py(root, py_flags, ["-m", "tck_v0.cli_onboard_v58", *cli_args])
            if bname == "during_rollback_after_replace_before_ack":
                # Rollback already committed rev 3; retrying rev-2 rollback must fail cleanly with exit 4 (no double rollback!)
                _check(rc_retry == 4, f"{bname} expected exit 4 on retry after committed rollback, got {rc_retry}: {err_retry}")
                retry_outcome = json.loads(err_retry)["error_code"]
                retry_rev = new_rev
            else:
                _check(rc_retry == 0, f"{bname} retry failed: {rc_retry} {err_retry}")
                r_json = json.loads(out_retry)
                retry_outcome = r_json["commit_outcome"]
                retry_rev = r_json["revision"]
                if bname == "after_publication_before_ack":
                    _check(retry_outcome == "IDEMPOTENT_REPLAY" and retry_rev == new_rev, f"{bname} expected IDEMPOTENT_REPLAY rev {new_rev}")
                else:
                    _check(retry_outcome == "COMMITTED" and retry_rev == new_rev, f"{bname} expected COMMITTED rev {new_rev}")

            # Post-retry verification under BOTH crash_consistency_inspector_v60 AND strict independent_store_inspector_v58
            rc_c60_post, out_c60_post, _ = _run_py(
                root, py_flags, ["-m", "tck_v0.crash_consistency_inspector_v60", "--dest", str(sdir)]
            )
            rc_i58_post, out_i58_post, _ = _run_py(
                root, py_flags, ["-m", "tck_v0.independent_store_inspector_v58", "--dest", str(sdir)]
            )
            c60_post = json.loads(out_c60_post)
            i58_post = json.loads(out_i58_post)
            _check(rc_c60_post == 0 and c60_post["state_classification"] == "COHERENT_CLEAN", f"{bname} post-retry c60 not clean: {c60_post}")
            _check(rc_i58_post == 0 and i58_post["ok"] is True and i58_post["orphan_correction_receipts"] == [], f"{bname} post-retry i58 failed: {i58_post}")

            # Verify zero silent overwrite of prior immutable revisions after recovery
            for rel, expected_sha in prior_rev_hashes.items():
                _check((sdir / rel).exists() and _sha256_file(sdir / rel) == expected_sha, f"{bname} prior revision mutated after retry: {rel}")

            scenario_results[bname] = {
                "forced_exit_code": c_rc,
                "failpoint_marker": marker_json,
                "post_crash_revision": c60["revision"],
                "post_crash_state_classification": c60["state_classification"],
                "post_crash_transition_state": c60["transition_state"],
                "post_crash_missing_required": c60["missing_required_files"],
                "post_crash_dangling_tmp": c60["dangling_tmp_files"],
                "post_crash_uncommitted_future_receipts": c60["uncommitted_future_receipts"],
                "retry_exit_code": rc_retry,
                "retry_outcome": retry_outcome,
                "retry_revision": retry_rev,
                "post_retry_c60_state": c60_post["state_classification"],
                "post_retry_quarantined_artifacts": c60_post["quarantined_artifacts"],
                "post_retry_i58_ok": i58_post["ok"],
                "prior_revisions_untouched": True,
                "unrelated_proposal_B_recovery": alt_branch_summary,
            }

        return {
            "mode": mode_label,
            "python_flags": list(py_flags),
            "semantic_ok": True,
            "scenarios": scenario_results,
        }


def run_v60_crash_recovery_audit(root: Path, *, preserve_dir: Optional[Path] = None) -> Dict[str, Any]:
    normal = _run_mode_v60(root, "normal_B_S", ["-B", "-S"], preserve_root=preserve_dir)
    opt = _run_mode_v60(root, "optimized_B_S_O", ["-B", "-S", "-O"], preserve_root=preserve_dir)
    cache_files = sorted(
        p.relative_to(root).as_posix()
        for p in root.rglob("*")
        if p.name in ("__pycache__", ".pytest_cache") or p.suffix in (".pyc", ".pyo")
    )
    semantic_ok = bool(normal["semantic_ok"] and opt["semantic_ok"])
    clean_packaging_ok = len(cache_files) == 0
    return {
        "audit_version": "tck_v60_abrupt_crash_recovery_audit",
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
    p = argparse.ArgumentParser(prog="tck-verify-v60")
    p.add_argument("--root", default=".")
    p.add_argument("--preserve-dir", default=None, help="Optional directory to preserve post-crash stores.")
    args = p.parse_args(argv)
    pdir = Path(args.preserve_dir).resolve() if args.preserve_dir else None
    if pdir is not None:
        pdir.mkdir(parents=True, exist_ok=True)
    report = run_v60_crash_recovery_audit(Path(args.root).resolve(), preserve_dir=pdir)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
