"""Portable Release Preflight Command for TCK v57 (100% stdlib, zero third-party deps).

Runs an auditable end-to-end release verification against the extracted source tree:
1. Checks shipped-dependency purity (only stdlib + modules under `--root`).
2. Verifies pinned SHA-256 digests of prior evaluators & release fixtures (proving
   no prior version's evaluator or existing release fixture was silently replaced).
3. Dispatches a real subprocess create / update / lost-ACK replay / changed-body retry /
   read / malformed header / explicit v56 guarded correction / rollback cycle under
   BOTH `-B -S` and `-B -S -O`.
4. Runs negative controls for:
   - Missing required release file (`MISSING_REQUIRED_FILE`),
   - Substituted evaluator file (`SUBSTITUTED_ARTIFACT_SHA256`),
   - Advertised-vs-invoked evaluator tampering (`EVALUATOR_VERSION_MISMATCH`, exit 6).

Zero `assert` statements; fails closed with precise diagnostic codes and non-zero exit.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

PREFLIGHT_VERSION = "57.0.0"

PINNED_PRIOR_ARTIFACTS_V57: Dict[str, str] = {
    "tck_v0/cli_onboard_v49.py": "fcee3343fd8fda0a6357d7c22ce79444571efccc74118767f123b9dc2b979f41",
    "tck_v0/cli_onboard_v55.py": "2ab7d0ccf1902c958bbebdaf80d5c1ee648b539c9aec4af9870b1b151b4d9517",
    "tck_v0/semantic_contract_v52.py": "412ef23c9e13af209afd71dd1fc3b762f92921fdbcca6abae19f3b966f2e5365",
    "tck_v0/semantic_contract_v53.py": "6ec2562e3d0bc9321c067c78b48a96bfb14026bf0a5449e058e2b15254c570d2",
    "tck_v0/semantic_contract_v54.py": "b405d873abfcf85aafbeec9ae79637e06e4bd875e6334d2ae47cdccb12b9f979",
    "tck_v0/policy_conflict_audit_v56.py": "2cf522c695fb61cec72da6a9cc492313eafb695b55fcd92e8c475a265967d524",
    "tck_v0/fixtures_v52/corpus_manifest_v52.json": "276dc94bdb66cdfac2a2de3ba2f20175bd4bcf9b312c6797a8bd92e1ded0da9c",
    "tck_v0/fixtures_v52/dev_families_v52.json": "c3a29c70e64b8e8892411b809272988c3b37be6abc2041e7031fba88162c4f90",
    "tck_v0/fixtures_v52/holdout_families_v52.json": "48a7c37538bc75f3a4a45f91626755182da4c0b11b914d9c46dfc6cbc101a94e",
    "tck_v0/fixtures_v53/corpus_manifest_v53.json": "7a44c63cefbf1cb8b45421701defc73f1f89ab80a98eacd2d707d317c9b7c692",
    "tck_v0/fixtures_v53/unseen_split_a_v53.json": "e26fad8698948e8a8b4768214c7a92eb90b68516effd57749d6b0e4d3f02d03e",
    "tck_v0/fixtures_v53/unseen_split_b_v53.json": "47da4f31624eeb89d436cb3363a3579f860bb1fa44ccee15109d5d8ec5c82e17",
    "tck_v0/fixtures_v54/corpus_manifest_v54.json": "79b769bc60514721e9f2f0c9f1cb70b92038dca3e697cd36630d787d4a6c473d",
    "tck_v0/fixtures_v54/strict_unicode_probes_v54.json": "262ec45eb3eb54549755511b8ef7e2cbf7b0a3c53c6d85af7dbe272ac7cd431f",
}


class PreflightDiagnosticError(RuntimeError):
    def __init__(self, code: str, message: str, *, details: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(message)
        self.code = code
        self.details = details or {}


def verify_pinned_artifacts(root: Path, expected_map: Dict[str, str] = PINNED_PRIOR_ARTIFACTS_V57) -> Dict[str, Any]:
    checked: Dict[str, str] = {}
    for rel, expected_sha in sorted(expected_map.items()):
        fp = root / rel
        if not fp.is_file():
            raise PreflightDiagnosticError(
                "MISSING_REQUIRED_FILE",
                f"Required release file is missing: {rel}",
                details={"missing_file": rel},
            )
        actual_sha = hashlib.sha256(fp.read_bytes()).hexdigest()
        if actual_sha != expected_sha:
            raise PreflightDiagnosticError(
                "SUBSTITUTED_ARTIFACT_SHA256",
                f"SHA-256 mismatch for {rel}: expected {expected_sha}, got {actual_sha}",
                details={"file": rel, "expected_sha256": expected_sha, "actual_sha256": actual_sha},
            )
        checked[rel] = actual_sha
    return {"verified_count": len(checked), "artifacts": checked}


def _run_py(root: Path, flags: Sequence[str], args: Sequence[str]) -> subprocess.CompletedProcess[str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if k in ("PATH", "SystemRoot", "SYSTEMROOT", "TEMP", "TMP", "TMPDIR", "HOME", "USERPROFILE", "LOCALAPPDATA")
    }
    env["PYTHONPATH"] = str(root)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, *flags, *args],
        cwd=str(root),
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


def _check(cond: bool, code: str, msg: str, details: Optional[Dict[str, Any]] = None) -> None:
    if not cond:
        raise PreflightDiagnosticError(code, msg, details=details)


def run_cli_cycle_under_flags(root: Path, flags: Tuple[str, ...]) -> Dict[str, Any]:
    mode = " ".join(flags)
    registry = root / "tck_v0" / "fixtures_v39" / "rev1_base_v39.json"
    _check(registry.is_file(), "MISSING_REQUIRED_FILE", f"Missing registry fixture: {registry}")

    with tempfile.TemporaryDirectory(prefix="tck_v57_cycle_") as td_str:
        td = Path(td_str)
        store = td / "store"

        # 1. preflight & version identity
        p_pre = _run_py(root, flags, ["-m", "tck_v0.cli_onboard_v55", "preflight"])
        _check(p_pre.returncode == 0, "CLI_PREFLIGHT_FAILED", f"[{mode}] preflight exit {p_pre.returncode}: {p_pre.stderr}")
        pre = json.loads(p_pre.stdout)
        _check(pre.get("cli_version") == "55.0.0", "VERSION_IDENTITY_MISMATCH", f"[{mode}] unexpected cli_version")
        _check(pre.get("stdlib_only") is True and pre.get("numpy_loaded") is False, "DEPENDENCY_IMPURITY", f"[{mode}] non-stdlib dep loaded")
        _check(pre.get("strict_v54_supported") is True, "UNSUPPORTED_V54", f"[{mode}] strict_v54_supported is not True")

        # 2. Create rev 1 (default 49.0.0)
        p_c = _run_py(root, flags, [
            "-m", "tck_v0.cli_onboard_v55", "publish",
            "--registry", str(registry), "--dest", str(store), "--idempotency-key", "k_v57_1",
        ])
        _check(p_c.returncode == 0, "CREATE_FAILED", f"[{mode}] rev1 publish failed: {p_c.stderr}")
        r1 = json.loads(p_c.stdout)
        _check(r1["revision"] == 1 and r1["effective_evaluator_version"] == "49.0.0", "CREATE_IDENTITY_MISMATCH", f"[{mode}] rev1 mismatch")

        # 3. Update rev 2 (explicit opt-in to 54.0.0) — simulate lost ACK by keeping key
        p_u = _run_py(root, flags, [
            "-m", "tck_v0.cli_onboard_v55", "publish",
            "--registry", str(registry), "--dest", str(store),
            "--evaluator-version", "54.0.0",
            "--expected-prior-hash", r1["active_state_hash"],
            "--expected-prior-revision", "1",
            "--expected-prior-commit-sha256", r1["commit_sha256"],
            "--idempotency-key", "k_v57_2",
        ])
        _check(p_u.returncode == 0, "UPDATE_FAILED", f"[{mode}] rev2 publish failed: {p_u.stderr}")
        r2 = json.loads(p_u.stdout)
        _check(r2["revision"] == 2 and r2["effective_evaluator_version"] == "54.0.0", "UPDATE_IDENTITY_MISMATCH", f"[{mode}] rev2 mismatch")

        # 4. Restart after interrupted acknowledgement (exact replay)
        p_rep = _run_py(root, flags, [
            "-m", "tck_v0.cli_onboard_v55", "publish",
            "--registry", str(registry), "--dest", str(store),
            "--evaluator-version", "54.0.0",
            "--expected-prior-hash", r1["active_state_hash"],
            "--expected-prior-revision", "1",
            "--expected-prior-commit-sha256", r1["commit_sha256"],
            "--idempotency-key", "k_v57_2",
        ])
        _check(p_rep.returncode == 0, "LOST_ACK_REPLAY_FAILED", f"[{mode}] replay failed: {p_rep.stderr}")
        rep = json.loads(p_rep.stdout)
        _check(
            rep["commit_outcome"] == "IDEMPOTENT_REPLAY" and rep["revision"] == 2 and rep["commit_id"] == r2["commit_id"],
            "LOST_ACK_REPLAY_MISMATCH",
            f"[{mode}] unexpected replay payload",
        )

        # 5. Changed-body retry with same idempotency_key (52.0.0 != 54.0.0)
        p_chg = _run_py(root, flags, [
            "-m", "tck_v0.cli_onboard_v55", "publish",
            "--registry", str(registry), "--dest", str(store),
            "--evaluator-version", "52.0.0",
            "--expected-prior-hash", r1["active_state_hash"],
            "--expected-prior-revision", "1",
            "--expected-prior-commit-sha256", r1["commit_sha256"],
            "--idempotency-key", "k_v57_2",
        ])
        _check(p_chg.returncode == 4, "CHANGED_BODY_RETRY_NOT_REJECTED", f"[{mode}] expected exit 4, got {p_chg.returncode}")

        # 6. Fresh read-active on rev 2
        p_ra = _run_py(root, flags, [
            "-m", "tck_v0.cli_onboard_v55", "read-active",
            "--dest", str(store), "--expected-evaluator-version", "54.0.0", "--expected-revision", "2",
        ])
        _check(p_ra.returncode == 0, "READ_ACTIVE_FAILED", f"[{mode}] read-active failed: {p_ra.stderr}")

        # 7. Malformed header under v54 via CLI dry-run
        bad_batch = td / "malformed_nbsp.json"
        bad_batch.write_text(
            json.dumps({
                "batch_id": "v57_malformed_nbsp",
                "fields": [{
                    "source_key": "pressure\xa0kpa",
                    "value_type": "float",
                    "unit": "kPa",
                    "nullable": False,
                    "schema_version": "v2",
                    "sample_value_pattern": "101.3",
                }],
            }),
            encoding="utf-8",
            newline="\n",
        )
        p_bad = _run_py(root, flags, [
            "-m", "tck_v0.cli_onboard_v55", "dry-run",
            "--dest", str(store), "--input", str(bad_batch), "--fail-on-reject",
        ])
        _check(p_bad.returncode == 1, "MALFORMED_HEADER_NOT_REJECTED", f"[{mode}] expected exit 1, got {p_bad.returncode}")
        bad_out = json.loads(p_bad.stdout)
        _check(bad_out["results"][0]["status"] == "REJECT", "MALFORMED_HEADER_STATUS_MISMATCH", f"[{mode}] expected REJECT")

        # 8. Explicit guarded correction via v56 in a fresh subprocess
        corr_script = (
            "import json\n"
            "from tck_v0.semantic_contract_v4 import UnlabeledFieldSpec\n"
            "from tck_v0.policy_conflict_audit_v56 import (\n"
            "    POLICY_VERSION_V56, ReviewedCorrectionRecordV56, apply_reviewed_correction_v56, spec_sha256_v56\n"
            ")\n"
            "orig = UnlabeledFieldSpec('pressure\\xa0kpa', 'float', 'kPa', False, 'v2', '101.3')\n"
            "corr = ReviewedCorrectionRecordV56(\n"
            "    policy_version=POLICY_VERSION_V56,\n"
            "    reviewer_id='preflight-v57',\n"
            "    audit_ticket='TCK-PRE-5701',\n"
            "    rationale='Explicit guarded correction test during release preflight.',\n"
            "    original_source_key=orig.source_key,\n"
            "    original_spec_sha256=spec_sha256_v56(orig),\n"
            "    corrected_source_key='pressure_kpa',\n"
            ")\n"
            "out = apply_reviewed_correction_v56([orig], target_index=0, correction=corr)\n"
            "print(json.dumps(out))\n"
        )
        p_corr = _run_py(root, flags, ["-c", corr_script])
        _check(p_corr.returncode == 0, "V56_CORRECTION_FAILED", f"[{mode}] v56 correction failed: {p_corr.stderr}")
        corr_out = json.loads(p_corr.stdout)
        _check(
            corr_out["before"]["status"] == "REJECT"
            and corr_out["after"]["status"] == "MAPPED"
            and corr_out["after"]["target"] == "pressure_kpa"
            and corr_out["original_preserved_immutable"] is True,
            "V56_CORRECTION_SEMANTICS_MISMATCH",
            f"[{mode}] unexpected v56 correction result",
        )

        # 9. Cross-evaluator rollback: refuse-ambiguous fails closed, pin-persisted restores rev 1
        p_rb_ref = _run_py(root, flags, [
            "-m", "tck_v0.cli_onboard_v55", "rollback",
            "--dest", str(store), "--expected-active-revision", "2", "--evaluator-policy", "refuse-ambiguous",
        ])
        _check(p_rb_ref.returncode == 2, "ROLLBACK_REFUSE_FAILED", f"[{mode}] expected exit 2, got {p_rb_ref.returncode}")

        p_rb_ok = _run_py(root, flags, [
            "-m", "tck_v0.cli_onboard_v55", "rollback",
            "--dest", str(store), "--expected-active-revision", "2", "--evaluator-policy", "pin-persisted",
        ])
        _check(p_rb_ok.returncode == 0, "ROLLBACK_FAILED", f"[{mode}] rollback failed: {p_rb_ok.stderr}")
        rb_out = json.loads(p_rb_ok.stdout)
        _check(
            rb_out["revision"] == 3 and rb_out["restored_revision"] == 1 and rb_out["effective_evaluator_version"] == "49.0.0",
            "ROLLBACK_IDENTITY_MISMATCH",
            f"[{mode}] unexpected rollback state",
        )

        p_ra3 = _run_py(root, flags, [
            "-m", "tck_v0.cli_onboard_v55", "read-active",
            "--dest", str(store), "--expected-evaluator-version", "49.0.0", "--expected-revision", "3",
        ])
        _check(p_ra3.returncode == 0, "POST_ROLLBACK_READ_FAILED", f"[{mode}] post-rollback read failed: {p_ra3.stderr}")

        # 10. Negative control inside cycle: substituted evaluator claim in commit pointer
        commit_path = store / "current_commit.json"
        tampered = json.loads(commit_path.read_text(encoding="utf-8"))
        tampered["effective_evaluator_version"] = "54.0.0"
        tampered["effective_evaluator_semantics"] = "identity_precedent_v37"
        commit_path.write_text(json.dumps(tampered, indent=2, sort_keys=True), encoding="utf-8", newline="\n")
        p_tamp = _run_py(root, flags, ["-m", "tck_v0.cli_onboard_v55", "read-active", "--dest", str(store)])
        _check(p_tamp.returncode == 6, "SUBSTITUTED_CLAIM_NOT_CAUGHT", f"[{mode}] expected exit 6, got {p_tamp.returncode}")

    return {"flags": mode, "ok": True, "steps_passed": 10}


def run_negative_controls(root: Path) -> Dict[str, Any]:
    results: Dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="tck_v57_neg_") as td_str:
        td = Path(td_str)

        # Control A: missing required file (do not copy strict_unicode_probes_v54.json)
        missing_root = td / "missing_copy"
        missing_target = "tck_v0/fixtures_v54/strict_unicode_probes_v54.json"
        for rel in PINNED_PRIOR_ARTIFACTS_V57:
            if rel == missing_target:
                continue
            dst = missing_root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(root / rel, dst)
        try:
            verify_pinned_artifacts(missing_root)
            raise PreflightDiagnosticError("NEGATIVE_CONTROL_FAILED", "Missing-file control unexpectedly passed.")
        except PreflightDiagnosticError as exc:
            _check(exc.code == "MISSING_REQUIRED_FILE", "NEGATIVE_CONTROL_WRONG_CODE", f"Expected MISSING_REQUIRED_FILE, got {exc.code}")
            results["missing_file_control"] = {"caught": True, "error_code": exc.code, "file": missing_target}

        # Control B: substituted evaluator file bytes
        sub_root = td / "substituted_copy"
        sub_target = "tck_v0/semantic_contract_v54.py"
        for rel in PINNED_PRIOR_ARTIFACTS_V57:
            dst = sub_root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            if rel == sub_target:
                dst.write_text("# substituted evaluator\n", encoding="utf-8", newline="\n")
            else:
                shutil.copy2(root / rel, dst)
        try:
            verify_pinned_artifacts(sub_root)
            raise PreflightDiagnosticError("NEGATIVE_CONTROL_FAILED", "Substituted-evaluator control unexpectedly passed.")
        except PreflightDiagnosticError as exc:
            _check(exc.code == "SUBSTITUTED_ARTIFACT_SHA256", "NEGATIVE_CONTROL_WRONG_CODE", f"Expected SUBSTITUTED_ARTIFACT_SHA256, got {exc.code}")
            results["substituted_evaluator_control"] = {"caught": True, "error_code": exc.code, "file": sub_target}

    return results


def run_release_preflight_v57(root: Path) -> Dict[str, Any]:
    pinned = verify_pinned_artifacts(root)
    cycle_bs = run_cli_cycle_under_flags(root, ("-B", "-S"))
    cycle_bso = run_cli_cycle_under_flags(root, ("-B", "-S", "-O"))
    neg = run_negative_controls(root)
    return {
        "ok": True,
        "preflight_version": PREFLIGHT_VERSION,
        "environment": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
        },
        "pinned_prior_artifacts": {"verified_count": pinned["verified_count"]},
        "subprocess_cycles": [cycle_bs, cycle_bso],
        "negative_controls": neg,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="tck-release-preflight-v57")
    parser.add_argument("--root", default=str(Path(__file__).resolve().parent.parent))
    args = parser.parse_args(argv)
    try:
        report = run_release_preflight_v57(Path(args.root).resolve())
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    except PreflightDiagnosticError as exc:
        print(
            json.dumps(
                {"ok": False, "error_code": exc.code, "error": str(exc), "details": exc.details},
                indent=2,
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
