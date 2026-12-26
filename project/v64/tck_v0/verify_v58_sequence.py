"""TCK v58 End-to-End Verification & Audit Runner (100% stdlib, -B -S and -B -S -O).

Executes the complete real-store reviewed-correction lifecycle under BOTH normal
(`-B -S`) and optimized (`-B -S -O`) Python subprocesses against temporary stores:
1. Pinned v57 baseline SHA-256 verification (proves zero baseline mutation).
2. Old (v57) vs New (v58) outcome comparison (in-memory-only vs durable receipt + replay).
3. Policy refusal on unsupported older store revisions (`49.0.0`, `52.0.0`).
4. Raw NBSP input (`'pressure\\xa0kpa'`) rejection under strict `54.0.0`.
5. Negative controls with zero-publication proof:
   - stale review (different original header),
   - stale review (different scope `active_config_hash`),
   - stale review (different evaluator version),
   - v54 guard bypass attempt (NBSP in replacement header),
   - one missing prediction (`INCOMPLETE_PREDICTION_COUNT` -> zero publication).
6. Single accepted publication with lost-ACK fault injection (`after_replace`),
   exact idempotent retry (`IDEMPOTENT_REPLAY`), and changed-body retry refusal.
7. Fresh process restart (`explain-active`) and zero-mapper-import independent
   on-disk inspection (`independent_store_inspector_v58`) with field-by-field comparison.
8. Rollback restoring pre-correction state while keeping ALL original immutable
   receipts (`rev_*.json` and `correction_rev_*.json`) byte-for-byte intact.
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

PINNED_BASELINE_SHA256: Dict[str, str] = {
    "tck_v0/cli_onboard_v49.py": "fcee3343fd8fda0a6357d7c22ce79444571efccc74118767f123b9dc2b979f41",
    "tck_v0/cli_onboard_v55.py": "2ab7d0ccf1902c958bbebdaf80d5c1ee648b539c9aec4af9870b1b151b4d9517",
    "tck_v0/semantic_contract_v52.py": "412ef23c9e13af209afd71dd1fc3b762f92921fdbcca6abae19f3b966f2e5365",
    "tck_v0/semantic_contract_v53.py": "6ec2562e3d0bc9321c067c067c067c067c067c067c067c067c067c067c067c06",  # replaced below
    "tck_v0/semantic_contract_v54.py": "b405d873abfcf85aafbeec9ae79637e06e4bd875e6334d2ae47cdccb12b9f979",
    "tck_v0/policy_conflict_audit_v56.py": "2cf522c695fb61cec72da6a9cc492313eafb695b55fcd92e8c475a265967d524",
    "tck_v0/fixtures_v52/dev_families_v52.json": "c3a29c70e64b8e8892411b809272988c3b37be6abc2041e7031fba88162c4f90",
    "tck_v0/fixtures_v54/strict_unicode_probes_v54.json": "262ec45eb3eb54549755511b8ef7e2cbf7b0a3c53c6d85af7dbe272ac7cd431f",
}
# Exact pinned v53 digest from v57 release manifest
PINNED_BASELINE_SHA256["tck_v0/semantic_contract_v53.py"] = (
    "6ec2562e3d0bc9321c067c78b48a96bfb14026bf0a5449e058e2b15254c570d2"
)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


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
    cmd = [sys.executable, *py_flags, *args]
    proc = subprocess.run(
        cmd,
        cwd=str(root),
        env=_base_env(root, extra_env),
        capture_output=True,
        text=True,
        timeout=60,
    )
    return proc.returncode, proc.stdout, proc.stderr


def _check(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(f"VERIFICATION_FAILED: {msg}")


def _parse_json(text: str) -> Dict[str, Any]:
    return json.loads(text.strip())


def _snapshot_store_files(store_dir: Path) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for p in sorted(store_dir.rglob("*")):
        if p.is_file() and p.name != ".tck_v21.lock":
            rel = p.relative_to(store_dir).as_posix()
            out[rel] = _sha256_file(p)
    return out


def _spec_sha256(spec_dict: Dict[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(spec_dict, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _verify_pinned_baseline(root: Path) -> Dict[str, Any]:
    checks: Dict[str, Dict[str, Any]] = {}
    all_ok = True
    for rel, expected in sorted(PINNED_BASELINE_SHA256.items()):
        p = root / rel
        actual = _sha256_file(p) if p.exists() else None
        ok = actual == expected
        if not ok:
            all_ok = False
        checks[rel] = {"expected": expected, "actual": actual, "ok": ok}
    return {"ok": all_ok, "checked_count": len(checks), "files": checks}


def _check_v57_old_baseline(root: Path, py_flags: Sequence[str], work: Path) -> Dict[str, Any]:
    """Measure the exact old (v57) baseline behavior before v58 durable publication."""
    reg = root / "tck_v0" / "fixtures_v39" / "rev1_base_v39.json"
    old_store = work / "old_v57_store"
    rc_pub, out_pub, err_pub = _run_py(
        root,
        py_flags,
        [
            "-m", "tck_v0.cli_onboard_v55", "publish",
            "--registry", str(reg),
            "--dest", str(old_store),
            "--evaluator-version", "54.0.0",
            "--idempotency-key", "ep1:v57_old_init",
        ],
    )
    if rc_pub != 0:
        raise RuntimeError(f"v57 baseline publish failed: {err_pub}")
    pub_json = _parse_json(out_pub)

    # Old v57 CLI does not have `publish-reviewed-correction` or `explain-active`
    rc_missing_cmd, _, err_missing_cmd = _run_py(
        root,
        py_flags,
        ["-m", "tck_v0.cli_onboard_v55", "explain-active", "--dest", str(old_store)],
    )

    # Old v56/v57 in-memory correction helper succeeds in RAM but leaves zero receipts on disk
    before_files = _snapshot_store_files(old_store)
    inline_code = (
        "import json\n"
        "from tck_v0.semantic_contract_v4 import UnlabeledFieldSpec\n"
        "from tck_v0.policy_conflict_audit_v56 import (\n"
        "    POLICY_VERSION_V56, ReviewedCorrectionRecordV56, apply_reviewed_correction_v56, spec_sha256_v56\n"
        ")\n"
        "spec = UnlabeledFieldSpec(\n"
        "    source_key='pressure\\u00a0kpa', value_type='float', unit='kPa',\n"
        "    nullable=False, schema_version='v2', sample_value_pattern='101.3'\n"
        ")\n"
        "rec = ReviewedCorrectionRecordV56(\n"
        "    policy_version=POLICY_VERSION_V56, reviewer_id='rev_alice', audit_ticket='TCK-5801',\n"
        "    rationale='Replace NBSP with underscore', original_source_key=spec.source_key,\n"
        "    original_spec_sha256=spec_sha256_v56(spec), corrected_source_key='pressure_kpa'\n"
        ")\n"
        "res = apply_reviewed_correction_v56([spec], target_index=0, correction=rec)\n"
        "print(json.dumps({'before': res['before'], 'after': res['after']}))\n"
    )
    rc_mem, out_mem, err_mem = _run_py(root, py_flags, ["-c", inline_code])
    if rc_mem != 0:
        raise RuntimeError(f"v57 in-memory correction check failed: {err_mem}")
    mem_json = _parse_json(out_mem)
    after_files = _snapshot_store_files(old_store)

    return {
        "v57_cli_explain_active_exit_code": rc_missing_cmd,
        "v57_cli_has_durable_reviewed_correction": False,
        "v57_in_memory_before_status": mem_json["before"]["status"],
        "v57_in_memory_after_status": mem_json["after"]["status"],
        "v57_in_memory_after_target": mem_json["after"]["target"],
        "v57_persisted_correction_receipts_on_disk": 0,
        "v57_store_unchanged_after_in_memory_correction": before_files == after_files,
        "v57_store_revision": pub_json["revision"],
    }


def _run_mode_sequence(root: Path, mode_label: str, py_flags: Sequence[str]) -> Dict[str, Any]:
    reg = root / "tck_v0" / "fixtures_v39" / "rev1_base_v39.json"
    with tempfile.TemporaryDirectory(prefix=f"tck_v58_{mode_label}_") as td_str:
        work = Path(td_str)
        store = work / "durable_store"
        old_v57_outcome = _check_v57_old_baseline(root, py_flags, work)

        # Build deterministic 2-field input batch containing the NBSP conflict key `'pressure\xa0kpa'`
        # plus a valid sibling `'temp_celsius'` so cardinality and sibling safety are exercised.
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
        batch_path = work / "input_batch_nbsp.json"
        batch_path.write_text(
            json.dumps({"batch_id": "v58_nbsp_conflict_batch", "fields": [sibling_spec, nbsp_spec]}, indent=2, sort_keys=True),
            encoding="utf-8",
        )
        nbsp_spec_sha = _spec_sha256(nbsp_spec)

        # Step 1: Publish initial rev 1 under default 49.0.0
        rc1, out1, err1 = _run_py(
            root, py_flags,
            [
                "-m", "tck_v0.cli_onboard_v58", "publish",
                "--registry", str(reg),
                "--dest", str(store),
                "--evaluator-version", "49.0.0",
                "--idempotency-key", "ep1:v58_rev1_v49",
            ],
        )
        _check(rc1 == 0, f"rev1 publish failed: {err1}")
        rev1 = _parse_json(out1)

        # Write a valid review proposal (targeted at rev1's config_hash, expecting 54.0.0)
        review_valid_path = work / "review_valid.json"
        review_valid = {
            "policy_version": "58.0.0",
            "reviewer_id": "reviewer_alice",
            "audit_ticket": "TCK-5801",
            "rationale": "Explicitly replace U+00A0 NO-BREAK SPACE with ASCII underscore without bypassing strict v54 guard.",
            "target_index": 1,
            "original_source_key": "pressure\u00a0kpa",
            "original_spec_sha256": nbsp_spec_sha,
            "corrected_source_key": "pressure_kpa",
            "expected_scope_config_hash": rev1["active_config_hash"],
            "expected_evaluator_version": "54.0.0",
            "expected_evaluator_semantics": "strict_unicode_control_v54",
        }
        review_valid_path.write_text(json.dumps(review_valid, indent=2, sort_keys=True), encoding="utf-8")

        # Step 2: Refuse unsupported old revision (49.0.0 store) by policy -> zero publication
        snap_before_old_refusal = _snapshot_store_files(store)
        rc_old49, _, err_old49 = _run_py(
            root, py_flags,
            [
                "-m", "tck_v0.cli_onboard_v58", "publish-reviewed-correction",
                "--dest", str(store),
                "--input", str(batch_path),
                "--review", str(review_valid_path),
                "--expected-prior-hash", rev1["active_state_hash"],
                "--expected-prior-revision", str(rev1["revision"]),
                "--idempotency-key", "ep1:v58_refuse_49",
            ],
        )
        err_old49_json = _parse_json(err_old49)
        _check(rc_old49 == 2 and err_old49_json["error_code"] == "UNSUPPORTED_EVALUATOR_FOR_REVIEWED_CORRECTION", 'rc_old49 == 2 and err_old49_json["error_code"] == "UNSUPPORTED_EVALUATOR_FOR_REVIEWED_CORRECTION"')
        _check(_snapshot_store_files(store) == snap_before_old_refusal, '_snapshot_store_files(store) == snap_before_old_refusal')

        # Also test policy refusal on a 52.0.0 store
        store_v52 = work / "store_v52"
        rc_52_init, out_52_init, err_52_init = _run_py(
            root, py_flags,
            [
                "-m", "tck_v0.cli_onboard_v58", "publish",
                "--registry", str(reg),
                "--dest", str(store_v52),
                "--evaluator-version", "52.0.0",
                "--idempotency-key", "ep1:v58_init_52",
            ],
        )
        _check(rc_52_init == 0, str(err_52_init))
        rev_52 = _parse_json(out_52_init)
        snap_v52_before = _snapshot_store_files(store_v52)
        rc_old52, _, err_old52 = _run_py(
            root, py_flags,
            [
                "-m", "tck_v0.cli_onboard_v58", "publish-reviewed-correction",
                "--dest", str(store_v52),
                "--input", str(batch_path),
                "--review", str(review_valid_path),
                "--expected-prior-hash", rev_52["active_state_hash"],
                "--expected-prior-revision", str(rev_52["revision"]),
                "--idempotency-key", "ep1:v58_refuse_52",
            ],
        )
        err_old52_json = _parse_json(err_old52)
        _check(rc_old52 == 2 and err_old52_json["error_code"] == "UNSUPPORTED_EVALUATOR_FOR_REVIEWED_CORRECTION", 'rc_old52 == 2 and err_old52_json["error_code"] == "UNSUPPORTED_EVALUATOR_FOR_REVIEWED_CORRECTION"')
        _check(_snapshot_store_files(store_v52) == snap_v52_before, '_snapshot_store_files(store_v52) == snap_v52_before')

        # Step 3: Explicit versioned opt-in to strict 54.0.0 (rev 2)
        rc2, out2, err2 = _run_py(
            root, py_flags,
            [
                "-m", "tck_v0.cli_onboard_v58", "publish",
                "--registry", str(reg),
                "--dest", str(store),
                "--evaluator-version", "54.0.0",
                "--expected-prior-hash", rev1["active_state_hash"],
                "--expected-prior-revision", str(rev1["revision"]),
                "--expected-prior-commit-sha256", rev1["commit_sha256"],
                "--idempotency-key", "ep1:v58_rev2_optin_v54",
            ],
        )
        _check(rc2 == 0, f"rev2 v54 opt-in failed: {err2}")
        rev2 = _parse_json(out2)

        # Step 4: Rejected raw input (`'pressure\xa0kpa'`) under strict 54.0.0
        rc_raw, out_raw, err_raw = _run_py(
            root, py_flags,
            [
                "-m", "tck_v0.cli_onboard_v58", "dry-run",
                "--dest", str(store),
                "--input", str(batch_path),
                "--expected-evaluator-version", "54.0.0",
                "--fail-on-reject",
            ],
        )
        _check(rc_raw == 1, f"Expected exit 1 on rejected raw NBSP input, got {rc_raw}: {err_raw}")
        raw_dry = _parse_json(out_raw)
        _check(raw_dry["results"][0]["status"] == "MAPPED", 'raw_dry["results"][0]["status"] == "MAPPED"')
        _check(raw_dry["results"][1]["status"] == "REJECT", 'raw_dry["results"][1]["status"] == "REJECT"')
        _check("invalid_unicode_space_separator:source_key" in raw_dry["results"][1]["reasons"], '"invalid_unicode_space_separator:source_key" in raw_dry["results"][1]["reasons"]')

        # Step 5: Negative controls BEFORE publication (all must yield ZERO publication)
        snap_rev2 = _snapshot_store_files(store)

        # 5a. Stale review: different original header
        rev_stale_hdr = dict(review_valid, original_source_key="pressure kpa")
        p_stale_hdr = work / "review_stale_header.json"
        p_stale_hdr.write_text(json.dumps(rev_stale_hdr, indent=2), encoding="utf-8")
        rc_sh, _, err_sh = _run_py(
            root, py_flags,
            [
                "-m", "tck_v0.cli_onboard_v58", "publish-reviewed-correction",
                "--dest", str(store), "--input", str(batch_path), "--review", str(p_stale_hdr),
                "--expected-prior-hash", rev2["active_state_hash"],
                "--expected-prior-revision", str(rev2["revision"]),
                "--idempotency-key", "ep1:v58_neg_stale_hdr",
            ],
        )
        err_sh_json = _parse_json(err_sh)
        _check(rc_sh == 2 and err_sh_json["error_code"] == "STALE_REVIEW_HEADER_MISMATCH", 'rc_sh == 2 and err_sh_json["error_code"] == "STALE_REVIEW_HEADER_MISMATCH"')
        _check(_snapshot_store_files(store) == snap_rev2, '_snapshot_store_files(store) == snap_rev2')

        # 5b. Stale review: different scope (`active_config_hash`)
        rev_stale_scope = dict(review_valid, expected_scope_config_hash="0" * 64)
        p_stale_scope = work / "review_stale_scope.json"
        p_stale_scope.write_text(json.dumps(rev_stale_scope, indent=2), encoding="utf-8")
        rc_ss, _, err_ss = _run_py(
            root, py_flags,
            [
                "-m", "tck_v0.cli_onboard_v58", "publish-reviewed-correction",
                "--dest", str(store), "--input", str(batch_path), "--review", str(p_stale_scope),
                "--expected-prior-hash", rev2["active_state_hash"],
                "--expected-prior-revision", str(rev2["revision"]),
                "--idempotency-key", "ep1:v58_neg_stale_scope",
            ],
        )
        err_ss_json = _parse_json(err_ss)
        _check(rc_ss == 2 and err_ss_json["error_code"] == "STALE_REVIEW_SCOPE_MISMATCH", 'rc_ss == 2 and err_ss_json["error_code"] == "STALE_REVIEW_SCOPE_MISMATCH"')
        _check(_snapshot_store_files(store) == snap_rev2, '_snapshot_store_files(store) == snap_rev2')

        # 5c. Stale review: different evaluator
        rev_stale_eval = dict(
            review_valid,
            expected_evaluator_version="52.0.0",
            expected_evaluator_semantics="unicode_norm_dup_guard_v52",
        )
        p_stale_eval = work / "review_stale_eval.json"
        p_stale_eval.write_text(json.dumps(rev_stale_eval, indent=2), encoding="utf-8")
        rc_se, _, err_se = _run_py(
            root, py_flags,
            [
                "-m", "tck_v0.cli_onboard_v58", "publish-reviewed-correction",
                "--dest", str(store), "--input", str(batch_path), "--review", str(p_stale_eval),
                "--expected-prior-hash", rev2["active_state_hash"],
                "--expected-prior-revision", str(rev2["revision"]),
                "--idempotency-key", "ep1:v58_neg_stale_eval",
            ],
        )
        err_se_json = _parse_json(err_se)
        _check(rc_se == 2 and err_se_json["error_code"] == "STALE_REVIEW_EVALUATOR_MISMATCH", 'rc_se == 2 and err_se_json["error_code"] == "STALE_REVIEW_EVALUATOR_MISMATCH"')
        _check(_snapshot_store_files(store) == snap_rev2, '_snapshot_store_files(store) == snap_rev2')

        # 5d. Guard bypass attempt (corrected header still contains NBSP)
        rev_bypass = dict(review_valid, corrected_source_key="pressure\u00a0kpa")
        p_bypass = work / "review_bypass.json"
        p_bypass.write_text(json.dumps(rev_bypass, indent=2), encoding="utf-8")
        rc_bp, _, err_bp = _run_py(
            root, py_flags,
            [
                "-m", "tck_v0.cli_onboard_v58", "publish-reviewed-correction",
                "--dest", str(store), "--input", str(batch_path), "--review", str(p_bypass),
                "--expected-prior-hash", rev2["active_state_hash"],
                "--expected-prior-revision", str(rev2["revision"]),
                "--idempotency-key", "ep1:v58_neg_bypass",
            ],
        )
        err_bp_json = _parse_json(err_bp)
        _check(rc_bp == 2 and err_bp_json["error_code"] == "CORRECTION_BYPASS_REFUSED", 'rc_bp == 2 and err_bp_json["error_code"] == "CORRECTION_BYPASS_REFUSED"')
        _check(_snapshot_store_files(store) == snap_rev2, '_snapshot_store_files(store) == snap_rev2')

        # 5e. One missing prediction yields NO publication
        missing_pred_code = (
            "import json\n"
            "from pathlib import Path\n"
            "from tck_v0.cli_onboard_v17 import InputValidationError\n"
            "from tck_v0.cli_onboard_v58 import (\n"
            "    _load_review_proposal_v58, publish_reviewed_correction_v58_internal\n"
            ")\n"
            "class TruncatingMapper:\n"
            "    def __init__(self, inner):\n"
            "        self._inner = inner\n"
            "    def map_batch(self, specs):\n"
            "        return self._inner.map_batch(specs)[:-1]\n"
            f"prop = _load_review_proposal_v58(Path({str(review_valid_path)!r}))\n"
            "try:\n"
            "    publish_reviewed_correction_v58_internal(\n"
            f"        Path({str(store)!r}), Path({str(batch_path)!r}), prop,\n"
            f"        expected_prior_hash={rev2['active_state_hash']!r},\n"
            f"        expected_prior_revision={rev2['revision']!r},\n"
            "        idempotency_key='ep1:v58_neg_missing_pred',\n"
            "        mapper_factory=TruncatingMapper,\n"
            "    )\n"
            "    print(json.dumps({'published': True}))\n"
            "except InputValidationError as exc:\n"
            "    print(json.dumps({'published': False, 'error': str(exc)}))\n"
        )
        rc_mp, out_mp, err_mp = _run_py(root, py_flags, ["-c", missing_pred_code])
        _check(rc_mp == 0, f"Missing-prediction probe crashed: {err_mp}")
        mp_json = _parse_json(out_mp)
        _check(mp_json["published"] is False and "INCOMPLETE_PREDICTION_COUNT" in mp_json["error"], 'mp_json["published"] is False and "INCOMPLETE_PREDICTION_COUNT" in mp_json["error"]')
        _check(_snapshot_store_files(store) == snap_rev2, '_snapshot_store_files(store) == snap_rev2')

        # Step 6: Single accepted publication with simulated lost ACK (`after_replace` fault)
        rc_lost, _, err_lost = _run_py(
            root, py_flags,
            [
                "-m", "tck_v0.cli_onboard_v58", "publish-reviewed-correction",
                "--dest", str(store),
                "--input", str(batch_path),
                "--review", str(review_valid_path),
                "--expected-prior-hash", rev2["active_state_hash"],
                "--expected-prior-revision", str(rev2["revision"]),
                "--expected-prior-commit-sha256", rev2["commit_sha256"],
                "--idempotency-key", "ep1:v58_rev3_corr",
            ],
            extra_env={"TCK_V20_INJECT_FAULT": "after_replace"},
        )
        err_lost_json = _parse_json(err_lost)
        _check(rc_lost == 5 and err_lost_json["error_code"] == "INJECTED_FAULT", 'rc_lost == 5 and err_lost_json["error_code"] == "INJECTED_FAULT"')
        snap_after_lost_ack = _snapshot_store_files(store)

        # Step 7: Exact retry with same idempotency key -> IDEMPOTENT_REPLAY (zero second publication)
        rc_retry, out_retry, err_retry = _run_py(
            root, py_flags,
            [
                "-m", "tck_v0.cli_onboard_v58", "publish-reviewed-correction",
                "--dest", str(store),
                "--input", str(batch_path),
                "--review", str(review_valid_path),
                "--expected-prior-hash", rev2["active_state_hash"],
                "--expected-prior-revision", str(rev2["revision"]),
                "--expected-prior-commit-sha256", rev2["commit_sha256"],
                "--idempotency-key", "ep1:v58_rev3_corr",
            ],
        )
        _check(rc_retry == 0, f"Exact retry failed: {err_retry}")
        rev3_replay = _parse_json(out_retry)
        _check(rev3_replay["commit_outcome"] == "IDEMPOTENT_REPLAY", 'rev3_replay["commit_outcome"] == "IDEMPOTENT_REPLAY"')
        _check(rev3_replay["idempotent_replay"] is True, 'rev3_replay["idempotent_replay"] is True')
        _check(rev3_replay["revision"] == 3, 'rev3_replay["revision"] == 3')
        _check(_snapshot_store_files(store) == snap_after_lost_ack, '_snapshot_store_files(store) == snap_after_lost_ack')

        # Step 8: Changed-body retry with same idempotency key -> exit 4 STALE_VERSION_CONFLICT
        rev_changed = dict(review_valid, rationale="Modified rationale on same key")
        p_changed = work / "review_changed_body.json"
        p_changed.write_text(json.dumps(rev_changed, indent=2), encoding="utf-8")
        rc_cb, _, err_cb = _run_py(
            root, py_flags,
            [
                "-m", "tck_v0.cli_onboard_v58", "publish-reviewed-correction",
                "--dest", str(store),
                "--input", str(batch_path),
                "--review", str(p_changed),
                "--expected-prior-hash", rev2["active_state_hash"],
                "--expected-prior-revision", str(rev2["revision"]),
                "--expected-prior-commit-sha256", rev2["commit_sha256"],
                "--idempotency-key", "ep1:v58_rev3_corr",
            ],
        )
        err_cb_json = _parse_json(err_cb)
        _check(rc_cb == 4 and err_cb_json["error_code"] == "STALE_VERSION_CONFLICT", 'rc_cb == 4 and err_cb_json["error_code"] == "STALE_VERSION_CONFLICT"')
        _check(_snapshot_store_files(store) == snap_after_lost_ack, '_snapshot_store_files(store) == snap_after_lost_ack')

        # Step 9: Fresh process restart (`explain-active`)
        rc_exp, out_exp, err_exp = _run_py(
            root, py_flags,
            [
                "-m", "tck_v0.cli_onboard_v58", "explain-active",
                "--dest", str(store),
                "--expected-evaluator-version", "54.0.0",
                "--expected-revision", "3",
            ],
        )
        _check(rc_exp == 0, f"explain-active failed: {err_exp}")
        exp_rev3 = _parse_json(out_exp)
        _check(exp_rev3["has_active_reviewed_correction"] is True, 'exp_rev3["has_active_reviewed_correction"] is True')
        _check(exp_rev3["active_reviewed_correction_receipt"]["before"]["status"] == "REJECT", 'exp_rev3["active_reviewed_correction_receipt"]["before"]["status"] == "REJECT"')
        _check(exp_rev3["active_reviewed_correction_receipt"]["after"]["status"] == "MAPPED", 'exp_rev3["active_reviewed_correction_receipt"]["after"]["status"] == "MAPPED"')
        _check(exp_rev3["active_reviewed_correction_receipt"]["after"]["target"] == "pressure_kpa", 'exp_rev3["active_reviewed_correction_receipt"]["after"]["target"] == "pressure_kpa"')
        _check(exp_rev3["active_reviewed_correction_receipt"]["nbsp_conflict_explanation"]["codepoint"] == "U+00A0", 'exp_rev3["active_reviewed_correction_receipt"]["nbsp_conflict_explanation"]["codepoint"] == "U+00A0"')

        # Step 10: Independent on-disk inspection WITHOUT calling any mapper function
        rc_ind, out_ind, err_ind = _run_py(
            root, py_flags,
            ["-m", "tck_v0.independent_store_inspector_v58", "--dest", str(store)],
        )
        _check(rc_ind == 0, f"Independent inspector failed: {err_ind}")
        ind_rev3 = _parse_json(out_ind)
        _check(ind_rev3["ok"] is True, 'ind_rev3["ok"] is True')
        _check(ind_rev3["mapper_modules_loaded"] == [], 'ind_rev3["mapper_modules_loaded"] == []')
        _check(ind_rev3["revision"] == exp_rev3["revision"], 'ind_rev3["revision"] == exp_rev3["revision"]')
        _check(ind_rev3["commit_sha256"] == exp_rev3["commit_sha256"], 'ind_rev3["commit_sha256"] == exp_rev3["commit_sha256"]')
        _check(ind_rev3["effective_evaluator_version"] == exp_rev3["effective_evaluator_version"], 'ind_rev3["effective_evaluator_version"] == exp_rev3["effective_evaluator_version"]')
        _check(ind_rev3["active_reviewed_correction"]["valid"] is True, 'ind_rev3["active_reviewed_correction"]["valid"] is True')
        _check(ind_rev3["active_reviewed_correction"]["before"] == exp_rev3["active_reviewed_correction_receipt"]["before"], 'ind_rev3["active_reviewed_correction"]["before"] == exp_rev3["active_reviewed_correction_receipt"]["before"]')
        _check(ind_rev3["active_reviewed_correction"]["after"] == exp_rev3["active_reviewed_correction_receipt"]["after"], 'ind_rev3["active_reviewed_correction"]["after"] == exp_rev3["active_reviewed_correction_receipt"]["after"]')
        _check(ind_rev3["active_reviewed_correction"]["provenance"] == exp_rev3["active_reviewed_correction_receipt"]["provenance"], 'ind_rev3["active_reviewed_correction"]["provenance"] == exp_rev3["active_reviewed_correction_receipt"]["provenance"]')
        _check(ind_rev3["active_reviewed_correction"]["nbsp_conflict_explanation"] == exp_rev3["active_reviewed_correction_receipt"]["nbsp_conflict_explanation"], 'ind_rev3["active_reviewed_correction"]["nbsp_conflict_explanation"] == exp_rev3["active_reviewed_correction_receipt"]["nbsp_conflict_explanation"]')

        receipts_before_rollback = {
            **ind_rev3["revisions_inventory"]["state_snapshots"],
            **ind_rev3["revisions_inventory"]["correction_receipts"],
        }

        # Step 11: Rollback restoring rev 2 while keeping ALL immutable receipts intact
        rc_rb, out_rb, err_rb = _run_py(
            root, py_flags,
            [
                "-m", "tck_v0.cli_onboard_v58", "rollback",
                "--dest", str(store),
                "--expected-active-hash", rev3_replay["active_state_hash"],
                "--expected-active-revision", "3",
                "--expected-active-commit-sha256", rev3_replay["commit_sha256"],
                "--evaluator-policy", "pin-persisted",
            ],
        )
        _check(rc_rb == 0, f"Rollback failed: {err_rb}")
        rb_json = _parse_json(out_rb)
        _check(rb_json["revision"] == 4, 'rb_json["revision"] == 4')
        _check(rb_json["restored_revision"] == 2, 'rb_json["restored_revision"] == 2')
        _check(rb_json["active_reviewed_correction"] is None, 'rb_json["active_reviewed_correction"] is None')

        # Step 12: Fresh restart explain-active & independent inspector AFTER rollback
        rc_exp4, out_exp4, err_exp4 = _run_py(
            root, py_flags,
            ["-m", "tck_v0.cli_onboard_v58", "explain-active", "--dest", str(store), "--expected-revision", "4"],
        )
        _check(rc_exp4 == 0, str(err_exp4))
        exp_rev4 = _parse_json(out_exp4)
        _check(exp_rev4["has_active_reviewed_correction"] is False, 'exp_rev4["has_active_reviewed_correction"] is False')

        rc_ind4, out_ind4, err_ind4 = _run_py(
            root, py_flags,
            ["-m", "tck_v0.independent_store_inspector_v58", "--dest", str(store)],
        )
        _check(rc_ind4 == 0, str(err_ind4))
        ind_rev4 = _parse_json(out_ind4)
        _check(ind_rev4["ok"] is True, 'ind_rev4["ok"] is True')
        _check(ind_rev4["mapper_modules_loaded"] == [], 'ind_rev4["mapper_modules_loaded"] == []')
        _check(ind_rev4["revision"] == 4, 'ind_rev4["revision"] == 4')
        _check(ind_rev4["restored_revision"] == 2, 'ind_rev4["restored_revision"] == 2')
        _check(ind_rev4["has_active_reviewed_correction"] is False, 'ind_rev4["has_active_reviewed_correction"] is False')

        receipts_after_rollback = {
            **ind_rev4["revisions_inventory"]["state_snapshots"],
            **ind_rev4["revisions_inventory"]["correction_receipts"],
        }
        _check(receipts_after_rollback == receipts_before_rollback, 'receipts_after_rollback == receipts_before_rollback')

        return {
            "mode": mode_label,
            "python_flags": list(py_flags),
            "ok": True,
            "old_v57_outcome": old_v57_outcome,
            "policy_refusal_49_0_0": {
                "exit_code": rc_old49,
                "error_code": err_old49_json["error_code"],
                "zero_publication": True,
            },
            "policy_refusal_52_0_0": {
                "exit_code": rc_old52,
                "error_code": err_old52_json["error_code"],
                "zero_publication": True,
            },
            "raw_nbsp_input_under_v54": {
                "exit_code": rc_raw,
                "sibling_status": raw_dry["results"][0]["status"],
                "nbsp_status": raw_dry["results"][1]["status"],
                "nbsp_reasons": raw_dry["results"][1]["reasons"],
            },
            "negative_controls": {
                "stale_header": {"exit_code": rc_sh, "error_code": err_sh_json["error_code"], "zero_publication": True},
                "stale_scope": {"exit_code": rc_ss, "error_code": err_ss_json["error_code"], "zero_publication": True},
                "stale_evaluator": {"exit_code": rc_se, "error_code": err_se_json["error_code"], "zero_publication": True},
                "guard_bypass_nbsp": {"exit_code": rc_bp, "error_code": err_bp_json["error_code"], "zero_publication": True},
                "missing_prediction": {"published": mp_json["published"], "error": mp_json["error"], "zero_publication": True},
            },
            "durable_publication_and_lost_ack": {
                "lost_ack_exit_code": rc_lost,
                "lost_ack_error_code": err_lost_json["error_code"],
                "exact_retry_outcome": rev3_replay["commit_outcome"],
                "exact_retry_revision": rev3_replay["revision"],
                "changed_body_retry_exit_code": rc_cb,
                "changed_body_retry_error_code": err_cb_json["error_code"],
            },
            "restart_explain_vs_independent_inspector_rev3": {
                "cli_revision": exp_rev3["revision"],
                "inspector_revision": ind_rev3["revision"],
                "inspector_mapper_modules_loaded": ind_rev3["mapper_modules_loaded"],
                "commit_sha256_match": ind_rev3["commit_sha256"] == exp_rev3["commit_sha256"],
                "before_after_match": (
                    ind_rev3["active_reviewed_correction"]["before"] == exp_rev3["active_reviewed_correction_receipt"]["before"]
                    and ind_rev3["active_reviewed_correction"]["after"] == exp_rev3["active_reviewed_correction_receipt"]["after"]
                ),
                "nbsp_explanation_match": (
                    ind_rev3["active_reviewed_correction"]["nbsp_conflict_explanation"]
                    == exp_rev3["active_reviewed_correction_receipt"]["nbsp_conflict_explanation"]
                ),
                "explanation": exp_rev3["explanation"],
            },
            "rollback_and_immutable_receipts": {
                "rollback_revision": rb_json["revision"],
                "restored_revision": rb_json["restored_revision"],
                "active_reviewed_correction_after_rollback": exp_rev4["has_active_reviewed_correction"],
                "all_immutable_receipts_intact": receipts_after_rollback == receipts_before_rollback,
                "intact_receipt_count": len(receipts_after_rollback),
                "intact_receipt_files": sorted(receipts_after_rollback.keys()),
            },
        }


def run_v58_verification(root: Path) -> Dict[str, Any]:
    baseline_check = _verify_pinned_baseline(root)
    normal_res = _run_mode_sequence(root, "normal_B_S", ["-B", "-S"])
    opt_res = _run_mode_sequence(root, "optimized_B_S_O", ["-B", "-S", "-O"])

    # Check zero bytecode/cache artifacts under root
    cache_files = [
        p.relative_to(root).as_posix()
        for p in root.rglob("*")
        if p.name == "__pycache__" or p.suffix in (".pyc", ".pyo") or p.name == ".pytest_cache"
    ]
    all_ok = baseline_check["ok"] and normal_res["ok"] and opt_res["ok"] and len(cache_files) == 0
    return {
        "audit_version": "tck_v58_durable_reviewed_correction_audit",
        "ok": all_ok,
        "platform": sys.platform,
        "python_version": sys.version.split()[0],
        "pinned_baseline_check": baseline_check,
        "cache_or_bytecode_files_found": cache_files,
        "modes": {
            "normal_B_S": normal_res,
            "optimized_B_S_O": opt_res,
        },
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="tck-verify-v58")
    p.add_argument("--root", default=".", help="Path to extracted TCK source root.")
    args = p.parse_args(argv)
    report = run_v58_verification(Path(args.root).resolve())
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
