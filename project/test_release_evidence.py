"""Read-only mutation checks for the standalone TCK evidence validator."""
from contextlib import redirect_stdout
from copy import deepcopy
from io import StringIO
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

CHECK = runpy.run_path(str(Path(__file__).resolve().with_name("check_release.py")))
load = CHECK["load"]


class EvidenceTests(unittest.TestCase):
    def test_archived_bytes(self):
        CHECK["check_archive"]()
        read = Path.read_bytes
        for name in ("linux-scale.json", "win-retry.log", "test_capacity.py"):
            def altered(path):
                return read(path) + (b" " if path.name == name else b"")

            with self.subTest(name=name), patch.object(Path, "read_bytes", altered):
                with self.assertRaisesRegex(ValueError, "archived evidence"):
                    CHECK["check_archive"]()

    def test_scale(self):
        for system in ("linux", "win"):
            source = load(system + "-scale.json")
            def validate(report):
                with redirect_stdout(StringIO()):
                    CHECK["check_scale"](report, system)

            validate(source)
            cases = [
                ("input digest", lambda r: r.update(head="0"*64)),
                ("input digest", lambda r: r.update(head=r["source_before"])),
                ("duplicate recovery pair", lambda r: r.update(pairs=[r["pairs"][0]]*5)),
                ("delivery sequence", lambda r: r["pairs"][0][1].update(status="PUBLISHED")),
                ("invalid timing", lambda r: r["pairs"][0][0].update(ns=0)),
                ("recovery differs", lambda r: r["pairs"][1][0].update(container="0"*64)),
                ("recovery differs", lambda r: r["pairs"][1][0].update(bytes=1)),
                ("retention accounting", lambda r: r["capped"][-1].update(renames=3)),
                ("pending contents changed", lambda r: r["legacy"][0].update(digest="0"*64)),
            ]
            for reason, mutate in cases:
                report = deepcopy(source)
                mutate(report["checkpoints"][-1])
                with self.subTest(system=system, reason=reason), self.assertRaisesRegex(ValueError, reason):
                    validate(report)

    def test_staging(self):
        for system in ("linux", "win"):
            source = load("staged-" + system + ".json")
            CHECK["check_stage"](source, system)
            for key, bad in (("platform", "win32" if system == "linux" else "linux"),
                             ("optimized", False), ("stray_file_refused", False),
                             ("interrupted_at", []), ("partial_ready_count", 1)):
                with self.subTest(system=system, key=key), self.assertRaisesRegex(ValueError, "staging control"):
                    CHECK["check_stage"]({**source, key: bad}, system)

    def test_windows_scenarios(self):
        source = load("v64-win.json")
        CHECK["check_v64"](source)
        sweep = "scenario_1_exhaustive_last_line_truncations"
        refusal = "scenario_2_adversarial_negative_controls"
        crash = "scenario_3_genuine_interrupted_append_and_recovery"
        cases = [
            ("truncation sweep", lambda s: s[sweep].update(offsets_range="0..5")),
            ("truncation sweep", lambda s: s[sweep]["cli_boundary_checks"]["k_592"].update(recovered_ok=False)),
            ("truncation sweep", lambda s: s[sweep].update(all_k_ge_1_rejected_by_inspectors=False)),
            ("refusal", lambda s: s[refusal]["cases"]["neg_4_unrelated_store_prefix"].update(dest_not_created=False)),
            ("refusal", lambda s: s[refusal]["cases"]["neg_5_in_place_refusal"].update(error_code="OTHER")),
            ("interruption", lambda s: s[crash].update(fresh_copy_all_inspectors_ok=False)),
            ("interruption", lambda s: s[crash].update(recovered_ticket="unrelated")),
            ("interruption", lambda s: s[crash].update(torn_store_recovery_zero_mutation=False)),
        ]
        for mode in source["modes"]:
            for reason, mutate in cases:
                report = deepcopy(source)
                mutate(report["modes"][mode]["scenarios"])
                with self.subTest(mode=mode, reason=reason), self.assertRaisesRegex(ValueError, reason):
                    CHECK["check_v64"](report)


if __name__ == "__main__":
    unittest.main()
