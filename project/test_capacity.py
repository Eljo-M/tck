"""Admission limits and head selection for offline recoveries on disposable inputs."""
from concurrent.futures import ThreadPoolExecutor
import errno
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import recover_once as api
from staged_checks import build, upstream
from test_recovery import HERE, PY


class Admission(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.space = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.space.cleanup)
        cls.root = Path(cls.space.name)
        cls.src = build(cls.root)
        journal = cls.src/"committed_history.jsonl"
        cls.gold = journal.read_bytes()
        journal.write_bytes(cls.gold[:-23])
        cls.before = api.records(cls.src)
        cls.key = api.source_id(cls.before)
        cls.head = cls.before["current_commit.json"]
        cls.size = sum(p.stat().st_size for p in cls.src.rglob("*") if p.is_file())

    def setUp(self):
        self.out = self.root/self._testMethodName
        self.out.mkdir()

    def tearDown(self):
        self.assertEqual(api.records(self.src), self.before)

    def recover(self, **options):
        store, status = api.recover_once(self.src, self.out, self.key, **options)
        self.assertEqual((store/"committed_history.jsonl").read_bytes(), self.gold)
        return status

    def test_preflight_exact_boundary(self):
        free = SimpleNamespace(free=self.size+19)
        with patch.object(api.shutil,"disk_usage",return_value=free):
            with self.assertRaisesRegex(ValueError,"insufficient"):
                self.recover(reserve_bytes=20)
            self.assertFalse(list(self.out.iterdir()))
            self.assertEqual(self.recover(reserve_bytes=19), "PUBLISHED")
            free.free = 0
            self.assertEqual(self.recover(reserve_bytes=20), "REUSED")

    def test_full_after_first_write_retains_partial_copy(self):
        write = upstream._write_fsync
        def fail_after_write(path,data):
            write(path,data)
            raise OSError(errno.ENOSPC, "simulated full disk")
        with patch.object(upstream,"_write_fsync",fail_after_write):
            with self.assertRaises(OSError) as ex:
                self.recover(max_pending=2)
        self.assertEqual(ex.exception.errno,errno.ENOSPC)
        self.assertFalse(list(self.out.glob("ready-*")))
        partial, = self.out.iterdir()
        before = api.records(partial)
        self.assertTrue(any(before.values()))
        self.assertEqual(self.recover(max_pending=2),"PUBLISHED")
        self.assertEqual(before,api.records(partial))

    def test_repeated_failures_stop_at_limit(self):
        with patch.object(Path,"rename",side_effect=OSError("synthetic failure")):
            for _ in range(2):
                with self.assertRaises(OSError):
                    self.recover(max_pending=2)
        snapshot = api.records(self.out)
        with self.assertRaisesRegex(ValueError,"capacity"):
            self.recover(max_pending=2)
        self.assertEqual(len(list(self.out.iterdir())),2)
        self.assertEqual(api.records(self.out),snapshot)

    def test_invalid_input_does_not_consume_empty_slot(self):
        import shutil
        broken = self.root/"broken"
        shutil.copytree(self.src, broken)
        journal = broken/"committed_history.jsonl"
        journal.write_bytes(journal.read_bytes()[:-1]+b"?")
        before = api.records(broken)
        for _ in range(3):
            with self.assertRaises(api.HistoryRecoveryRefusedError) as exc:
                api.recover_once(broken,self.out,api.source_id(before),max_pending=1)
            self.assertEqual(exc.exception.error_code,"TAIL_PREFIX_MISMATCH")
            self.assertEqual(api.records(broken),before)
            self.assertFalse(list(self.out.iterdir()))
        self.assertEqual(self.recover(max_pending=1),"PUBLISHED")

    def test_refusal_after_writing_preserves_evidence(self):
        def reject_after_write(source,store):
            store.mkdir()
            (store/"evidence").write_bytes(b"retained")
            raise api.HistoryRecoveryRefusedError("late failure",error_code="LATE")
        with patch.object(api,"recover_history_to_fresh_copy_v64",reject_after_write):
            with self.assertRaisesRegex(api.HistoryRecoveryRefusedError,"late failure"):
                self.recover(max_pending=1)
        slot, = self.out.iterdir()
        self.assertEqual((slot/"store"/"evidence").read_bytes(),b"retained")
        with self.assertRaisesRegex(ValueError,"capacity"):
            self.recover(max_pending=1)

    def test_concurrent_reservations(self):
        def attempt(_):
            try:
                return api._admit(self.out,self.src,self.before,3,0)
            except ValueError as exc:
                if "capacity" not in str(exc):
                    raise
                return None
        with ThreadPoolExecutor(8) as pool:
            results = list(pool.map(attempt,range(24)))
        self.assertEqual(results.count(None),21)
        self.assertEqual(len(set(results)-{None}),3)
        self.assertEqual(len(list(self.out.iterdir())),3)

    def test_legacy_directories_preserved(self):
        prior = self.out/".tck-pending-old"
        prior.mkdir()
        (prior/"saved").write_bytes(b"review")
        snapshot = api.records(self.out)
        with self.assertRaisesRegex(ValueError,"unexpected pending"):
            self.recover()
        self.assertEqual(snapshot,api.records(self.out))

    def test_invalid_limits(self):
        for key,bad in [("max_pending",0),("max_pending",True),("max_pending",1025),
                        ("reserve_bytes",-1),("reserve_bytes",1.5)]:
            with self.assertRaises(ValueError):
                self.recover(**{key:bad})
        self.assertFalse(list(self.out.iterdir()))

    def test_head_selection_before_publish_and_reuse(self):
        command = PY+[str(HERE/"recover_once.py"),"recover","--source",str(self.src),
                      "--parent",str(self.out),"--expected-id",self.key,"--expected-head","0"*64]
        for expected in ("PUBLISHED","REUSED"):
            snapshot = api.records(self.out)
            cp = subprocess.run(command,capture_output=True,timeout=30)
            self.assertEqual(cp.returncode,2)
            self.assertIn(b"source head differs",cp.stderr)
            self.assertEqual(snapshot,api.records(self.out))
            self.assertEqual(self.recover(expected_head=self.head),expected)


if __name__=="__main__":
    unittest.main()
