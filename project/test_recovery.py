"""Local process-level acceptance matrix. All stores and child processes are synthetic."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import recover_once as api
from staged_checks import build

HERE = Path(__file__).resolve().parent
PY = [sys.executable, '-B', '-S'] + ([] if __debug__ else ['-O'])


class RecoveryChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.parent = Path(cls.tmp.name)
        cls.src = build(cls.parent)
        cls.journal = cls.src/'committed_history.jsonl'
        cls.gold = cls.journal.read_bytes()
        cls.journal.write_bytes(cls.gold[:-91])
        cls.prior = api.records(cls.src)
        cls.key = api.source_id(cls.prior)

    def setUp(self):
        self.out = self.parent/self._testMethodName
        self.out.mkdir()
        self.dest = self.out/('ready-'+self.key)
        self.cli = PY + [str(HERE/'recover_once.py'),'recover','--source',str(self.src),'--parent',str(self.out),'--expected-id',self.key]

    def tearDown(self):
        self.assertEqual(api.records(self.src), self.prior)

    def recover(self):
        store, status = api.recover_once(self.src, self.out, self.key)
        self.assertEqual(store, self.dest/'store')
        self.assertEqual((store/'committed_history.jsonl').read_bytes(),self.gold)
        return status

    def test_lost_reply_after_rename(self):
        # Simulate exit between the successful rename and the reply, then
        # use the public command again from a different interpreter.
        cp = subprocess.run(PY+[str(Path(__file__).resolve()),'exit',str(self.src),str(self.out),self.key],timeout=40)
        self.assertEqual(cp.returncode,76)
        before=api.records(self.dest)
        response=subprocess.run(self.cli,check=True,capture_output=True,timeout=40)
        self.assertEqual(json.loads(response.stdout)['status'],'REUSED')
        self.assertEqual(before,api.records(self.dest))
        self.assertEqual(self.recover(),'REUSED')
        self.assertEqual(list(self.out.iterdir()),[self.dest])

    def test_six_contenders(self):
        kids=[subprocess.Popen(self.cli,stdout=subprocess.PIPE,stderr=subprocess.PIPE) for _ in range(6)]
        statuses=[]
        for child in kids:
            out,err=child.communicate(timeout=50)
            self.assertEqual(child.returncode,0,err)
            statuses.append(json.loads(out)['status'])
        self.assertEqual(statuses.count('PUBLISHED'),1)
        self.assertEqual(statuses.count('REUSED'),5)
        self.assertEqual(list(self.out.glob('ready-*')),[self.dest])
        self.assertEqual(self.recover(),'REUSED')

    def test_changed_receipt_refused(self):
        self.assertEqual(self.recover(),'PUBLISHED')
        r = self.dest/'recovery.json'
        r.write_bytes(r.read_bytes()+b' ')
        existing=api.records(self.out)
        with self.assertRaises(ValueError):self.recover()
        self.assertEqual(api.records(self.out),existing)

    def test_changed_output_refused(self):
        self.recover()
        (self.dest/'store/current_commit.json').write_bytes(b'{}')
        existing=api.records(self.out)
        with self.assertRaises(ValueError):self.recover()
        self.assertEqual(api.records(self.out),existing)

    def test_unrelated_destination_refused(self):
        self.dest.mkdir()
        (self.dest/'metadata').write_bytes(b'unrelated files')
        existing=api.records(self.out)
        with self.assertRaises(ValueError):self.recover()
        self.assertEqual(api.records(self.out),existing)

    def test_wrong_source_stops_before_creating_directories(self):
        for bad in [None,True,0,'A'*64,'00','f'*64]:
            with self.assertRaises(ValueError):api.recover_once(self.src,self.out,bad)
        self.assertEqual(list(self.out.iterdir()),[])

    def test_rename_failure_then_retry(self):
        with patch.object(Path,'rename',side_effect=OSError('simulated full volume')):
            with self.assertRaises(OSError):self.recover()
        self.assertFalse(self.dest.exists())
        self.assertEqual(self.recover(),'PUBLISHED')
        self.assertEqual(self.recover(),'REUSED')

    def test_nested_output_refused(self):
        with self.assertRaises(ValueError):api.recover_once(self.src,self.src/'revisions',self.key)

    def test_invalid_partial_tail_is_structured_refusal(self):
        other = self.out/'different'
        import shutil
        shutil.copytree(self.src, other)
        j=other/self.journal.name
        j.write_bytes(j.read_bytes()[:-1]+b'?')
        old=api.records(other)
        p=subprocess.run(PY+[str(HERE/'recover_once.py'),'recover','--source',str(other),'--parent',str(self.out),'--expected-id',api.source_id(old)],capture_output=True,timeout=40)
        self.assertEqual(p.returncode,2)
        self.assertEqual(json.loads(p.stderr)['status'],'REFUSED')
        self.assertEqual(old,api.records(other))
        self.assertFalse(list(self.out.glob('ready-*')))


if __name__=='__main__':
    if sys.argv[1:2]==['exit']:
        with patch.object(api,'_finish',side_effect=lambda *_:os._exit(76)):
            api.recover_once(*sys.argv[2:])
        raise RuntimeError('unexpected child completion')
    unittest.main()
