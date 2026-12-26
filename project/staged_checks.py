"""Exercise publication of a fresh copy under interruption using synthetic fixtures only."""
from pathlib import Path
import sys, tempfile, os, json, subprocess
from unittest.mock import patch
import staged_recovery as app
from tck_v0 import recover_history_v64 as upstream
from tck_v0 import verify_v64_journal_durability_and_recovery as fixtures

root=Path(__file__).resolve().parent/'v64'

def child(src,out,where,legacy):
    original=upstream._write_fsync
    def after_write(path,b):
        original(path,b)
        if (where=='revision' and path.parent.name=='revisions') or path.name==where:
            os._exit(74)
    def after_inspection(candidate):
        os._exit(74)
    with patch.object(upstream,'_write_fsync',after_write):
        if where=='audit':
            app.audit=after_inspection
        if legacy:upstream.recover_history_to_fresh_copy_v64(src,out/'ready')
        else:app.recover(src,out)
    raise RuntimeError('expected interruption')

def build(td):
    src=td/'input'
    reg1,reg2=td/'first.json',td/'second.json'
    fixtures._write_registry(root,reg1,'39.0.0')
    fixtures._write_registry(root,reg2,'39.0.1')
    spec=fixtures._write_nbsp_batch(td/'batch.json')
    def run(cmd,args):
        rc,p=fixtures._run_cli(root,['-B','-S','-O'],[cmd,'--dest',str(src),*args])
        app.require(rc==0,str(p))
        return p
    a=run('publish',['--registry',str(reg1),'--evaluator-version','54.0.0','--idempotency-key','ep1:g1'])
    b=run('publish',['--registry',str(reg2),'--evaluator-version','54.0.0','--idempotency-key','ep1:g2',
                     '--expected-prior-revision','1','--expected-prior-hash',a['active_state_hash']])
    fixtures._write_review(td/'review.json',spec,b['active_config_hash'],'TCK-V64-SAFE-01')
    run('publish-reviewed-correction',['--input',str(td/'batch.json'),'--review',str(td/'review.json'),
        '--expected-prior-revision','2','--expected-prior-hash',b['active_state_hash'],'--idempotency-key','ep1:g3'])
    return src

def tests():
    with tempfile.TemporaryDirectory() as directory:
        td=Path(directory)
        src=build(td)
        journal=src/'committed_history.jsonl'
        gold=journal.read_bytes()
        lines=gold.splitlines(keepends=True)
        app.require(len(lines)==3,'unexpected fixture length')
        journal.write_bytes(b''.join(lines[:2])+lines[-1][:127])
        original=app.records(src)
        def interrupt(where,old):
            out=td/(where+str(int(old)))
            out.mkdir()
            result=subprocess.run([sys.executable,'-B','-S',*(['-O'] if not __debug__ else []),__file__,'child',str(src),str(out),where,str(int(old))],timeout=30)
            app.require(result.returncode==74,'unexpected child result')
            app.require(original==app.records(src),'source mutation')
            return out
        control=interrupt('current_commit.json',True)
        app.require((control/'ready'/'current_commit.json').exists() and not (control/'ready'/'committed_history.jsonl').exists(),'control failed to expose incomplete copy')
        rows=[]
        for where in ['revision','current_commit.json','committed_history.jsonl','audit']:
            out=interrupt(where,False)
            app.require(not list(out.rglob('ready')),'incomplete work published')
            recovered=app.recover(src,out)
            app.require(app.audit(recovered)==3 and (recovered/journal.name).read_bytes()==gold,'failed recovery')
            app.require(original==app.records(src),'input changed')
            rows.append(where)
        refusal=td/'refusal'
        refusal.mkdir()
        (src/'revisions'/'unreferenced.json').write_bytes(b'{}')
        marked=app.records(src)
        try:app.recover(src,refusal)
        except ValueError as exc:app.require('unexpected or missing' in str(exc),'unexpected error')
        else:raise RuntimeError('unexpected file accepted')
        app.require(app.records(src)==marked and not list(refusal.rglob('ready')),'failed refusal')
        print(json.dumps(dict(platform=sys.platform,optimized=not __debug__,old_incomplete_visible=True,
                interrupted_at=rows,partial_ready_count=0,identical_retries=len(rows),stray_file_refused=True)))
if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='child':
        child(Path(sys.argv[2]),Path(sys.argv[3]),sys.argv[4],bool(int(sys.argv[5])))
    else:tests()
