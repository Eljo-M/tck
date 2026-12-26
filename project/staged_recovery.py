"""Optional offline recovery for a quiescent, trusted TCK v64 store.

A fresh, unique workspace contains a 'ready' directory only after verification.
Only consume the returned path. Never point a live writer at an input or stage.
"""
from pathlib import Path
from hashlib import sha256
import argparse, json, tempfile, sys
sys.path.insert(0,str(Path(__file__).resolve().parent/'v64'))
from tck_v0.recover_history_v64 import recover_history_to_fresh_copy_v64
from tck_v0.independent_store_inspector_v58 import inspect_store_on_disk_independently_v58
from tck_v0.crash_consistency_inspector_v60 import inspect_crash_consistency_v60
from tck_v0.committed_history_v61 import _fsync_dir_safe

def require(condition, label):
    if not condition:raise ValueError(label)

def records(root):
    result={}
    for f in sorted(root.rglob('*')):
        require(not f.is_symlink() and not getattr(f,'is_junction',lambda:False)(),'linked paths are unsupported')
        require(f.is_file() or f.is_dir(),'ordinary files and directories only')
        result[f.relative_to(root).as_posix()]=sha256(f.read_bytes()).hexdigest() if f.is_file() else None
    return result

def audit(candidate):
    for check in (inspect_store_on_disk_independently_v58,inspect_crash_consistency_v60):
        require(check(candidate)['ok'] is True,'independent inspection failed')
    entries=[json.loads(raw) for raw in (candidate/'committed_history.jsonl').read_bytes().splitlines()]
    expected={}
    for row in entries:
        for name in ('active_state_file','receipt_file'):
            key=row.get(name)
            if key is None and name=='receipt_file':continue
            digest=row['active_state_file_sha256' if name=='active_state_file' else 'receipt_sha256']
            require(isinstance(key,str) and key.startswith('revisions/') and digest,'missing reference')
            require(expected.setdefault(key,digest)==digest,'inconsistent history')
    actual={key:value for key,value in records(candidate).items() if key.startswith('revisions/')}
    require(actual==expected,'unexpected or missing revision material')
    require(entries[-1]['commit_sha256']==sha256((candidate/'current_commit.json').read_bytes()).hexdigest(),'head identity')
    return len(entries)

def recover(source, parent):
    source=Path(source).resolve(strict=True)
    parent=Path(parent).resolve(strict=True)
    require(source.is_dir() and parent.is_dir(),'existing directories required')
    require(source!=parent and source not in parent.parents,'output parent must be outside source')
    before=records(source)
    workspace=Path(tempfile.mkdtemp(dir=parent,prefix='tck-recovery-'))
    stage,ready=workspace/'staging',workspace/'ready'
    report=recover_history_to_fresh_copy_v64(source,stage)
    require(report.get('ok') is True,'recovery refused')
    require(audit(stage)==report['recovered_journal_entry_count'],'unexpected length')
    require(before==records(source),'source changed during recovery')
    stage.rename(ready)
    _fsync_dir_safe(workspace)
    _fsync_dir_safe(parent)
    return ready

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source',type=Path,required=True)
    parser.add_argument('--parent',type=Path,required=True)
    args=parser.parse_args()
    print(recover(args.source,args.parent))
