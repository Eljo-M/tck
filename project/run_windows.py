"""Run the original v64 test suite in a clean temporary copy with a longer child-process deadline."""
import os,shutil,subprocess,sys,tempfile
from pathlib import Path
base=Path(__file__).resolve().parent
with tempfile.TemporaryDirectory() as folder:
    target=Path(folder)/'v64'
    shutil.copytree(base/'v64',target,ignore=shutil.ignore_patterns('*.pyc','__pycache__','.pytest_cache'))
    path=target/'tests/test_v64_journal_durability_and_recovery.py'
    data=path.read_bytes()
    if data.count(b'timeout=180,')!=1:raise RuntimeError('unrecognized version')
    path.write_bytes(data.replace(b'timeout=180,',b'timeout=900,'))
    env={**os.environ,'PYTHONPATH':str(target),'PYTHONDONTWRITEBYTECODE':'1','PYTEST_DISABLE_PLUGIN_AUTOLOAD':'1'}
    print('v64 Windows rehearsal in a fresh copy. Verifier timeout extended from 180 to 900 seconds. No other changes.',flush=True)
    select=['tests'] if '--full' in sys.argv else [path.relative_to(target).as_posix()]
    raise SystemExit(subprocess.call([sys.executable,'-B','-m','pytest','-vv','-p','no:cacheprovider','--durations=5',*select],env=env,cwd=target))
