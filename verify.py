"""Verify this release using only the Python standard library."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parent
for name,digest in json.loads((ROOT/'FILES.json').read_bytes()).items():
    f=ROOT/name
    if not f.resolve().is_relative_to(ROOT) or f.is_symlink() or sha256(f.read_bytes()).hexdigest()!=digest:
        raise ValueError('changed release file '+name)
for cmd in ['project/check_release.py']:
    subprocess.run([sys.executable,'-I','-B','-S',*(['-O'] if sys.flags.optimize else []),*cmd.split()],
                   cwd=ROOT,check=True,timeout=250)
print('PASS. Release files and offline evidence verified.')
