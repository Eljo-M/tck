"""Verify the release's captured evidence without opening a production store."""
import argparse
from hashlib import sha256
from pathlib import Path
import json
import re
from statistics import median

ROOT=Path(__file__).resolve().parent
E=ROOT/'evidence'
ARCHIVE_SHA256='6cf6ab1167f8f82dd582a7f7e395bba37ecad61014076b87d878da2938708d42'


def require(ok,name):
    if not ok:raise ValueError(name)


def load(key):
    return json.loads((E/key).read_bytes())


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()


def check_archive():
    # Pin the exact 16 archived records and three test runners. Fresh independent
    # measurements have new heads and timings and are checked separately below.
    paths=[p for p in E.iterdir() if p.is_file()]
    paths.extend(ROOT/name for name in ('run_windows.py','test_capacity.py','test_recovery.py'))
    hashes={p.relative_to(ROOT).as_posix():sha256(p.read_bytes()).hexdigest() for p in paths}
    require(sha256(canonical(hashes)).hexdigest()==ARCHIVE_SHA256,'archived evidence or test runner changed')


def digest(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}',value) and value!='0'*64


def check_stage(stage, platform):
    expected=dict(platform={'linux':'linux','win':'win32'}[platform],optimized=True,
                  old_incomplete_visible=True,partial_ready_count=0,identical_retries=4,
                  interrupted_at=['revision','current_commit.json','committed_history.jsonl','audit'],
                  stray_file_refused=True)
    require(canonical(stage)==canonical(expected),'staging control')


def check_v64(report):
    modes=('normal_B_S','optimized_B_S_O')
    require(report['ok'] is True and report['semantic_ok'] is True and
            report['clean_packaging_ok'] is True and report['clean_packaging_violations']==[] and
            report['platform']=='win32' and report['python_version']=='3.12.14' and
            report['verifier']=='verify_v64_journal_durability_and_recovery' and
            set(report['modes'])==set(modes),'original Windows verifier')
    boundaries={f'k_{i}':dict(all_inspectors_ok=True,recovered_ok=True,source_untouched=True)
                for i in (0,1,592,1183)}
    sweep=dict(ok=True,offsets_range='0..1183',last_line_byte_length=1184,offsets_tested_count=1184,
               all_offsets_recovered_byte_identical_to_golden=True,
               all_k_ge_1_rejected_by_inspectors=True,cli_boundary_checks=boundaries)
    codes={'neg_1_complete_wrong_predecessor':'WRONG_PREDECESSOR_IN_PREFIX',
           'neg_2a_omitted_middle_line_raw':'CORRUPTED_HISTORY_PREFIX',
           'neg_2b_omitted_middle_line_rechained':'OMITTED_MIDDLE_LINE',
           'neg_3_same_revision_different_digest':'SAME_REVISION_DIFFERENT_DIGEST',
           'neg_4_unrelated_store_prefix':'UNRELATED_STORE_PREFIX',
           'neg_5_in_place_refusal':'DEST_MUST_BE_FRESH'}
    cases={name:dict(error_code=code,refused_rc=2,source_zero_mutation=True) for name,code in codes.items()}
    for name,case in cases.items():
        if name!='neg_5_in_place_refusal':
            case.update(dest_not_created=True,reader_zero_mutation=True)
    crash=dict(ok=True,child_exit_code=137,fresh_copy_journal_synced=True,
               fresh_copy_all_inspectors_ok=True,recovered_evaluator='54.0.0',
               recovered_revision=2,recovered_ticket='TCK-V64-TORN-01',torn_tail_bytes_written=127,
               torn_store_reader_zero_mutation=True,torn_store_recovery_zero_mutation=True,
               torn_store_rejected_by_all_3_inspectors=True)
    for key in modes:
        mode=report['modes'][key]
        require(mode['semantic_ok'] is True,'mode failed')
        scenarios=mode['scenarios']
        require(canonical(scenarios['scenario_1_exhaustive_last_line_truncations'])==canonical(sweep),
                'truncation sweep')
        require(canonical(scenarios['scenario_2_adversarial_negative_controls'])==
                canonical(dict(ok=True,cases=cases)),'refusal')
        require(canonical(scenarios['scenario_3_genuine_interrupted_append_and_recovery'])==canonical(crash),
                'interruption')


def check_scale(data, platform):
    files=('measure_scale.py','recover_once.py','staged_recovery.py','staged_checks.py',
           'evidence/original.json','SCALE.md')
    require(data['sources']=={f:sha256((ROOT/f).read_bytes()).hexdigest() for f in files},
            'scale protocol or source changed')
    require(data['platform']=={'linux':'linux','win':'win32'}[platform] and
            data['optimized'] is False and data['python'].startswith('3.12.'),'scale environment')
    points=data['checkpoints']
    require([r['entries'] for r in points]==[3,32,128],'scale coverage')
    identities=set()
    for number,row in enumerate(points,1):
        n=row['entries']
        require(row['corrections']==number and row['snapshots']==n-number and
                row['rollback']==min(64,n-1) and row['ledger']==min(64,n),'revision coverage')
        for key in ('golden_store','head','source_before'):
            require(digest(row[key]) and row[key] not in identities,'input digest')
            identities.add(row[key])
        require(row['source_before']==row['source_after']!=row['golden_store'],'source mutation')
        restored=row['restored_bytes']
        require(restored>row['journal_bytes']>row['final_line_bytes']>1 and
                restored-row['torn_bytes']==(row['final_line_bytes']+1)//2,'journal tear')
        receipt=dict(format='tck-v64-recovery-1',source=row['source_before'],entries=n,
                     head=row['head'],inventory=row['golden_store'])
        total=restored+len(json.dumps(receipt,sort_keys=True,separators=(',',':')).encode())+1
        pairs=row['pairs']
        require(len(pairs)==5,'missing recovery pair')
        timings=set()
        for pair in pairs:
            require([p['status'] for p in pair]==['PUBLISHED','REUSED'],'delivery sequence')
            for p in pair:
                require(type(p['ns']) is int and p['ns']>0,'invalid timing')
                require(p['store']==row['golden_store'] and p['bytes']==total and
                        digest(p['container']) and p['container'] not in identities and
                        p['container']==pairs[0][0]['container'],'recovery differs')
            timing=tuple(p['ns'] for p in pair)
            require(timing not in timings,'duplicate recovery pair')
            timings.add(timing)
        identities.add(pairs[0][0]['container'])
        for name,limit,unit in [('legacy',6,restored),('capped',2,total)]:
            trials=row[name]
            require(len(trials)==6,'failure coverage')
            for i,t in enumerate(trials,1):
                expected=min(i,limit)
                require(t['renames']==t['attempts_retained']==expected and
                        t['bytes']==expected*unit,'retention accounting')
                require(digest(t['digest']) and
                        t==trials[expected-1],'pending contents changed')
            require(len({t['digest'] for t in trials})==limit,'failure inventory')
        legacy=row['legacy'][-1]['bytes']
        capped=row['capped'][-1]['bytes']
        require(2*capped<=legacy,'retention target')
        times=[]
        for i in (0,1):
            ms=[pair[i]['ns']/1e6 for pair in pairs]
            times.append(f'{median(ms):.2f} ({min(ms):.2f}-{max(ms):.2f})')
        print(f"{platform} {n:3d} entries, publish and retry ms {times[0]} / {times[1]}, "
              f"retained bytes {legacy} -> {capped} ({100*(1-capped/legacy):.2f}% less)")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--measurement',type=Path,help='also verify a fresh scale run')
    args=parser.parse_args()
    check_archive()
    inventory=load('original.json')
    actual={k.relative_to(ROOT/'v64').as_posix():sha256(k.read_bytes()).hexdigest()
            for k in (ROOT/'v64').rglob('*') if k.is_file() and not {'.pytest_cache','__pycache__'}.intersection(k.parts)}
    require(actual==inventory['files'],'v64 input changed')
    all_names=[]
    capacity_names=[]
    for platform in ('linux','win'):
        check_scale(load(platform+'-scale.json'),platform)
        full=(E/(platform+'64-full.log')).read_text(encoding='utf8')
        require(full.count(' PASSED [')==17 and '17 passed in ' in full and ' FAILED' not in full,'pytest results')
        check_stage(load('staged-'+platform+'.json'),platform)
        for suffix in ('','-opt'):
            text=(E/(platform+'-retry'+suffix+'.log')).read_text(encoding='utf8')
            names=re.findall(r'^(test_\w+) .* \.\.\. ok$',text,flags=re.M)
            require(len(set(names))==len(names)==9 and 'Ran 9 tests' in text and text.rstrip().endswith('OK'),'recovery tests')
            require('test_six_contenders' in names and 'test_lost_reply_after_rename' in names,'missing trial')
            all_names.append(sorted(names))
            cap=(E/(platform+'-capacity'+suffix+'.log')).read_text(encoding='utf8')
            names=re.findall(r'^(test_\w+) .* \.\.\. ok$',cap,flags=re.M)
            require(len(set(names))==len(names)==9 and 'Ran 9 tests' in cap and cap.rstrip().endswith('OK'),'admission tests')
            require('test_full_after_first_write_retains_partial_copy' in names and
                    'test_invalid_input_does_not_consume_empty_slot' in names and
                    'test_refusal_after_writing_preserves_evidence' in names and
                    'test_head_selection_before_publish_and_reuse' in names and
                    'test_concurrent_reservations' in names,'admission controls')
            capacity_names.append(sorted(names))
    require(all(case==capacity_names[0] for case in capacity_names),'different admission coverage')
    require(all(x==all_names[0] for x in all_names),'different test coverage')
    check_v64(load('v64-win.json'))
    if args.measurement:
        extra=json.loads(args.measurement.read_bytes())
        require(extra['platform'] in ('linux','win32'),'unsupported measurement platform')
        print('Additional measurement')
        check_scale(extra,'linux' if extra['platform']=='linux' else 'win')
    print('PASS. TCK v64 inventory, two archived suites, four 18-test wrapper runs, truncation records and 30 recovery pairs.')


if __name__=='__main__':main()
