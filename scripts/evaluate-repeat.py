#!/usr/bin/env python3
"""Repeat the live two-fixture API trial and retain each outcome, including failures."""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--windows-dir', type=Path, required=True)
    parser.add_argument('--image', required=True)
    parser.add_argument('--output-dir', type=Path, required=True, help='A new directory; existing results are never overwritten')
    parser.add_argument('--repetitions', type=int, choices=range(1,6), default=3)
    parser.add_argument('--authorize-model-egress', action='store_true', required=True)
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=False)
    outcomes = []
    for index in range(1,args.repetitions+1):
        path = args.output_dir / f'trial-{index}.json'
        command = [sys.executable, str(PROJECT/'scripts/evaluate-api-investigation.py'), '--windows-dir', str(args.windows_dir),
                   '--image', args.image, '--authorize-model-egress', '--with-prefetch', '--output', str(path)]
        try:
            completed = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, timeout=480, check=False)
        except subprocess.TimeoutExpired:
            outcomes.append({'trial':index,'status':'harness_timeout','result_file':None})
            continue
        if completed.returncode or not path.is_file():
            outcomes.append({'trial':index,'status':'harness_failed','exit_code':completed.returncode,'result_file':None})
            continue
        data = json.loads(path.read_text(encoding='utf-8'))
        evtx, prefetch = data['agent_assessment'], data['prefetch_assessment']
        outcomes.append({'trial':index,'status':data['status'],'result_file':path.name,
                         'elapsed_seconds':data['elapsed_seconds'],
                         'evtx_expected_record_cited':evtx['expected_record_cited_in_candidate'],
                         'prefetch_expected_record_cited':prefetch['expected_run_count_reference_cited'],
                         'both_evidence_hashes_match':data['evidence_hash_match'] and prefetch['evidence_hash_match'],
                         'audit_chain_valid':data['audit_chain_valid']})
    result = {'schema':'forensicbridge.repeat-evaluation.v1','recorded_at':datetime.now(timezone.utc).isoformat(),
              'trials':outcomes,'total':len(outcomes),
              'both_expected_records_cited':sum(bool(x.get('evtx_expected_record_cited') and x.get('prefetch_expected_record_cited')) for x in outcomes),
              'limitations':['A few small public-fixture trials cannot establish general accuracy or a statistical improvement.',
                             'Citation checks do not validate model narrative, incident attribution, or forensic soundness.',
                             'The fixtures are independent and do not establish an incident relationship.',
                             'Harness failures and timeouts are retained as outcomes, not counted as successful runs.']}
    (args.output_dir/'summary.json').write_text(json.dumps(result,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    print(f"Wrote {args.output_dir}; {result['both_expected_records_cited']} of {result['total']} trials cited both expected records")


if __name__ == '__main__':
    main()
