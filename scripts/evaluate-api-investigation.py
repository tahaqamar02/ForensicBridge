#!/usr/bin/env python3
"""Run a live, authorized API-to-report trial on the pinned public EVTX fixture."""
from __future__ import annotations

import argparse
import asyncio
import importlib.util
import io
import json
import os
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / 'backend'))
from forensicbridge.api import create_app
from forensicbridge.agent_output import collect_references
from forensicbridge.store import Store

spec = importlib.util.spec_from_file_location('fixture_evaluation', PROJECT / 'scripts/evaluate-fixture.py')
evaluation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evaluation)


async def trial(root: Path, fixture: Path, prefetch_fixture: Path | None = None) -> dict:
    token = 'synthetic-local-api-token-for-fixture-evaluation'
    app = create_app(root, token)
    started = time.monotonic()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://localhost',
                                 headers={'Authorization':'Bearer ' + token}, timeout=180) as client:
        async def request(method, path, **kwargs):
            response = await client.request(method, path, **kwargs)
            response.raise_for_status()
            return response

        case = (await request('POST', '/api/cases', json={'title':'Public EVTX API evaluation'})).json()['id']
        base = f'/api/cases/{case}'
        evidence = (await request('POST', base+'/evidence', params={'name':'kernel_pnp.evtx','category':'EVTX','source':'public upstream fixture'},
                                  content=fixture.read_bytes(), headers={'Content-Type':'application/octet-stream'})).json()
        prefetch = None
        if prefetch_fixture:
            prefetch = (await request('POST', base+'/evidence', params={'name':'CMD.EXE-6D6290C5.pf','category':'Prefetch','source':'public upstream fixture'},
                                      content=prefetch_fixture.read_bytes(), headers={'Content-Type':'application/octet-stream'})).json()
        payload = {'objective':'Examine the event log. Locate event record 1, identify its event ID and timestamp, and cite source evidence and record IDs. State uncertainty.',
                   'authorize_external_data_transfer':True,
                   'approved_processing':[{'evidence_id':evidence['id'], 'parser':'evtx', 'host':'evaluation-host'}]}
        if prefetch:
            payload['objective'] = ('Examine both approved artifacts. For the event log, locate event record 1 and identify its event ID and timestamp. '
                                    'For the Prefetch file, identify the executable and recorded run count. Cite evidence and record IDs for each. '
                                    'These are independent test artifacts: do not assume they are related or from the same incident. State uncertainty.')
            payload['approved_processing'].append({'evidence_id':prefetch['id'], 'parser':'prefetch', 'host':'evaluation-host'})
        path = base+'/investigations'
        run = (await request('POST', path, json=payload)).json()
        deadline = time.monotonic()+240
        while True:
            run = (await request('GET', path+'/'+run['id'])).json()
            if run['status'] not in ('queued', 'running'):
                break
            if time.monotonic() >= deadline:
                await request('POST', path+'/'+run['id']+'/stop')
                raise TimeoutError('Investigation exceeded evaluation deadline and was stopped')
            await asyncio.sleep(1)
        verification = (await request('POST',base+'/evidence/'+evidence['id']+'/verify')).json()
        prefetch_verification = (await request('POST',base+'/evidence/'+prefetch['id']+'/verify')).json() if prefetch else None
        report = (await request('POST',base+'/reports')).json()
        report_path = base+'/reports/'+report['id']
        exported = (await request('GET',report_path+'/export',params={'format':'json'})).json()
        pdf = (await request('GET',report_path+'/export',params={'format':'pdf'})).content
        audit = (await request('GET','/api/audit/verify')).json()
    from pypdf import PdfReader
    pdf_text = '\n'.join(page.extract_text() or '' for page in PdfReader(io.BytesIO(pdf)).pages)
    report_run = next((item for item in report['snapshot']['agent_runs'] if item['id']==run['id']), None)
    score = evaluation.assess_agent(run,Store(root/'forensicbridge.sqlite3'),case,evidence['id'])
    result = {'schema':'forensicbridge.api-investigation.v1', 'recorded_at':datetime.now(timezone.utc).isoformat(),
            'fixture_sha256':evaluation.digest(fixture), 'elapsed_seconds':time.monotonic()-started,
            'status':run['status'], 'error':run['error'], 'summary':run['summary'], 'agent_assessment':score,
            'final_synthesis_requested':any(event['kind']=='synthesis_requested' for event in run['events']),
            'report_review':report['review'], 'report_includes_run':report_run is not None,
            'report_includes_candidate':bool(report_run and (report_run.get('structured_result') or {}).get('findings')),
            'json_export_matches_run':any(item['id']==run['id'] for item in exported.get('agent_runs', [])),
            'pdf_contains_run_id':run['id'] in pdf_text, 'pdf_bytes':len(pdf),
            'evidence_hash_match':verification['match'], 'audit_chain_valid':audit['valid'],
            'limitations':['A single public fixture does not establish general accuracy or reliability.',
                           'The API is exercised in process using ASGI, not through a browser or network server.',
                           'The report and any candidates remain pending human review; a citation does not establish correctness.',
                           'Measurements include different work than previous direct or MCP-only trials.']}
    if prefetch:
        delivered_evidence, delivered_records = set(), set()
        for event in run['events']:
            if event['kind'] == 'tool_result':
                collect_references(event['payload'].get('tool'),event['payload'].get('result',{}),delivered_evidence,delivered_records)
        cited = {rid for candidate in run['candidate_findings'] for rid in candidate.get('record_ids',[])}
        records = []
        with Store(root/'forensicbridge.sqlite3').connect() as conn:
            for record_id in sorted(delivered_records | cited):
                row = conn.execute('''SELECT a.id,a.evidence_id,a.run_id,a.output_file,a.line,a.raw_json FROM artifact_records a
                    JOIN processing_runs p ON p.id=a.run_id WHERE a.id=? AND a.case_id=? AND a.evidence_id=?
                    AND a.data_type='prefetch' AND p.case_id=? AND p.status='completed' ''',
                    (record_id,case,prefetch['id'],case)).fetchone()
                if row:
                    records.append({'id':row['id'],'evidence_id':row['evidence_id'],'run_id':row['run_id'],
                                    'output_file':row['output_file'],'line':row['line'],'record':json.loads(row['raw_json']),
                                    'reference_delivered':record_id in delivered_records,'cited':record_id in cited})
        result['prefetch_assessment'] = {'fixture_sha256':evaluation.digest(prefetch_fixture),
            'evidence_hash_match':prefetch_verification['match'], 'review_records':records,
            'expected_run_count_reference_delivered':any(r['reference_delivered'] and r['record'].get('run_count')==5 for r in records),
            'expected_run_count_reference_cited':any(r['reference_delivered'] and r['cited'] and r['record'].get('run_count')==5 for r in records),
            'note':'A cited record is not evidence that the model correctly interpreted it; human review is required.'}
        result['limitations'][0] = 'Two independently sourced public fixtures do not establish general accuracy or a shared incident.'
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--windows-dir', required=True, type=Path)
    parser.add_argument('--image', required=True)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--authorize-model-egress', required=True, action='store_true')
    parser.add_argument('--with-prefetch', action='store_true', help='Also send the public CMD.EXE Prefetch fixture results to the provider')
    args = parser.parse_args()
    fixture = args.windows_dir/'tests/data/evtx/kernel_pnp.evtx'
    if evaluation.digest(fixture) != evaluation.FIXTURE_SHA256:
        raise SystemExit('Fixture SHA-256 does not match the ground truth')
    prefetch = args.windows_dir/'tests/data/prefetch/W10-22H2/CMD.EXE-6D6290C5.pf' if args.with_prefetch else None
    if prefetch and evaluation.digest(prefetch) != '05d1cae985440b8404f85f3e279cedacf94ec1fd0bc24e5c8d3a938e538aeaba':
        raise SystemExit('Prefetch fixture SHA-256 does not match the ground truth')
    os.environ['FORENSICBRIDGE_OGRE_IMAGE'] = args.image
    os.environ['PYTHONPATH'] = str(PROJECT/'backend')
    with tempfile.TemporaryDirectory(prefix='fb-api-eval-') as temp:
        result = asyncio.run(trial(Path(temp),fixture,prefetch))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    print(f"Wrote {args.output}; run status: {result['status']}")


if __name__ == '__main__':
    main()
