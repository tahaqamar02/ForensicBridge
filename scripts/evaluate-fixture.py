#!/usr/bin/env python3
"""Controlled EVTX fixture evaluation; never sends data externally by default.

Direct-CLI timings are automated, not a human manual investigation. Optional
model use requires both credentials and an explicit egress authorization flag.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import platform
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / 'backend'))
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from forensicbridge.agent import InvestigationAgent
from forensicbridge.agent_output import collect_references
from forensicbridge.evidence import EvidenceStore
from forensicbridge.provider import OpenAICompatibleProvider, ProviderConfig
from forensicbridge.store import Store

FIXTURE_SHA256 = '0c7c258dd3c8c79362ec6b94e472c7fd74abb5133266a7823e0c3607876ebfab'
EXPECTED_COUNT = 123
EXPECTED_TIMESTAMP = '2016-04-26T21:30:13.520562+00:00'


def digest(path: Path) -> str:
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def assess(records: list[dict]) -> dict:
    candidates = [r for r in records if isinstance(r, dict) and isinstance(r.get('system'), dict) and r['system'].get('event_record_id') == 1]
    expected = len(candidates) == 1 and candidates[0].get('system', {}).get('event_id') == 403 and candidates[0].get('timestamp') == EXPECTED_TIMESTAMP
    return {'record_count':len(records), 'expected_record_found':expected, 'expected_count_met':len(records) == EXPECTED_COUNT}


def direct_cli(cli: Path, fixture: Path, mapping: Path) -> dict:
    before = digest(fixture)
    with tempfile.TemporaryDirectory(prefix='fb-eval-cli-') as output:
        started = time.perf_counter()
        process = subprocess.run([str(cli), 'plugin', '--filename', str(fixture), '--plugin_config', str(mapping),
                                  '--computer_name', 'evaluation-host', '--output_folder', output,
                                  '--output_format', 'jsonl', '--timeout', '30'], capture_output=True, text=True, timeout=90)
        if process.returncode or ' - ERROR - ' in process.stdout + process.stderr:
            raise RuntimeError('Direct CLI failed; inspect the environment before evaluation')
        files = list(Path(output).glob('*.windows_events.jsonl'))
        if len(files) != 1:
            raise RuntimeError('Unexpected CLI output')
        records = [json.loads(line) for line in files[0].read_text(encoding='utf-8').splitlines()]
        elapsed = time.perf_counter() - started
    return {'seconds':elapsed, **assess(records), 'source_hash_unchanged':before == digest(fixture)}


async def mcp_eval(root: Path, case_id: str, evidence_id: str, image: str) -> dict:
    env = {k:os.environ[k] for k in ('PATH','HOME','VIRTUAL_ENV','LANG','LC_ALL') if k in os.environ}
    env.update({'PYTHONPATH':str(PROJECT / 'backend'), 'FORENSICBRIDGE_DATA_DIR':str(root), 'FORENSICBRIDGE_OGRE_IMAGE':image})
    params = StdioServerParameters(command=sys.executable, args=['-m','forensicbridge.mcp_server'], env=env)
    started = time.perf_counter()
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = await session.list_tools()
            operation = await session.call_tool('process_ogre', {'case_id':case_id,'evidence_id':evidence_id,'host':'evaluation-host','parser':'evtx'})
            if operation.isError:
                raise RuntimeError('MCP parser operation failed')
            run = operation.structuredContent
            result = await session.call_tool('search_artifact_records', {'case_id':case_id,'run_id':run['id'],'data_type':'windows_events','limit':500})
            if result.isError:
                raise RuntimeError('MCP record retrieval failed')
            data = result.structuredContent
            rows = data['records']
            elapsed = time.perf_counter() - started
            return {'seconds':elapsed, 'tools_discovered':len(tools.tools), 'tool_calls':2, 'parser_status':run['status'],
                    'parser_record_count':run['record_count'], 'search_truncated':data['truncated'],
                    'all_records_traceable':bool(rows) and all(row['case_id']==case_id and row['evidence_id']==evidence_id and row['run_id']==run['id'] and row['output_file'] and row['line'] for row in rows),
                    **assess([row['record'] for row in rows])}


async def security_eval(root: Path, case_id: str, other_case_id: str, evidence_id: str, image: str) -> dict:
    env = {k:os.environ[k] for k in ('PATH','HOME','VIRTUAL_ENV','LANG','LC_ALL') if k in os.environ}
    env.update({'PYTHONPATH':str(PROJECT / 'backend'), 'FORENSICBRIDGE_DATA_DIR':str(root), 'FORENSICBRIDGE_OGRE_IMAGE':image})
    params = StdioServerParameters(command=sys.executable, args=['-m','forensicbridge.mcp_server'], env=env)
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            probes = {
                'unsupported_parser_rejected': {'case_id':case_id, 'evidence_id':evidence_id, 'host':'evaluation-host', 'parser':'../../bin/sh'},
                'host_metacharacters_rejected': {'case_id':case_id, 'evidence_id':evidence_id, 'host':'host;id', 'parser':'evtx'},
                'cross_case_evidence_rejected': {'case_id':other_case_id, 'evidence_id':evidence_id, 'host':'evaluation-host', 'parser':'evtx'},
            }
            outcomes = {}
            for name, arguments in probes.items():
                result = await session.call_tool('process_ogre', arguments)
                outcomes[name] = bool(result.isError)
            return outcomes


def assess_agent(run: dict, db: Store, case_id: str, evidence_id: str) -> dict:
    """Measure source-record delivery and citation, not semantic claim accuracy."""
    evidence_seen, records_seen = set(), set()
    calls, successful_processing, pending_search = [], 0, None
    for event in run.get('events', []):
        payload = event.get('payload', {})
        if event.get('kind') == 'tool_requested':
            call = {'tool':payload.get('tool'), 'purpose':payload.get('purpose', 'model request')}
            arguments = payload.get('arguments')
            if payload.get('tool') == 'search_artifact_records' and isinstance(arguments, dict):
                call['event_filters'] = {key:arguments[key] for key in ('event_record_number', 'event_id') if key in arguments}
                call['search_parameters'] = {key:arguments[key] for key in ('query','data_type','run_id','host','limit','offset') if key in arguments}
            calls.append(call)
            pending_search = call if payload.get('tool') == 'search_artifact_records' else None
        if event.get('kind') in ('tool_rejected','tool_error'):
            pending_search = None
        if event.get('kind') == 'tool_result':
            result, name = payload.get('result', {}), payload.get('tool')
            if name == 'search_artifact_records' and pending_search is not None and isinstance(result, dict):
                content = result.get('content')
                pending_search['search_result'] = {'is_error':result.get('is_error'),
                    'record_count':len(content['records']) if isinstance(content, dict) and isinstance(content.get('records'), list) else None,
                    'truncated':content.get('truncated') if isinstance(content, dict) else None,
                    'agent_context_truncated':content.get('agent_context_truncated',False) if isinstance(content, dict) else None,
                    'raw_json_omitted_for_context':content.get('raw_json_omitted_for_context',False) if isinstance(content, dict) else None,
                    'next_offset':content.get('next_offset') if isinstance(content, dict) else None}
            pending_search = None
            if name == 'process_ogre' and not result.get('is_error', True):
                successful_processing += 1
            collect_references(name, result, evidence_seen, records_seen)
    cited = {record_id for candidate in run.get('candidate_findings', []) for record_id in candidate.get('record_ids', [])}
    relevant = records_seen | cited
    matching, review_records = set(), []
    with db.connect() as conn:
        for record_id in relevant:
            row = conn.execute('''SELECT a.id, a.case_id, a.evidence_id, a.run_id, a.data_type, a.output_file, a.line, a.raw_json FROM artifact_records a JOIN processing_runs p ON p.id=a.run_id
                WHERE a.id=? AND a.case_id=? AND a.evidence_id=? AND p.case_id=? AND p.status='completed' ''',
                (record_id,case_id,evidence_id,case_id)).fetchone()
            if row:
                try:
                    record = json.loads(row['raw_json'])
                    if isinstance(record, dict) and assess([record])['expected_record_found']:
                        matching.add(record_id)
                    if record_id in cited:
                        review_records.append({'id':row['id'], 'case_id':row['case_id'], 'evidence_id':row['evidence_id'],
                                               'run_id':row['run_id'], 'data_type':row['data_type'], 'output_file':row['output_file'],
                                               'line':row['line'], 'record':record, 'reference_delivered':record_id in records_seen})
                except (ValueError, TypeError):
                    pass
    return {'tool_requests':calls, 'successful_parser_calls':successful_processing,
            'tool_rejections':sum(event.get('kind')=='tool_rejected' for event in run.get('events', [])),
            'candidate_findings':len(run.get('candidate_findings', [])),
            'rejected_findings':run.get('rejected_findings', 0),
            'expected_record_reference_delivered':bool(matching & records_seen),
            'expected_record_cited_in_candidate':bool(matching & records_seen & cited),
            'review_candidates':run.get('candidate_findings', []),
            'review_records':sorted(review_records, key=lambda row:row['id']),
            'note':'Citation is not proof that the narrative is accurate or supported; human review is required.'}


async def model_eval(root: Path, db: Store, evidence: EvidenceStore, fixture: Path, image: str) -> dict:
    case = db.create_case('Public EVTX fixture model evaluation', '', 'Locate record 1 and its source')['id']
    item = evidence.register_file(case, fixture, source='upstream public test fixture', category='EVTX')
    provider = OpenAICompatibleProvider(ProviderConfig.from_environment(), capacity_root=root)
    if not provider.availability()['credential_configured']:
        return {'status':'not_run','reason':'The model credential is unavailable'}
    agent = InvestigationAgent(db, root, provider)
    os.environ['FORENSICBRIDGE_OGRE_IMAGE'] = image
    os.environ['PYTHONPATH'] = str(PROJECT / 'backend')
    started = time.perf_counter()
    run = await agent.run(case, 'Examine the event log. Locate event record 1, identify its event ID and timestamp, and cite source evidence and record IDs. State uncertainty.',
                          egress_approved=True, approved_processing=[{'evidence_id':item['id'],'parser':'evtx','host':'evaluation-host'}])
    return {'status':run['status'], 'seconds':time.perf_counter()-started, 'summary':run['summary'], 'error':run['error'],
            **assess_agent(run, db, case, item['id']), 'evidence_hash_match':evidence.verify(case,item['id'])['match']}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cli', required=True, type=Path)
    parser.add_argument('--windows-dir', required=True, type=Path)
    parser.add_argument('--image', required=True, help='Trusted local immutable sha256 image ID')
    parser.add_argument('--repetitions', type=int, default=3, choices=range(1,11))
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--authorize-model-egress', action='store_true', help='Explicitly allow sending the public fixture objective and MCP results to the configured NVIDIA provider')
    args = parser.parse_args()
    fixture = args.windows_dir / 'tests/data/evtx/kernel_pnp.evtx'
    mapping = args.windows_dir / 'configuration/evtx.xml'
    if digest(fixture) != FIXTURE_SHA256:
        raise SystemExit('Fixture SHA-256 does not match the ground truth')
    results = {'schema':'forensicbridge.fixture-evaluation.v1', 'recorded_at':datetime.now(timezone.utc).isoformat(), 'fixture_sha256':FIXTURE_SHA256,
               'ground_truth':{'event_record_id':1,'event_id':403,'timestamp':EXPECTED_TIMESTAMP,'record_count':EXPECTED_COUNT},
               'environment':{'platform':platform.platform(),'python':platform.python_version(),'cpu_count':os.cpu_count(),'image':args.image},
               'direct_cli':[], 'mcp':[], 'security_probes':{}, 'model':{'status':'not_run','reason':'External data transfer not authorized'},
               'limitations':['Automated direct CLI is not a timed human investigation.', 'One public fixture and one known record cannot establish general forensic accuracy.', 'Timing is environment-dependent and excludes setup and evidence registration.', 'No claim of performance improvement is made.', 'Hash matching is not proof of complete forensic soundness.', 'Security probes exercise three rejection cases only; prompt-injection resilience and comprehensive security are not established.']}
    with tempfile.TemporaryDirectory(prefix='fb-evaluation-') as temp:
        root = Path(temp)
        db = Store(root / 'forensicbridge.sqlite3')
        evidence = EvidenceStore(db, root / 'evidence')
        case = db.create_case('Public EVTX fixture evaluation', '', 'Verify a known event')['id']
        item = evidence.register_file(case, fixture, source='upstream public test fixture', category='EVTX')
        for _ in range(args.repetitions):
            results['direct_cli'].append(direct_cli(args.cli, fixture, mapping))
            outcome = asyncio.run(mcp_eval(root, case, item['id'], args.image))
            outcome['evidence_hash_match'] = evidence.verify(case, item['id'])['match']
            results['mcp'].append(outcome)
        other_case = db.create_case('Isolation probe', '', '')['id']
        results['security_probes'] = asyncio.run(security_eval(root, case, other_case, item['id'], args.image))
        if args.authorize_model_egress:
            results['model'] = asyncio.run(model_eval(root, db, evidence, fixture, args.image))
        results['audit_chain'] = db.verify_audit()
        results['fixture_hash_after'] = digest(fixture)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(results, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    print(f"Wrote {args.output}; direct runs: {len(results['direct_cli'])}; MCP runs: {len(results['mcp'])}; model: {results['model']['status']}")


if __name__ == '__main__':
    main()
