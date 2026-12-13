#!/usr/bin/env python3
"""Verify manual EVTX processing in an isolated Docker instance without a model key."""
import argparse
import asyncio
import hashlib
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

import httpx

EXPECTED = '0c7c258dd3c8c79362ec6b94e472c7fd74abb5133266a7823e0c3607876ebfab'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base-url', required=True)
    parser.add_argument('--token-file', type=Path, required=True)
    parser.add_argument('--fixture', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--mcp-container', help='Invoke parser and search over docker exec stdio in this container')
    parser.add_argument('--create-test-case', action='store_true', required=True)
    args = parser.parse_args()
    if args.mcp_container and not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}',args.mcp_container):
        raise SystemExit('Invalid container name')
    url = urlsplit(args.base_url)
    if url.scheme != 'http' or url.hostname not in ('127.0.0.1','localhost','::1') or url.username or url.password or url.path not in ('','/') or url.query or url.fragment:
        raise SystemExit('A loopback HTTP base URL is required')
    with args.fixture.open('rb') as stream:
        if hashlib.file_digest(stream,'sha256').hexdigest() != EXPECTED:
            raise SystemExit('Fixture hash does not match')
    token = args.token_file.read_text(encoding='ascii').strip()
    with httpx.Client(base_url=args.base_url,headers={'Authorization':'Bearer '+token},timeout=180,trust_env=False) as client:
        def result(response):
            response.raise_for_status()
            return response.json()
        model=result(client.get('/api/model'))
        if model['credential_configured']:
            raise SystemExit('Use an isolated instance without a model credential')
        case=result(client.post('/api/cases',json={'title':'No-model public fixture test'}))['id']
        base=f'/api/cases/{case}'
        evidence=result(client.post(base+'/evidence',params={'name':'kernel_pnp.evtx','category':'EVTX','source':'public fixture'},content=args.fixture.read_bytes()))['id']
        tool_count = None
        if args.mcp_container:
            from mcp import ClientSession, StdioServerParameters
            from mcp.client.stdio import stdio_client
            async def mcp_check():
                params=StdioServerParameters(command='docker',args=['exec','-i',args.mcp_container,'python','-m','forensicbridge.mcp_server'])
                async with stdio_client(params) as (read,write):
                    async with ClientSession(read,write) as session:
                        await session.initialize(); tools=await session.list_tools()
                        async def call(name,arguments):
                            response=await session.call_tool(name,arguments)
                            if response.isError or not isinstance(response.structuredContent,dict):
                                raise RuntimeError(f'MCP tool {name} failed')
                            return response.structuredContent
                        run=await call('process_ogre',{'case_id':case,'evidence_id':evidence,'host':'fixture','parser':'evtx'})
                        page=await call('search_artifact_records',{'case_id':case,'run_id':run['id'],'event_record_number':1,'event_id':403})
                        verification=await call('verify_evidence',{'case_id':case,'evidence_id':evidence})
                        return run,page['records'],verification,len(tools.tools)
            run,records,verification,tool_count=asyncio.run(mcp_check())
        else:
            run=result(client.post(base+'/processing/ogre',json={'evidence_id':evidence,'host':'fixture','parser':'evtx'}))
            records=result(client.get(base+'/artifacts',params={'event_record_number':1,'event_id':403}))['records']
            verification=result(client.post(base+'/evidence/'+evidence+'/verify'))
        audit=result(client.get('/api/audit/verify'))
    outcome={'schema':'forensicbridge.docker-no-model.v1','model_credential_configured':model['credential_configured'],
             'transport':'docker-exec-mcp' if args.mcp_container else 'api', 'mcp_tools_discovered':tool_count,
             'parser_status':run['status'],'record_count':run['record_count'],'expected_record_count':len(records),
             'expected_timestamp_found':any(isinstance(row.get('record'),dict) and row['record'].get('timestamp')=='2016-04-26T21:30:13.520562+00:00' for row in records),
             'evidence_hash_match':verification['match'],'audit_chain_valid':audit['valid'],
             'fixture_sha256':EXPECTED,'note':'One public fixture does not establish general parser compatibility.'}
    outcome['passed'] = (outcome['model_credential_configured'] is False and outcome['parser_status']=='completed'
                         and outcome['record_count']==123 and outcome['expected_record_count']==1
                         and outcome['expected_timestamp_found'] and outcome['evidence_hash_match'] is True
                         and outcome['audit_chain_valid'] is True and (not args.mcp_container or bool(tool_count)))
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(outcome,indent=2)+'\n',encoding='utf-8')
    print(f'Wrote {args.output}')
    if not outcome['passed']:
        raise SystemExit('Fixture check did not meet its recorded expectations')


if __name__ == '__main__':
    main()
