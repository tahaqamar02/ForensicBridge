"""Actual MCP stdio initialization, discovery, invocation and validation."""
import asyncio
import os
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

try:
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
except ImportError:
    ClientSession = None


@unittest.skipIf(ClientSession is None, 'MCP SDK unavailable')
class MCPTests(unittest.TestCase):
    def test_tool_errors_do_not_expose_local_paths_or_arbitrary_exception_text(self):
        sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'backend'))
        from forensicbridge.store import Store
        from forensicbridge.evidence import EvidenceStore
        from forensicbridge.mcp_server import public_tool_error
        self.assertEqual(public_tool_error(ValueError('fixture-secret')), 'Invalid input or unsupported evidence; inspect the local audit log.')
        self.assertEqual(public_tool_error(RuntimeError('fixture-secret')), 'ForensicBridge function failed; inspect the local audit log.')
        self.assertEqual(public_tool_error(ValueError('Unsupported DFIR-OGRE parser')), 'Unsupported DFIR-OGRE parser')
        async def run(root,case,item):
            env=os.environ.copy();env.update({'FORENSICBRIDGE_DATA_DIR':str(root),'PYTHONPATH':str(Path(__file__).resolve().parents[1]/'backend')})
            params=StdioServerParameters(command=sys.executable,args=['-m','forensicbridge.mcp_server'],env=env)
            async with stdio_client(params) as (read,write):
                async with ClientSession(read,write) as session:
                    await session.initialize()
                    result=await session.call_tool('verify_evidence',{'case_id':case,'evidence_id':item})
                    self.assertTrue(result.isError)
                    output=' '.join(getattr(part,'text','') for part in result.content)
                    self.assertIn('Evidence or storage is unavailable',output)
                    self.assertNotIn(str(root),output)
                    rejected=await session.call_tool('process_ogre',{'case_id':case,'evidence_id':item,'host':'test','parser':'not-supported'})
                    self.assertTrue(rejected.isError)
                    self.assertIn('Unsupported DFIR-OGRE parser',' '.join(getattr(part,'text','') for part in rejected.content))
        with tempfile.TemporaryDirectory(prefix='fb-private-path-') as tmp:
            root=Path(tmp);db=Store(root/'forensicbridge.sqlite3');ev=EvidenceStore(db,root/'evidence');case=db.create_case('A','','')['id']
            source=root/'source';source.write_bytes(b'synthetic');item=ev.register_file(case,source,source='test',category='test')
            ev._path(case,item['id']).unlink()
            asyncio.run(run(root,case,item['id']))
            self.assertEqual(ev.get(case,item['id'])['integrity'],'error')
            self.assertTrue(db.verify_audit()['valid'])

    def test_acquisition_hash_history_through_stdio(self):
        import hashlib
        sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'backend'))
        from forensicbridge.store import Store
        from forensicbridge.evidence import EvidenceStore
        async def run(root,case,other,item):
            env=os.environ.copy();env.update({'FORENSICBRIDGE_DATA_DIR':str(root),'PYTHONPATH':str(Path(__file__).resolve().parents[1]/'backend')})
            params=StdioServerParameters(command=sys.executable,args=['-m','forensicbridge.mcp_server'],env=env)
            async with stdio_client(params) as (read,write):
                async with ClientSession(read,write) as session:
                    await session.initialize()
                    args={'case_id':case,'evidence_id':item,'sha256':hashlib.sha256(b'synthetic').hexdigest(),'note':'fixture claim'}
                    result=await session.call_tool('record_evidence_acquisition_hash',args)
                    self.assertFalse(result.isError);self.assertTrue(result.structuredContent['matches_registration'])
                    history=await session.call_tool('get_evidence_acquisition_hashes',{'case_id':case,'evidence_id':item})
                    self.assertEqual(len(history.structuredContent['claims']),1)
                    denied=await session.call_tool('get_evidence_acquisition_hashes',{'case_id':other,'evidence_id':item})
                    self.assertTrue(denied.isError)
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);store=Store(root/'forensicbridge.sqlite3');ev=EvidenceStore(store,root/'evidence')
            case=store.create_case('Claims','','')['id'];other=store.create_case('Other','','')['id']
            source=root/'source';source.write_bytes(b'synthetic');item=ev.register_file(case,source,source='test',category='test')
            asyncio.run(run(root,case,other,item['id']))
            self.assertTrue(store.verify_audit()['valid'])

    def test_native_orc_through_stdio_when_configured(self):
        image=os.environ.get('FORENSICBRIDGE_TEST_ORC_IMAGE'); fixture=os.environ.get('FORENSICBRIDGE_TEST_ORC_FIXTURE')
        if not image or not fixture:
            self.skipTest('Set updated ORC worker image and pinned upstream ORC fixture')
        sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'backend'))
        from forensicbridge.store import Store
        from forensicbridge.evidence import EvidenceStore
        async def run(root,case,evidence):
            env=os.environ.copy();env.update({'FORENSICBRIDGE_DATA_DIR':str(root),'FORENSICBRIDGE_OGRE_IMAGE':image,'PYTHONPATH':str(Path(__file__).resolve().parents[1]/'backend')})
            params=StdioServerParameters(command=sys.executable,args=['-m','forensicbridge.mcp_server'],env=env)
            async with stdio_client(params) as (read,write):
                async with ClientSession(read,write) as session:
                    await session.initialize()
                    result=await session.call_tool('process_orc_evtx',{'case_id':case,'evidence_id':evidence,'host':'fixture-host','orc_id':'f879d036-b85e-4879-985e-4d4e6026fdae','collection_start':'2024-01-01T00:00:00Z'})
                    self.assertFalse(result.isError,str(result.content))
                    self.assertEqual(result.structuredContent['record_count'],22)
                    rows=await session.call_tool('search_artifact_records',{'case_id':case,'run_id':result.structuredContent['id']})
                    self.assertEqual(len(rows.structuredContent['records']),22)
                    self.assertTrue(all(row['evidence_id']==evidence for row in rows.structuredContent['records']))
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);db=Store(root/'forensicbridge.sqlite3');e=EvidenceStore(db,root/'evidence');case=db.create_case('ORC fixture','','')['id']
            item=e.register_file(case,Path(fixture),source='fixture',category='ORC')
            asyncio.run(run(root,case,item['id']))
            self.assertTrue(e.verify(case,item['id'])['match'])
            self.assertTrue(db.verify_audit()['valid'])

    def test_native_folder_through_stdio_when_configured(self):
        image = os.environ.get('FORENSICBRIDGE_TEST_FOLDER_IMAGE')
        windows = os.environ.get('FORENSICBRIDGE_TEST_WINDOWS_DIR')
        if not image or not windows:
            self.skipTest('Set folder worker image and upstream fixture directory')
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend'))
        from forensicbridge.store import Store
        from forensicbridge.evidence import EvidenceStore
        async def run(root, case, evtx, prefetch):
            env = os.environ.copy()
            env.update({'FORENSICBRIDGE_DATA_DIR':str(root),'FORENSICBRIDGE_OGRE_IMAGE':image,
                        'PYTHONPATH':str(Path(__file__).resolve().parents[1] / 'backend')})
            params = StdioServerParameters(command=sys.executable,args=['-m','forensicbridge.mcp_server'],env=env)
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    result = await session.call_tool('process_folder',{'case_id':case,'host':'fixture-host','entries':[{'evidence_id':evtx,'parser':'evtx'},{'evidence_id':prefetch,'parser':'prefetch'}]})
                    self.assertFalse(result.isError, str(result.content))
                    self.assertEqual([r['record_count'] for r in result.structuredContent['runs']],[123,5])
                    records = await session.call_tool('search_artifact_records',{'case_id':case,'run_id':result.structuredContent['runs'][1]['id']})
                    self.assertEqual(len(records.structuredContent['records']),5)
                    self.assertTrue(all(item['evidence_id']==prefetch for item in records.structuredContent['records']))
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); db=Store(root/'forensicbridge.sqlite3'); evidence=EvidenceStore(db,root/'evidence')
            case=db.create_case('Folder fixture','','')['id']; fixture=Path(windows)/'tests/data'
            evtx=evidence.register_file(case,fixture/'evtx/kernel_pnp.evtx',source='fixture',category='evtx')
            prefetch=evidence.register_file(case,fixture/'prefetch/W10-22H2/CMD.EXE-6D6290C5.pf',source='fixture',category='prefetch')
            asyncio.run(run(root,case,evtx['id'],prefetch['id']))
            self.assertTrue(db.verify_audit()['valid'])

    def test_zip_collection_through_stdio(self):
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend'))
        from forensicbridge.store import Store
        from forensicbridge.evidence import EvidenceStore

        async def run(root, case_id, parent_id):
            env = os.environ.copy()
            env.update({'FORENSICBRIDGE_DATA_DIR':str(root), 'PYTHONPATH':str(Path(__file__).resolve().parents[1] / 'backend')})
            params = StdioServerParameters(command=sys.executable, args=['-m','forensicbridge.mcp_server'], env=env)
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    listed = await session.call_tool('list_zip_members', {'case_id':case_id,'evidence_id':parent_id})
                    self.assertFalse(listed.isError)
                    self.assertEqual(listed.structuredContent['members'][0]['name'], 'host/test.evtx')
                    imported = await session.call_tool('import_zip_member', {'case_id':case_id,'evidence_id':parent_id,'index':0,'category':'EVTX'})
                    self.assertFalse(imported.isError)
                    self.assertEqual(imported.structuredContent['derivation']['parent_evidence_id'],parent_id)
                    return imported.structuredContent['id']
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = Store(root / 'forensicbridge.sqlite3')
            evidence = EvidenceStore(db, root / 'evidence')
            case = db.create_case('Synthetic', '', '')['id']
            path = root / 'test.zip'
            with zipfile.ZipFile(path, 'w') as archive:
                archive.writestr('host/test.evtx', b'synthetic')
            parent = evidence.register_file(case, path, source='synthetic', category='ZIP')
            child = asyncio.run(run(root, case, parent['id']))
            self.assertTrue(evidence.verify(case, child)['match'])
            self.assertTrue(db.verify_audit()['valid'])

    def test_stdio_verifies_registered_evidence(self):
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend'))
        from forensicbridge.store import Store
        from forensicbridge.evidence import EvidenceStore

        async def run(root, case_id, evidence_id):
            env = os.environ.copy()
            env['FORENSICBRIDGE_DATA_DIR'] = str(root)
            env['PYTHONPATH'] = str(Path(__file__).resolve().parents[1] / 'backend')
            params = StdioServerParameters(command=sys.executable, args=['-m', 'forensicbridge.mcp_server'], env=env)
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    response = await session.call_tool('verify_evidence', {'case_id': case_id, 'evidence_id': evidence_id})
                    self.assertFalse(response.isError)
                    self.assertTrue(response.structuredContent['match'])
                    search = await session.call_tool('search_case_evidence', {'case_id': case_id, 'query': 'fixture'})
                    self.assertEqual(search.structuredContent['total_matches'], 1)
                    self.assertEqual(search.structuredContent['matches'][0]['id'], evidence_id)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = Store(root / 'forensicbridge.sqlite3')
            evidence = EvidenceStore(db, root / 'evidence')
            case = db.create_case('Synthetic case', '', '')
            source = root / 'fixture.txt'
            source.write_bytes(b'synthetic test evidence')
            item = evidence.register_file(case['id'], source, source='synthetic', category='test')
            asyncio.run(run(root, case['id'], item['id']))
            self.assertEqual(evidence.get(case['id'], item['id'])['integrity'], 'match')
            self.assertTrue(db.verify_audit()['valid'])

    def test_real_srum_processing_through_mcp_when_configured(self):
        image = os.environ.get('FORENSICBRIDGE_TEST_IMAGE')
        fixture = os.environ.get('FORENSICBRIDGE_TEST_SRUM_FIXTURE')
        if not image or not fixture:
            self.skipTest('Set test image and upstream SRUM fixture paths')
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend'))
        from forensicbridge.store import Store
        from forensicbridge.evidence import EvidenceStore

        async def run(root, case_id, evidence_id):
            env = os.environ.copy()
            env['FORENSICBRIDGE_DATA_DIR'] = str(root)
            env['FORENSICBRIDGE_SRUM_IMAGE'] = image
            env['PYTHONPATH'] = str(Path(__file__).resolve().parents[1] / 'backend')
            params = StdioServerParameters(command=sys.executable, args=['-m', 'forensicbridge.mcp_server'], env=env)
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    result = await session.call_tool('process_srum', {'case_id':case_id, 'evidence_id':evidence_id, 'host':'fixture-host'})
                    self.assertFalse(result.isError, str(result.content))
                    self.assertEqual(result.structuredContent['record_count'], 2355)
                    result = await session.call_tool('search_artifact_records', {'case_id':case_id, 'query':'spoolsv.exe', 'data_type':'srum_app_timeline'})
                    self.assertFalse(result.isError)
                    self.assertTrue(result.structuredContent['records'])
                    self.assertEqual(result.structuredContent['records'][0]['evidence_id'], evidence_id)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = Store(root / 'forensicbridge.sqlite3')
            evidence = EvidenceStore(db, root / 'evidence')
            case = db.create_case('Synthetic', '', '')['id']
            item = evidence.register_file(case, Path(fixture), source='upstream fixture', category='SRUM')
            asyncio.run(run(root, case, item['id']))
            self.assertTrue(evidence.verify(case, item['id'])['match'])
            self.assertTrue(db.verify_audit()['valid'])

    def test_native_evtx_through_mcp_when_configured(self):
        image = os.environ.get('FORENSICBRIDGE_TEST_OGRE_IMAGE')
        windows = os.environ.get('FORENSICBRIDGE_TEST_WINDOWS_DIR')
        if not image or not windows:
            self.skipTest('Set native OGRE image and upstream fixture directory')
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend'))
        from forensicbridge.store import Store
        from forensicbridge.evidence import EvidenceStore

        async def run(root, case_id, evidence_id):
            env = os.environ.copy()
            env.update({'FORENSICBRIDGE_DATA_DIR':str(root), 'FORENSICBRIDGE_OGRE_IMAGE':image,
                        'PYTHONPATH':str(Path(__file__).resolve().parents[1] / 'backend')})
            params = StdioServerParameters(command=sys.executable, args=['-m', 'forensicbridge.mcp_server'], env=env)
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    result = await session.call_tool('process_ogre', {'case_id':case_id, 'evidence_id':evidence_id, 'host':'fixture-host', 'parser':'evtx'})
                    self.assertFalse(result.isError, str(result.content))
                    self.assertEqual(result.structuredContent['record_count'], 123)
                    records = await session.call_tool('search_artifact_records', {'case_id':case_id, 'run_id':result.structuredContent['id'], 'limit':5})
                    self.assertEqual(len(records.structuredContent['records']), 5)
                    self.assertEqual(records.structuredContent['records'][0]['evidence_id'], evidence_id)
                    exact = await session.call_tool('search_artifact_records', {'case_id':case_id, 'run_id':result.structuredContent['id'], 'event_record_number':1, 'event_id':403})
                    self.assertFalse(exact.isError, str(exact.content))
                    self.assertEqual(len(exact.structuredContent['records']),1)
                    self.assertEqual(exact.structuredContent['records'][0]['record']['system']['event_record_id'],1)
                    filtered = await session.call_tool('search_artifact_records', {
                        'case_id': case_id, 'host': 'FIXTURE-HOST',
                        'start': '2016-04-26T21:30:13Z', 'end': '2016-04-26T21:30:14Z',
                    })
                    self.assertFalse(filtered.isError, str(filtered.content))
                    self.assertTrue(filtered.structuredContent['records'])
                    absent = await session.call_tool('search_artifact_records', {
                        'case_id': case_id, 'host': 'unmatched-host',
                    })
                    self.assertEqual(absent.structuredContent['records'], [])
                    selected = records.structuredContent['records'][0]['id']
                    related = await session.call_tool('get_correlations', {'case_id':case_id, 'record_id':selected})
                    self.assertFalse(related.isError, str(related.content))
                    self.assertEqual(related.structuredContent['relationships'], [])
                    missing = await session.call_tool('get_correlations', {'case_id':case_id, 'record_id':'unknown'})
                    self.assertTrue(missing.isError)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = Store(root / 'forensicbridge.sqlite3')
            evidence = EvidenceStore(db, root / 'evidence')
            case = db.create_case('Synthetic', '', '')['id']
            item = evidence.register_file(case, Path(windows) / 'tests/data/evtx/kernel_pnp.evtx', source='upstream fixture', category='EVTX')
            asyncio.run(run(root, case, item['id']))
            self.assertTrue(evidence.verify(case, item['id'])['match'])
            self.assertTrue(db.verify_audit()['valid'])

    def test_case_findings_through_mcp(self):
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend'))
        from forensicbridge.store import Store
        from forensicbridge.evidence import EvidenceStore
        from forensicbridge.findings import Findings

        async def run(root, case_id, finding_id):
            env = os.environ.copy()
            env['FORENSICBRIDGE_DATA_DIR'] = str(root)
            env['PYTHONPATH'] = str(Path(__file__).resolve().parents[1] / 'backend')
            params = StdioServerParameters(command=sys.executable, args=['-m', 'forensicbridge.mcp_server'], env=env)
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    response = await session.call_tool('list_case_findings', {'case_id':case_id})
                    self.assertFalse(response.isError)
                    self.assertEqual(response.structuredContent['findings'][0]['id'], finding_id)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = Store(root / 'forensicbridge.sqlite3')
            evidence = EvidenceStore(db, root / 'evidence')
            findings = Findings(db)
            case = db.create_case('Synthetic', '', '')['id']
            item = findings.add(case, 'Hypothesis', 'Needs verification', 'hypothesis', [])
            asyncio.run(run(root, case, item['id']))
            self.assertTrue(db.verify_audit()['valid'])

    def test_stdio_discovery_and_invalid_requests(self):
        async def run(root):
            env = os.environ.copy()
            env['FORENSICBRIDGE_DATA_DIR'] = str(root)
            env['FORENSICBRIDGE_OGRE_CONFIG_DIR'] = str(root / 'missing')
            env['PYTHONPATH'] = str(Path(__file__).resolve().parents[1] / 'backend')
            params = StdioServerParameters(command=sys.executable, args=['-m', 'forensicbridge.mcp_server'], env=env)
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    result = await session.list_tools()
                    names = {tool.name for tool in result.tools}
                    self.assertEqual(names, {'engine_status', 'list_mappings', 'list_cases', 'list_case_evidence', 'verify_evidence', 'get_evidence_custody', 'get_evidence_acquisition_hashes', 'record_evidence_acquisition_hash', 'search_case_evidence', 'process_srum', 'process_ogre', 'process_folder', 'process_orc_evtx', 'process_local', 'search_artifact_records', 'list_processing_runs', 'get_timeline', 'get_logon_sequences', 'get_artifact_record', 'get_correlations', 'list_case_findings', 'list_zip_members', 'import_zip_member'})
                    status = await session.call_tool('engine_status', {})
                    self.assertFalse(status.isError)
                    mappings = await session.call_tool('list_mappings', {})
                    self.assertFalse(mappings.isError)
                    invalid = await session.call_tool('verify_evidence', {})
                    self.assertTrue(invalid.isError)
                    cross_case = await session.call_tool('list_case_evidence', {'case_id': 'not-a-case'})
                    self.assertTrue(cross_case.isError)
        with tempfile.TemporaryDirectory() as tmp:
            asyncio.run(run(Path(tmp)))
