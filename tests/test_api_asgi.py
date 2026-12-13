"""Direct ASGI smoke test, requires FastAPI installed."""
import asyncio
import json
import sys
import tempfile
import os
import subprocess
import time
from unittest.mock import patch
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend'))
try:
    from forensicbridge.api import create_app
except ImportError:
    create_app = None


async def call(app, method, path, body=b'', token=None, query=b'', extra_headers=None):
    messages = []
    sent = False
    headers = [(b'content-type', b'application/json')]
    if token:
        headers.append((b'authorization', ('Bearer ' + token).encode()))
    if extra_headers:
        headers.extend(extra_headers)
    scope = {'type': 'http', 'asgi': {'version': '3.0'}, 'http_version': '1.1', 'method': method,
             'scheme': 'http', 'path': path, 'raw_path': path.encode(), 'query_string': query,
             'root_path': '', 'headers': headers, 'client': ('127.0.0.1', 1), 'server': ('127.0.0.1', 8000)}
    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {'type': 'http.request', 'body': body, 'more_body': False}
        return {'type': 'http.disconnect'}
    async def send(message):
        messages.append(message)
    await app(scope, receive, send)
    status = next(m['status'] for m in messages if m['type'] == 'http.response.start')
    content = b''.join(m.get('body', b'') for m in messages if m['type'] == 'http.response.body')
    return status, json.loads(content) if content else None


@unittest.skipIf(create_app is None, 'FastAPI unavailable')
class APITests(unittest.TestCase):
    def test_global_search_finds_real_case_evidence_and_completed_record(self):
        async def run(root):
            from forensicbridge.evidence import EvidenceStore
            from forensicbridge.store import Store
            token = 'test-token-' * 4
            app = create_app(root, token)
            status, _ = await call(app, 'GET', '/api/search', query=b'q=demo')
            self.assertEqual(status, 401)
            status, _ = await call(app, 'GET', '/api/search', token=token, query=b'q=x')
            self.assertEqual(status, 400)
            _, case = await call(app, 'POST', '/api/cases', json.dumps({'title':'Demo search case'}).encode(), token)
            source = root / 'input.txt'
            source.write_text('fixture bytes')
            store = Store(root / 'forensicbridge.sqlite3')
            evidence = EvidenceStore(store, root / 'evidence').register_file(
                case['id'], source, source='Test source', category='Event Log', name='Demo evidence')
            with store.connect() as db:
                db.execute('INSERT INTO processing_runs VALUES (?,?,?,?,?,?,NULL,?,NULL)',
                           ('run-one',case['id'],evidence['id'],'evtx','completed','2026-01-01T00:00:00Z',1))
                db.execute('INSERT INTO artifact_records VALUES (?,?,?,?,?,?,?,?)',
                           ('record-one',case['id'],evidence['id'],'run-one','windows_events','sample.jsonl',1,
                            json.dumps({'message':'needle event'})))
            for query, key in [('search','cases'),('evidence','evidence'),('needle','artifacts')]:
                status, result = await call(app, 'GET', '/api/search', token=token, query=('q='+query).encode())
                self.assertEqual(status, 200)
                self.assertEqual(len(result[key]), 1)
            self.assertEqual(result['artifacts'][0]['id'], 'record-one')
            self.assertNotIn('raw_json', result['artifacts'][0])
            _, absent = await call(app, 'GET', '/api/search', token=token, query=b'q=nonexistent')
            self.assertTrue(all(not absent[key] for key in ('cases','evidence','artifacts')))
        with tempfile.TemporaryDirectory() as tmp:
            asyncio.run(run(Path(tmp)))

    def test_dashboard_activity_requires_auth_and_tracks_case_events(self):
        async def run(root):
            token = 'test-token-' * 4
            app = create_app(root, token)
            status, _ = await call(app, 'GET', '/api/dashboard/activity')
            self.assertEqual(status, 401)
            _, case = await call(app, 'POST', '/api/cases', json.dumps({'title':'Dashboard case'}).encode(), token)
            status, activity = await call(app, 'GET', '/api/dashboard/activity', token=token)
            self.assertEqual(status, 200)
            self.assertEqual(len(activity), 1)
            self.assertEqual((activity[0]['case_id'], activity[0]['action']), (case['id'], 'case.created'))
            self.assertNotIn('details', activity[0])
        with tempfile.TemporaryDirectory() as tmp:
            asyncio.run(run(Path(tmp)))

    def test_report_export_metrics_require_auth_and_count_actual_export(self):
        async def run(root):
            token = 'test-token-' * 4
            app = create_app(root, token)
            status, _ = await call(app, 'GET', '/api/reports/metrics')
            self.assertEqual(status, 401)
            status, empty = await call(app, 'GET', '/api/reports/metrics', token=token)
            self.assertEqual(status, 200)
            self.assertEqual(empty['total_exports'], 0)
            _, case = await call(app, 'POST', '/api/cases', json.dumps({'title':'Report exports'}).encode(), token)
            _, report = await call(app, 'POST', f"/api/cases/{case['id']}/reports", token=token)
            _, before = await call(app, 'GET', '/api/reports/metrics', token=token)
            self.assertEqual(before['total_exports'], 0)
            status, exported = await call(app, 'GET', f"/api/cases/{case['id']}/reports/{report['id']}/export",
                                          token=token, query=b'format=json')
            self.assertEqual(status, 200)
            self.assertIn('evidence', exported)
            _, metrics = await call(app, 'GET', '/api/reports/metrics', token=token)
            self.assertEqual((metrics['total_exports'],metrics['exports_last_7_days']),(1,1))
            _, audit = await call(app, 'GET', '/api/audit/verify', token=token)
            self.assertTrue(audit['valid'])
        with tempfile.TemporaryDirectory() as tmp:
            asyncio.run(run(Path(tmp)))

    def test_model_configuration_persists_without_exposing_key(self):
        async def run(root):
            token = 'test-token-' * 4
            with patch.dict(os.environ, {'NVIDIA_API_KEY':'fallback-test-key'}):
                app = create_app(root, token)
                status, _ = await call(app, 'GET', '/api/model/config')
                self.assertEqual(status, 401)
                status, initial = await call(app, 'GET', '/api/model/config', token=token)
                self.assertEqual(status, 200)
                self.assertEqual(initial['provider_kind'], 'nvidia')
                body = json.dumps({'base_url':'https://models.example/v1', 'model':'custom-model',
                                   'api_key':'private-test-secret'}).encode()
                status, _ = await call(app, 'PUT', '/api/model/config', body)
                self.assertEqual(status, 401)
                self.assertFalse((root / '.model-provider.json').exists())
                status, changed = await call(app, 'PUT', '/api/model/config', body, token)
                self.assertEqual(status, 200)
                self.assertTrue(changed['credential_configured'])
                self.assertNotIn('private-test-secret', json.dumps(changed))
                status, selected = await call(app, 'GET', '/api/model', token=token)
                self.assertEqual((selected['provider'],selected['model']),('https://models.example/v1','custom-model'))
                _, audit = await call(app, 'GET', '/api/audit', token=token)
                self.assertNotIn('private-test-secret', json.dumps(audit))
                self.assertTrue(any(entry['action']=='model.configuration_updated' for entry in audit))
                restarted = create_app(root, token)
                _, persisted = await call(restarted, 'GET', '/api/model', token=token)
                self.assertTrue(persisted['credential_configured'])
                self.assertEqual(persisted['model'], 'custom-model')
                status, _ = await call(restarted, 'PUT', '/api/model/config',
                                       json.dumps({'base_url':'http://insecure.example/v1','model':'bad'}).encode(), token)
                self.assertEqual(status, 400)
                _, unchanged = await call(restarted, 'GET', '/api/model', token=token)
                self.assertEqual(unchanged['model'], 'custom-model')
                status, switched = await call(restarted, 'PUT', '/api/model/config',
                                              json.dumps({'base_url':'https://another.example/v1','model':'other'}).encode(), token)
                self.assertEqual(status, 200)
                self.assertFalse(switched['credential_configured'])
        with tempfile.TemporaryDirectory() as tmp:
            asyncio.run(run(Path(tmp)))

    def test_model_configuration_rejects_active_investigation(self):
        from forensicbridge.agent import InvestigationAgent
        async def run(root):
            token = 'test-token-' * 4
            async def hold(self, case_id, run_id):
                await asyncio.Event().wait()
            with patch.dict(os.environ, {'NVIDIA_API_KEY':'synthetic-test-key'}), patch.object(InvestigationAgent,'execute',hold):
                app = create_app(root, token)
                _, case = await call(app, 'POST', '/api/cases', json.dumps({'title':'Running'}).encode(), token)
                _, started = await call(app, 'POST', f"/api/cases/{case['id']}/investigations",
                                        json.dumps({'objective':'Test','authorize_external_data_transfer':True}).encode(), token)
                status, rejected = await call(app, 'PUT', '/api/model/config',
                                              json.dumps({'base_url':'https://models.example/v1','model':'new'}).encode(), token)
                self.assertEqual(status, 409)
                self.assertIn('active investigations', rejected['detail'])
                status, _ = await call(app, 'POST', f"/api/cases/{case['id']}/investigations/{started['id']}/stop", token=token)
                self.assertEqual(status, 200)
        with tempfile.TemporaryDirectory() as tmp:
            asyncio.run(run(Path(tmp)))

    def test_new_investigation_records_runtime_provider_selection(self):
        from forensicbridge.agent import InvestigationAgent
        from forensicbridge.store import Store
        async def run(root):
            token = 'test-token-' * 4
            async def finish(self, case_id, run_id):
                return self.get(case_id, run_id)
            with patch.object(InvestigationAgent, 'execute', finish):
                app = create_app(root, token)
                body = json.dumps({'base_url':'https://models.example/v1','model':'selected-model',
                                   'api_key':'synthetic-key'}).encode()
                status, _ = await call(app, 'PUT', '/api/model/config', body, token)
                self.assertEqual(status, 200)
                _, case = await call(app, 'POST', '/api/cases', json.dumps({'title':'Runtime provider'}).encode(), token)
                status, started = await call(app, 'POST', f"/api/cases/{case['id']}/investigations",
                                             json.dumps({'objective':'Inspect the case','authorize_external_data_transfer':True}).encode(), token)
                self.assertEqual(status, 202)
                await asyncio.sleep(0)
                with Store(root / 'forensicbridge.sqlite3').connect() as db:
                    context = db.execute('SELECT provider,model FROM agent_run_context WHERE run_id=?',
                                         (started['id'],)).fetchone()
                self.assertEqual(tuple(context), ('https://models.example/v1','selected-model'))
        with tempfile.TemporaryDirectory() as tmp:
            asyncio.run(run(Path(tmp)))

    def test_mcp_metrics_require_auth_and_report_recorded_errors(self):
        from forensicbridge.store import Store
        async def run(root):
            token = 'test-token-' * 4
            app = create_app(root, token)
            status, _ = await call(app, 'GET', '/api/mcp/metrics')
            self.assertEqual(status, 401)
            with Store(root / 'forensicbridge.sqlite3').connect() as db:
                db.execute('BEGIN IMMEDIATE')
                Store(root / 'forensicbridge.sqlite3')._audit(db, 'mcp.invoked', None,
                    {'tool':'engine_status','result':'error','error_type':'RuntimeError'})
            status, metrics = await call(app, 'GET', '/api/mcp/metrics', token=token)
            self.assertEqual(status, 200)
            self.assertEqual((metrics['total_calls'], metrics['errors']), (1, 1))
            self.assertEqual(metrics['recent_errors'][0]['tool'], 'engine_status')
        with tempfile.TemporaryDirectory() as tmp:
            asyncio.run(run(Path(tmp)))

    def test_mcp_metrics_count_actual_tool_failure(self):
        async def run(root):
            token = 'test-token-' * 4
            app = create_app(root, token)
            body = json.dumps({'case_id':'missing-case'}).encode()
            status, result = await call(app, 'POST', '/api/mcp/tools/list_case_evidence', body, token)
            self.assertEqual(status, 200)
            self.assertTrue(result['is_error'])
            status, metrics = await call(app, 'GET', '/api/mcp/metrics', token=token)
            self.assertEqual(status, 200)
            self.assertEqual((metrics['total_calls'], metrics['errors']), (1, 1))
            self.assertEqual(metrics['recent_errors'][0]['tool'], 'list_case_evidence')
        with tempfile.TemporaryDirectory() as tmp:
            asyncio.run(run(Path(tmp)))

    def test_investigation_tool_step_limit_reaches_run(self):
        from forensicbridge.agent import InvestigationAgent
        async def run(root):
            token='test-token-'*4
            async def finish(self,case_id,run_id):
                return self.get(case_id,run_id)
            with patch.dict(os.environ,{'NVIDIA_API_KEY':'synthetic-key'}), patch.object(InvestigationAgent,'execute',finish):
                app=create_app(root,token)
                status,case=await call(app,'POST','/api/cases',json.dumps({'title':'Limited'}).encode(),token)
                self.assertEqual(status,201)
                path=f"/api/cases/{case['id']}/investigations"
                base={'objective':'Review the case','authorize_external_data_transfer':True}
                for limit in (0,9):
                    status,_=await call(app,'POST',path,json.dumps({**base,'max_steps':limit}).encode(),token)
                    self.assertEqual(status,422)
                status,created=await call(app,'POST',path,json.dumps({**base,'max_steps':3}).encode(),token)
                self.assertEqual(status,202)
                self.assertEqual(created['max_steps'],3)
                await asyncio.sleep(0)
                status,saved=await call(app,'GET',f"{path}/{created['id']}",token=token)
                self.assertEqual(status,200)
                self.assertEqual(saved['max_steps'],3)
        with tempfile.TemporaryDirectory() as tmp:asyncio.run(run(Path(tmp)))

    def test_investigation_capacity_is_shared_and_released_on_stop(self):
        from forensicbridge.agent import InvestigationAgent
        from forensicbridge.store import Store
        async def run(root):
            token='test-token-'*4; started=[]
            async def hold(self,case_id,run_id):
                started.append(run_id)
                await asyncio.Event().wait()
            with patch.dict(os.environ,{'NVIDIA_API_KEY':'synthetic-key'}), patch.object(InvestigationAgent,'execute',hold):
                first=create_app(root,token); second=create_app(root,token)
                _,case=await call(first,'POST','/api/cases',json.dumps({'title':'Capacity'}).encode(),token)
                path=f"/api/cases/{case['id']}/investigations"
                body=json.dumps({'objective':'Synthetic','authorize_external_data_transfer':True}).encode()
                status,a=await call(first,'POST',path,body,token);self.assertEqual(status,202)
                status,b=await call(second,'POST',path,body,token);self.assertEqual(status,202)
                await asyncio.sleep(0)
                self.assertEqual(len(started),2)
                status,rejected=await call(first,'POST',path,body,token)
                self.assertEqual(status,429);self.assertIn('capacity is full',rejected['detail'])
                _,runs=await call(first,'GET',path,token=token);self.assertEqual(len(runs),2)
                status,stopped=await call(first,'POST',f"{path}/{a['id']}/stop",token=token)
                self.assertEqual((status,stopped['status']),(200,'cancelled'))
                status,c=await call(first,'POST',path,body,token);self.assertEqual(status,202)
                await asyncio.sleep(0)
                await call(first,'POST',f"{path}/{c['id']}/stop",token=token)
                await call(second,'POST',f"{path}/{b['id']}/stop",token=token)
                store=Store(root/'forensicbridge.sqlite3');self.assertTrue(store.verify_audit()['valid'])
                self.assertTrue(any(row['action']=='agent.capacity_rejected' for row in store.list_audit(case['id'])))
        with tempfile.TemporaryDirectory() as tmp:asyncio.run(run(Path(tmp)))

    def test_investigation_reservation_released_on_invalid_request(self):
        from forensicbridge.model_slots import investigation_slot
        async def run(root):
            token='test-token-'*4
            with patch.dict(os.environ,{'NVIDIA_API_KEY':'synthetic-key'}):
                app=create_app(root,token)
                _,case=await call(app,'POST','/api/cases',json.dumps({'title':'Capacity'}).encode(),token)
                path=f"/api/cases/{case['id']}/investigations"
                status,_=await call(app,'POST',path,json.dumps({'objective':'   ','authorize_external_data_transfer':True}).encode(),token)
                self.assertEqual(status,400)
                with investigation_slot(root),investigation_slot(root): pass
        with tempfile.TemporaryDirectory() as tmp:asyncio.run(run(Path(tmp)))

    def test_model_probe_respects_shared_capacity_without_external_request(self):
        from forensicbridge.model_slots import model_slot
        async def run(root):
            token='test-token-'*4
            with patch.dict(os.environ,{'NVIDIA_API_KEY':'synthetic-key'}):
                app=create_app(root,token)
                status,model=await call(app,'GET','/api/model',token=token)
                self.assertEqual(status,200);self.assertEqual(model['max_concurrent_requests'],2)
                with model_slot(root),model_slot(root):
                    status,result=await call(app,'POST','/api/model/test',token=token)
                self.assertEqual(status,200);self.assertFalse(result['completion_ok'])
                self.assertIn('capacity is full',result['message'])
        with tempfile.TemporaryDirectory() as tmp:asyncio.run(run(Path(tmp)))

    def test_mcp_management_reads_hash_claims_and_rejects_unlisted_tools(self):
        async def run(root):
            token='test-token-'*4;app=create_app(root,token)
            _,case=await call(app,'POST','/api/cases',json.dumps({'title':'MCP claims'}).encode(),token)
            _,item=await call(app,'POST',f"/api/cases/{case['id']}/evidence",b'synthetic',token,b'name=test&category=test')
            arguments=json.dumps({'case_id':case['id'],'evidence_id':item['id']}).encode()
            path='/api/mcp/tools/get_evidence_acquisition_hashes'
            self.assertEqual((await call(app,'POST',path,arguments))[0],401)
            with patch.dict(os.environ,{'PYTHONPATH':str(Path(__file__).resolve().parents[1]/'backend')}):
                status,result=await call(app,'POST',path,arguments,token)
                self.assertEqual(status,200);self.assertFalse(result['is_error'])
                self.assertEqual(result['result']['claims'],[])
                status,bad=await call(app,'POST',path,b'{}',token)
                self.assertEqual(status,200);self.assertTrue(bad['is_error'])
                status,_=await call(app,'POST','/api/mcp/tools/shell',b'{}',token)
                self.assertEqual(status,400)
        with tempfile.TemporaryDirectory() as tmp:asyncio.run(run(Path(tmp)))

    @unittest.skipUnless(Path('/proc/self/stat').exists(), 'Linux process identity unavailable')
    def test_manual_recovery_after_startup_preserves_live_and_unknown_work(self):
        from uuid import uuid4
        from forensicbridge.process_owner import process_identity
        from forensicbridge.store import Store, now
        async def run(root):
            token='test-token-'*4; app=create_app(root,token)
            _,case=await call(app,'POST','/api/cases',json.dumps({'title':'Recovery'}).encode(),token)
            _,item=await call(app,'POST',f"/api/cases/{case['id']}/evidence",b'synthetic',token,b'name=test&category=test')
            child=subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)'])
            try:
                identity=process_identity(child.pid)
                if identity is None: self.skipTest('Comparable Linux process identity unavailable')
                db=Store(root/'forensicbridge.sqlite3'); parser_id,agent_id,unknown_id=[str(uuid4()) for _ in range(3)]
                container='fb-ogre-'+uuid4().hex
                with db.connect() as conn:
                    conn.execute('INSERT INTO processing_runs VALUES (?,?,?,?,?,?,?,?,?)',(parser_id,case['id'],item['id'],'evtx','running',now(),None,None,None))
                    conn.execute('INSERT INTO processing_owners VALUES (?,?,?)',(parser_id,json.dumps(identity),container))
                    for run_id,owner in ((agent_id,identity),(unknown_id,{'host':'different-host'})):
                        conn.execute('INSERT INTO agent_runs VALUES (?,?,?,?,?,?,?,?)',(run_id,case['id'],'Review','running',now(),None,None,None))
                        conn.execute('INSERT INTO agent_owners VALUES (?,?,?)',(run_id,'test-owner',json.dumps(owner)))
                self.assertEqual((await call(app,'POST','/api/recovery/scan'))[0],401)
                with patch('forensicbridge.processing.subprocess.run') as cleanup:
                    cleanup.return_value.returncode=1
                    status,live=await call(app,'POST','/api/recovery/scan',token=token)
                    self.assertEqual((status,live['processing_interrupted'],live['investigations_interrupted']),(200,0,0))
                    cleanup.assert_not_called()
                    child.terminate();child.wait(timeout=5)
                    status,dead=await call(app,'POST','/api/recovery/scan',token=token)
                    self.assertEqual((status,dead['processing_interrupted'],dead['investigations_interrupted']),(200,1,1))
                    self.assertEqual(cleanup.call_count,1)
                    _,again=await call(app,'POST','/api/recovery/scan',token=token)
                    self.assertEqual((again['processing_interrupted'],again['investigations_interrupted']),(0,0))
                with db.connect() as conn:
                    self.assertEqual(conn.execute('SELECT status FROM processing_runs WHERE id=?',(parser_id,)).fetchone()[0],'interrupted')
                    self.assertEqual(conn.execute('SELECT status FROM agent_runs WHERE id=?',(agent_id,)).fetchone()[0],'interrupted')
                    self.assertEqual(conn.execute('SELECT status FROM agent_runs WHERE id=?',(unknown_id,)).fetchone()[0],'running')
                self.assertTrue(db.verify_audit()['valid'])
            finally:
                if child.poll() is None: child.kill();child.wait(timeout=5)
        with tempfile.TemporaryDirectory() as tmp: asyncio.run(run(Path(tmp)))

    def test_dashboard_artifact_summary_is_case_scoped_and_counts_completed_only(self):
        from uuid import uuid4
        from forensicbridge.store import Store, now
        async def run(root):
            token='test-token-'*4; app=create_app(root,token)
            _,case=await call(app,'POST','/api/cases',json.dumps({'title':'A'}).encode(),token)
            _,other=await call(app,'POST','/api/cases',json.dumps({'title':'B'}).encode(),token)
            async def upload(case_id):
                _,item=await call(app,'POST',f'/api/cases/{case_id}/evidence',b'synthetic',token,b'name=test&category=test')
                return item['id']
            item,other_item=await upload(case['id']),await upload(other['id'])
            store=Store(root/'forensicbridge.sqlite3')
            with store.connect() as db:
                for owner,eid,status,types in [(case['id'],item,'completed',['prefetch']*2+['events']+[f'type{i}' for i in range(8)]), (case['id'],item,'failed',['failed']), (other['id'],other_item,'completed',['private'])]:
                    run_id=str(uuid4())
                    db.execute('INSERT INTO processing_runs VALUES (?,?,?,?,?,?,?,?,?)',(run_id,owner,eid,'test',status,now(),now(),len(types),None))
                    db.executemany('INSERT INTO artifact_records VALUES (?,?,?,?,?,?,?,?)',[(str(uuid4()),owner,eid,run_id,kind,'test.jsonl',n,'{}') for n,kind in enumerate(types,1)])
            path=f"/api/cases/{case['id']}/artifacts/summary"
            self.assertEqual((await call(app,'GET',path))[0],401)
            status,summary=await call(app,'GET',path,token=token)
            self.assertEqual(status,200);self.assertEqual(summary['total'],11)
            self.assertEqual(summary['categories'][0],{'data_type':'prefetch','count':2})
            self.assertEqual((len(summary['categories']),summary['other_count']),(8,2))
            self.assertNotIn('private',json.dumps(summary));self.assertNotIn('failed',json.dumps(summary))
            status,second=await call(app,'GET',f"/api/cases/{other['id']}/artifacts/summary",token=token)
            self.assertEqual((status,second['total'],second['categories'][0]['data_type']),(200,1,'private'))
        with tempfile.TemporaryDirectory() as tmp: asyncio.run(run(Path(tmp)))

    def test_audit_search_requires_token_and_validates_filters(self):
        async def run(root):
            token='test-token-'*4;app=create_app(root,token)
            _,case=await call(app,'POST','/api/cases',json.dumps({'title':'Audit fixture'}).encode(),token)
            status,_=await call(app,'POST','/api/audit/search',b'{}')
            self.assertEqual(status,401)
            status,page=await call(app,'POST','/api/audit/search',json.dumps({'case_id':case['id'],'action':'case.created','limit':1}).encode(),token)
            self.assertEqual(status,200);self.assertEqual(len(page['entries']),1)
            self.assertEqual(page['entries'][0]['case_id'],case['id'])
            status,_=await call(app,'POST','/api/audit/search',json.dumps({'limit':201}).encode(),token)
            self.assertEqual(status,422)
            status,_=await call(app,'POST','/api/audit/search',json.dumps({'case_id':case['id'],'system_only':True}).encode(),token)
            self.assertEqual(status,400)
            status,legacy=await call(app,'GET','/api/audit',token=token,query=b'limit=1')
            self.assertEqual(status,200);self.assertEqual(len(legacy),1)
            from forensicbridge.store import Store
            store=Store(root/'forensicbridge.sqlite3')
            with store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                for i in range(1001): store._audit(db,'synthetic.bulk',None,{'ordinal':i})
            status,legacy=await call(app,'GET','/api/audit',token=token)
            self.assertEqual(status,200);self.assertEqual(len(legacy),1000)
            status,older=await call(app,'POST','/api/audit/search',json.dumps({'before_sequence':legacy[-1]['seq']}).encode(),token)
            self.assertEqual(status,200)
            self.assertTrue(any(entry['action']=='case.created' for entry in older['entries']))
        with tempfile.TemporaryDirectory() as tmp: asyncio.run(run(Path(tmp)))

    def test_acquisition_hash_registration_and_history(self):
        import hashlib
        async def run(root):
            token='test-token-'*4;app=create_app(root,token)
            _,case=await call(app,'POST','/api/cases',json.dumps({'title':'Claims'}).encode(),token)
            path=f"/api/cases/{case['id']}/evidence";query=b'name=fixture&category=test&acquisition=synthetic'
            status,_=await call(app,'POST',path,b'synthetic',token,query,[(b'x-acquisition-sha256',b'invalid')])
            self.assertEqual(status,422)
            status,item=await call(app,'POST',path,b'synthetic',token,query,[(b'x-acquisition-sha256',b'0'*64)])
            self.assertEqual(status,201)
            self.assertFalse(item['acquisition_hash_claim']['matches_registration'])
            self.assertEqual(item['acquisition'],'synthetic')
            path+=f"/{item['id']}/acquisition-hashes"
            digest=hashlib.sha256(b'synthetic').hexdigest()
            status,claim=await call(app,'POST',path,json.dumps({'sha256':digest,'note':'Corrected claim'}).encode(),token)
            self.assertEqual(status,201);self.assertTrue(claim['matches_registration'])
            status,claims=await call(app,'GET',path,token=token)
            self.assertEqual(status,200);self.assertEqual(len(claims),2)
            self.assertTrue(claims[0]['matches_registration'])
        with tempfile.TemporaryDirectory() as tmp:
            asyncio.run(run(Path(tmp)))

    def test_collection_modes_are_discoverable(self):
        async def run(root):
            token='test-token-'*4
            app=create_app(root,token)
            status, result=await call(app,'GET','/api/processing/capabilities',token=token)
            self.assertEqual(status,200)
            self.assertEqual({entry['name'] for entry in result['collection_modes']},{'folder_evtx_prefetch','orc_evtx'})
            self.assertIn('does not prove',result['note'])
            self.assertEqual(result['max_concurrent_workers'],2)
            self.assertEqual(result['max_evidence_bytes'],2*1024**3)
            self.assertEqual(result['evidence_hash_algorithm'],'SHA-256')
        with tempfile.TemporaryDirectory() as tmp:
            asyncio.run(run(Path(tmp)))

    def test_frontend_serving_keeps_api_protected_and_rejects_traversal(self):
        import httpx
        async def run(root):
            ui = root / 'ui'; assets = ui / 'assets'; assets.mkdir(parents=True)
            (ui / 'index.html').write_text('<html>fixture UI</html>')
            (assets / 'bundle.js').write_text('fixture script')
            (root / 'private.txt').write_text('private data')
            (assets / 'escape.txt').symlink_to(root / 'private.txt')
            token = 'test-token-' * 4
            app = create_app(root / 'data', token, ui_dir=ui)
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://test') as client:
                index = await client.get('/')
                self.assertEqual(index.status_code,200)
                self.assertIn('fixture UI',index.text)
                self.assertEqual(index.headers['cache-control'],'no-store')
                self.assertEqual((await client.get('/assets/bundle.js')).text,'fixture script')
                self.assertEqual((await client.get('/api/health')).status_code,401)
                self.assertEqual((await client.get('/api/health',headers={'Authorization':'Bearer '+token})).status_code,200)
                self.assertEqual((await client.get('/api/not-a-route')).status_code,404)
                self.assertEqual((await client.get('/assets/escape.txt')).status_code,404)
                self.assertEqual((await client.get('/assets/%2e%2e/private.txt')).status_code,404)
        with tempfile.TemporaryDirectory() as tmp:
            asyncio.run(run(Path(tmp)))

    def test_startup_recovers_a_killed_parser_owner(self):
        from forensicbridge.store import Store
        from forensicbridge.evidence import EvidenceStore
        from forensicbridge.process_owner import process_identity
        if process_identity(os.getpid()) is None:
            self.skipTest('Comparable Linux process identity unavailable')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = Store(root / 'forensicbridge.sqlite3')
            evidence = EvidenceStore(store,root / 'evidence')
            case = store.create_case('Recovery fixture','','')['id']
            source = root / 'synthetic'; source.write_bytes(b'synthetic')
            item = evidence.register_file(case,source,source='fixture',category='test')
            code = """import sys,time
from pathlib import Path
from unittest.mock import patch
from forensicbridge.store import Store
from forensicbridge.evidence import EvidenceStore
from forensicbridge.processing import Processing
root=Path(sys.argv[1]); db=Store(root/'forensicbridge.sqlite3'); ev=EvidenceStore(db,root/'evidence')
p=Processing(db,ev,root,None,'sha256:'+'a'*64)
def run(*args, **kwargs):
 print('running',flush=True); time.sleep(60)
with patch('forensicbridge.processing.receive_worker_output',run):
 p.process_ogre(sys.argv[2],sys.argv[3],'fixture','evtx')
"""
            env=os.environ.copy(); env['PYTHONPATH']=str(Path(__file__).resolve().parents[1]/'backend')
            child=subprocess.Popen([sys.executable,'-c',code,str(root),case,item['id']],stdout=subprocess.PIPE,text=True,env=env)
            try:
                self.assertEqual(child.stdout.readline().strip(),'running')
                with store.connect() as db:
                    run = dict(db.execute('SELECT * FROM processing_runs').fetchone())
                self.assertEqual(run['status'],'running')
                child.kill(); child.wait(timeout=5)
                with patch('forensicbridge.processing.subprocess.run') as cleanup:
                    cleanup.return_value.returncode=1
                    create_app(root,'test-token-'*4)
                    cleanup.assert_called_once()
                with store.connect() as db:
                    run = dict(db.execute('SELECT * FROM processing_runs').fetchone())
                self.assertEqual(run['status'],'interrupted')
                self.assertIn('unknown',run['error'])
                self.assertTrue(store.verify_audit()['valid'])
            finally:
                if child.poll() is None:
                    child.kill(); child.wait(timeout=5)
                child.stdout.close()

    def test_synthetic_model_probe_is_audited_without_case_data(self):
        async def run(root):
            token = 'test-token-' * 4
            def complete(self, messages, tools, *, evidence_egress_approved):
                self_test.assertTrue(evidence_egress_approved)
                self_test.assertNotIn('case_id', json.dumps(messages))
                return {'tool_calls':[{'id':'c1','type':'function','function':{'name':'forensicbridge_probe','arguments':'{"nonce":"forensicbridge-connectivity-check"}'}}]}
            self_test = self
            with patch.dict(os.environ, {'NVIDIA_API_KEY':'synthetic-test-key'}), patch('forensicbridge.provider.OpenAICompatibleProvider.complete', complete):
                app = create_app(root,token)
                status, probe = await call(app,'POST','/api/model/test',token=token)
                self.assertEqual(status,200)
                self.assertTrue(probe['tool_call_valid'])
                _, model = await call(app,'GET','/api/model',token=token)
                self.assertTrue(model['connectivity_tested'])
                _, audit = await call(app,'GET','/api/audit',token=token)
                self.assertTrue(any(event['action']=='model.connectivity_tested' for event in audit))
                self.assertNotIn('synthetic-test-key',json.dumps(audit))
        with tempfile.TemporaryDirectory() as tmp:
            asyncio.run(run(Path(tmp)))

    def test_background_run_can_be_stopped(self):
        async def run(root):
            token = 'test-token-' * 4
            def slow_model(self, messages, tools, *, evidence_egress_approved):
                time.sleep(0.5)
                return {'role': 'assistant', 'content': 'Synthetic summary'}
            with patch.dict(os.environ, {'NVIDIA_API_KEY': 'fake-test-key', 'PYTHONPATH': str(Path(__file__).resolve().parents[1] / 'backend')}), patch('forensicbridge.provider.OpenAICompatibleProvider.complete', slow_model):
                app = create_app(root, token)
                _, case = await call(app, 'POST', '/api/cases', json.dumps({'title':'Case'}).encode(), token)
                status, investigation = await call(app, 'POST', f"/api/cases/{case['id']}/investigations", json.dumps({'objective':'Check', 'authorize_external_data_transfer':True}).encode(), token)
                self.assertEqual(status, 202)
                await asyncio.sleep(0.15)
                status, stopped = await call(app, 'POST', f"/api/cases/{case['id']}/investigations/{investigation['id']}/stop", token=token)
                self.assertEqual(status, 200)
                self.assertEqual(stopped['status'], 'cancelled')
                status, audit = await call(app, 'GET', '/api/audit/verify', token=token)
                self.assertTrue(audit['valid'])
        with tempfile.TemporaryDirectory() as tmp:
            asyncio.run(run(Path(tmp)))

    def test_authenticated_case_evidence_workflow(self):
        async def run(root):
            token = 'test-token-' * 4
            app = create_app(root, token)
            with patch.dict(os.environ, {'PYTHONPATH': str(Path(__file__).resolve().parents[1] / 'backend')}):
                mcp_status, mcp = await call(app, 'GET', '/api/mcp/status', token=token)
            self.assertEqual(mcp_status, 200)
            self.assertTrue(mcp['connected'])
            self.assertIn('verify_evidence', {item['name'] for item in mcp['tools']})
            status, _ = await call(app, 'GET', '/api/cases')
            self.assertEqual(status, 401)
            status, case = await call(app, 'POST', '/api/cases', json.dumps({'title': 'Synthetic case'}).encode(), token)
            self.assertEqual(status, 201)
            status, _ = await call(app, 'POST', f"/api/cases/{case['id']}/investigations", json.dumps({'objective':'test', 'authorize_external_data_transfer':False}).encode(), token)
            self.assertEqual(status, 422)
            status, ev = await call(app, 'POST', f"/api/cases/{case['id']}/evidence", b'test data', token, b'name=fixture.txt&category=test&source=synthetic')
            self.assertEqual(status, 201)
            self.assertEqual(ev['name'], 'fixture.txt')
            status, result = await call(app, 'POST', f"/api/cases/{case['id']}/evidence/{ev['id']}/verify", token=token)
            self.assertEqual(status, 200)
            self.assertTrue(result['match'])
            status, audit = await call(app, 'GET', '/api/audit/verify', token=token)
            self.assertEqual(status, 200)
            self.assertTrue(audit['valid'])
        with tempfile.TemporaryDirectory() as tmp:
            asyncio.run(run(Path(tmp)))
