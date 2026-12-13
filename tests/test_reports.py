import csv
import io
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend'))
from forensicbridge.store import Store
from forensicbridge.store import now
from forensicbridge.evidence import EvidenceStore
from forensicbridge.findings import Findings
from forensicbridge.processing import Processing
from forensicbridge.reports import Reports


class ReportsTests(unittest.TestCase):
    def test_report_preserves_case_scoped_agent_verification_time(self):
        from types import SimpleNamespace
        from forensicbridge.agent import InvestigationAgent
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); store = Store(root / 'db'); evidence = EvidenceStore(store, root / 'evidence')
            Findings(store); reports = Reports(store)
            case = store.create_case('Verification','','')['id']; other = store.create_case('Other','','')['id']
            source = root / 'source'; source.write_bytes(b'synthetic')
            item = evidence.register_file(case, source, source='test', category='test')
            foreign = evidence.register_file(other, source, source='test', category='test')
            agent = InvestigationAgent(store,root,SimpleNamespace(config=SimpleNamespace(model='test',base_url='https://test.invalid')))
            run = agent.prepare(case,'Review',egress_approved=True)
            agent._event(run['id'],case,'tool_requested',{'tool':'verify_evidence','arguments':{'case_id':case,'evidence_id':item['id']}})
            result = evidence.verify(case,item['id'])
            agent._event(run['id'],case,'tool_result',{'tool':'verify_evidence','result':{'is_error':False,'content':result}})
            agent._event(run['id'],case,'tool_requested',{'tool':'verify_evidence','arguments':{'case_id':case,'evidence_id':item['id']}})
            agent._event(run['id'],case,'tool_result',{'tool':'verify_evidence','result':{'is_error':False,'content':{**result,'evidence_id':foreign['id']}}})
            report = reports.generate(case)
            entries = report['snapshot']['agent_runs'][0]['tool_history']['entries']
            self.assertEqual(entries[0]['verification'],{'evidence_id':item['id'],'match':True,'checked_at':result['checked_at']})
            self.assertTrue(entries[0]['requested_at'])
            self.assertNotIn('verification',entries[1])
            self.assertEqual(report['snapshot']['evidence'][0]['last_verified_at'],result['checked_at'])
            evidence.verify(case,item['id'])
            self.assertEqual(reports.get(case,report['id'])['snapshot']['agent_runs'][0]['tool_history']['entries'][0]['verification']['checked_at'],result['checked_at'])
            if importlib.util.find_spec('pypdf') and importlib.util.find_spec('reportlab'):
                from pypdf import PdfReader
                text = '\n'.join(page.extract_text() or '' for page in PdfReader(io.BytesIO(reports.export(case,report['id'],'pdf'))).pages)
                self.assertIn('Recorded verification:',text)
                self.assertIn(result['checked_at'],text)
                self.assertNotIn(foreign['id'],text)
            self.assertTrue(store.verify_audit()['valid'])

    def test_tool_history_distinguishes_results_rejections_and_missing_results(self):
        from forensicbridge.reports import _agent_tool_history
        events = [
            {'seq':1,'kind':'tool_requested','payload':json.dumps({'tool':'list_case_evidence','purpose':'planning inventory'})},
            {'seq':2,'kind':'tool_result','payload':json.dumps({'tool':'list_case_evidence','result':{'is_error':False,'content':{'secret':'not copied'}}})},
            {'seq':3,'kind':'tool_rejected','payload':json.dumps({'tool':'process_ogre','reason':'not approved'})},
            {'seq':4,'kind':'tool_result','payload':json.dumps({'tool':'process_ogre','result':{'is_error':True}})},
            {'seq':5,'kind':'tool_requested','payload':json.dumps({'tool':'search_artifact_records'})},
        ]
        history = _agent_tool_history(events)
        self.assertEqual([entry['status'] for entry in history['entries']], ['returned_success','rejected','requested_no_recorded_result'])
        self.assertEqual(history['entries'][0]['purpose'],'planning inventory')
        self.assertNotIn('not copied',json.dumps(history))
        repeated = [dict(events[2],seq=i) for i in range(101)]
        limited = _agent_tool_history(repeated)
        self.assertEqual((len(limited['entries']),limited['total'],limited['truncated']),(100,101,True))

    def test_tool_history_marks_partial_searches_without_copying_records(self):
        from forensicbridge.reports import _agent_tool_history
        for content in ({'records':[], 'truncated':True}, {'records':[], 'offset':3},
                        {'records':[], 'next_offset':4}, {'records':[{'content_omitted':True}]}):
            with self.subTest(content=content):
                events=[{'seq':1,'kind':'tool_requested','payload':json.dumps({'tool':'search_artifact_records'})},
                        {'seq':2,'kind':'tool_result','payload':json.dumps({'tool':'search_artifact_records','result':{'is_error':False,'content':content}})}]
                self.assertTrue(_agent_tool_history(events)['entries'][0]['partial_result'])
        events=[{'seq':1,'kind':'tool_requested','payload':json.dumps({'tool':'search_artifact_records'})},
                {'seq':2,'kind':'tool_result','payload':json.dumps({'tool':'search_artifact_records','result':{'is_error':False,'content':{'records':[],'offset':0,'truncated':False,'next_offset':None}}})}]
        self.assertNotIn('partial_result',_agent_tool_history(events)['entries'][0])

    def test_ai_candidate_provenance_is_case_scoped_and_snapshotted(self):
        from types import SimpleNamespace
        from forensicbridge.agent import InvestigationAgent
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = Store(root / 'db')
            evidence = EvidenceStore(store, root / 'evidence')
            Findings(store)
            Processing(store, evidence, root, None)
            reports = Reports(store)
            case = store.create_case('Candidate sources','','')['id']
            other = store.create_case('Other','','')['id']
            source = root / 'synthetic'; source.write_bytes(b'synthetic')
            items = [evidence.register_file(owner,source,source='test',category='test') for owner in (case,other)]
            run_ids, record_ids = [str(uuid4()) for _ in range(2)], [str(uuid4()) for _ in range(2)]
            with store.connect() as db:
                for owner,item,run_id,record_id in zip((case,other),items,run_ids,record_ids):
                    db.execute('INSERT INTO processing_runs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
                               (run_id,owner,item['id'],'evtx','completed',now(),now(),1,None))
                    db.execute('INSERT INTO artifact_records VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
                               (record_id,owner,item['id'],run_id,'windows_events','ogre.windows_events.jsonl',42,'{}'))
            agent = InvestigationAgent(store,root,SimpleNamespace(config=SimpleNamespace(model='test',base_url='https://test.invalid')))
            run = agent.prepare(case,'Review',egress_approved=True,max_steps=3)
            agent._event(run['id'],case,'tool_requested',{'tool':'search_artifact_records','arguments':{'case_id':case}})
            agent._event(run['id'],case,'tool_result',{'tool':'search_artifact_records','result':{'is_error':False,'content':{'records':[],'truncated':True,'next_offset':1}}})
            agent._event(run['id'],case,'final_result',{'summary':'Test','findings':[{'title':'Candidate','narrative':'Review source','evidence_ids':[items[0]['id']],'record_ids':record_ids}],'missing_evidence':[],'rejected_findings':0})
            report = reports.generate(case)
            self.assertEqual(report['snapshot']['agent_runs'][0]['provider_context'],{'provider':'https://test.invalid','model':'test'})
            self.assertEqual(report['snapshot']['agent_runs'][0]['max_steps'],3)
            self.assertEqual(report['snapshot']['agent_runs'][0]['tool_history']['entries'][0]['status'],'returned_success')
            self.assertTrue(report['snapshot']['agent_runs'][0]['tool_history']['entries'][0]['partial_result'])
            candidate = report['snapshot']['agent_runs'][0]['structured_result']['findings'][0]
            self.assertEqual(candidate['record_references'][0],{'record_id':record_ids[0], 'evidence_id':items[0]['id'], 'run_id':run_ids[0], 'data_type':'windows_events', 'output_file':'ogre.windows_events.jsonl', 'line':42})
            self.assertEqual(candidate['record_references'][1],{'record_id':record_ids[1], 'unavailable':True})
            with store.connect() as db:
                db.execute('UPDATE artifact_records SET line=99 WHERE id=?', (record_ids[0],))
            saved = reports.get(case,report['id'])['snapshot']['agent_runs'][0]['structured_result']['findings'][0]
            self.assertEqual(saved['record_references'][0]['line'],42)
            if importlib.util.find_spec('pypdf') and importlib.util.find_spec('reportlab'):
                from pypdf import PdfReader
                text = '\n'.join(page.extract_text() or '' for page in PdfReader(io.BytesIO(reports.export(case,report['id'],'pdf'))).pages)
                self.assertIn('ogre.windows_events.jsonl:42',text)
                self.assertIn('Source unavailable at report generation',text)
                self.assertIn('https://test.invalid',text)
                self.assertIn('Model tool-step limit: 3',text)
                self.assertIn('search_artifact_records',text)
                self.assertIn('Search returned a partial page',text)
                self.assertNotIn(items[1]['id'],text)
            self.assertTrue(store.verify_audit()['valid'])

    def test_artifact_annotations_are_snapshotted_case_scoped_and_bounded(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = Store(root / 'db')
            evidence = EvidenceStore(store, root / 'evidence')
            Findings(store)
            processing = Processing(store, evidence, root, None)
            reports = Reports(store)
            case = store.create_case('Annotation report', '', '')['id']
            other = store.create_case('Other', '', '')['id']
            source = root / 'source'
            source.write_bytes(b'synthetic')
            item = evidence.register_file(case, source, source='test', category='test')
            run = str(uuid4())
            folder = root / 'output'
            folder.mkdir()
            (folder / 'srum.test.jsonl').write_text('{"value":"synthetic"}\n')
            (folder / 'run.json').write_text(json.dumps({'parser':'Srum','files':['srum.test.jsonl'],'record_count':1}))
            with store.connect() as db:
                db.execute('INSERT INTO processing_runs VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, NULL)',
                           (run, case, item['id'], 'Srum', 'running', now()))
            processing._ingest(case, item['id'], run, folder)
            processing._finish(case, run, 'completed', 1, None)
            record = processing.records(case)['records'][0]
            annotation = processing.annotate(case, record['id'], 'Review the source timestamp', ['review'])
            report = reports.generate(case)
            processing.annotate(case, record['id'], 'Added later', ['later'])
            snapshot = reports.get(case, report['id'])['snapshot']['artifact_annotations']
            self.assertEqual((snapshot['total'], snapshot['truncated']), (1, False))
            self.assertEqual(snapshot['entries'][0]['note'], annotation['note'])
            self.assertEqual(snapshot['entries'][0]['tags'], ['review'])
            self.assertEqual(snapshot['entries'][0]['record_id'], record['id'])
            self.assertEqual(snapshot['entries'][0]['evidence_id'], item['id'])
            self.assertEqual(snapshot['entries'][0]['output_file'], 'srum.test.jsonl')
            self.assertEqual(reports.generate(other)['snapshot']['artifact_annotations']['total'], 0)
            try:
                from pypdf import PdfReader
            except ImportError:
                pass
            else:
                pdf = PdfReader(io.BytesIO(reports.export(case, report['id'], 'pdf')))
                text = '\n'.join(page.extract_text() or '' for page in pdf.pages)
                self.assertIn('Review the source timestamp', text)
                self.assertIn(record['id'], text)
                self.assertNotIn('Added later', text)
            # Insert additional test data directly to exercise report truncation.
            with store.connect() as db:
                db.executemany('INSERT INTO artifact_annotations(record_id,note,tags,created_at) VALUES (?,?,?,?)',
                               [(record['id'], 'bulk test', '[]', now()) for _ in range(499)])
            limited = reports.generate(case)['snapshot']['artifact_annotations']
            self.assertEqual((limited['total'], len(limited['entries']), limited['truncated']), (501, 500, True))
            self.assertTrue(store.verify_audit()['valid'])

    def test_case_assets_report_snapshot_and_pdf(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            store = Store(root / 'db')
            EvidenceStore(store, root / 'evidence')
            Findings(store)
            reports = Reports(store)
            case = store.create_case('Assets', '', '')['id']
            other = store.create_case('Other', '', '')['id']
            host = store.add_case_asset(case, 'Synthetic workstation', 'host', 'Operator observation')
            snapshot = reports.generate(case)
            store.set_case_asset_status(case, host['id'], 'archived')
            self.assertEqual(reports.get(case, snapshot['id'])['snapshot']['assets'][0]['status'], 'active')
            self.assertEqual(reports.generate(other)['snapshot']['assets'], [])
            if importlib.util.find_spec('pypdf') and importlib.util.find_spec('reportlab'):
                from pypdf import PdfReader
                pdf = PdfReader(io.BytesIO(reports.export(case, snapshot['id'], 'pdf')))
                text = '\n'.join(page.extract_text() or '' for page in pdf.pages)
                self.assertIn('Synthetic workstation', text)
                self.assertIn('Operator observation', text)

    def test_acquisition_hash_claims_snapshot_and_pdf(self):
        import hashlib
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);store=Store(root/'db');evidence=EvidenceStore(store,root/'evidence');Findings(store);reports=Reports(store)
            case=store.create_case('Acquisition','','')['id'];source=root/'source';source.write_bytes(b'synthetic')
            digest=hashlib.sha256(b'synthetic').hexdigest()
            item=evidence.register_file(case,source,source='fixture',category='test',acquisition_sha256=digest)
            evidence.record_acquisition_hash(case,item['id'],'0'*64,'Contradictory acquisition log')
            report=reports.generate(case)
            evidence.record_acquisition_hash(case,item['id'],digest,'Added later')
            claims=reports.get(case,report['id'])['snapshot']['evidence'][0]['acquisition_hash_claims']
            self.assertEqual([claim['matches_registration'] for claim in claims],[True,False])
            self.assertEqual([claim['sequence'] for claim in claims],[1,2])
            if importlib.util.find_spec('pypdf') and importlib.util.find_spec('reportlab'):
                from pypdf import PdfReader
                pdf=PdfReader(io.BytesIO(reports.export(case,report['id'],'pdf')))
                text='\n'.join(page.extract_text() or '' for page in pdf.pages)
                self.assertIn('Contradictory acquisition log',text)
                self.assertNotIn('Added later',text)
                import copy
                from forensicbridge.pdf_report import render_pdf
                legacy=copy.deepcopy(report['snapshot'])
                for claim in legacy['evidence'][0]['acquisition_hash_claims']:
                    claim.pop('sequence')
                self.assertTrue(render_pdf(legacy,'pending').startswith(b'%PDF-'))

    def test_csv_spreadsheet_formula_is_neutralized(self):
        from forensicbridge.reports import csv_safe
        self.assertEqual(csv_safe('  =cmd()'), "'  =cmd()")
        self.assertEqual(csv_safe('ordinary'), 'ordinary')

    @unittest.skipUnless(importlib.util.find_spec('reportlab'), 'reportlab unavailable')
    def test_pdf_export_contains_case_and_findings(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            db = Store(root / 'db')
            EvidenceStore(db, root / 'evidence')
            findings = Findings(db)
            reports = Reports(db)
            case = db.create_case('PDF synthetic case', '<img src="http://127.0.0.1:1/no"/>', '')['id']
            findings.add(case, 'Synthetic hypothesis', 'Needs review', 'hypothesis', [])
            report = reports.generate(case)
            pdf = reports.export(case, report['id'], 'pdf')
            self.assertTrue(pdf.startswith(b'%PDF-'))
            self.assertIn(b'PDF synthetic case', pdf)
            self.assertIn(b'Synthetic hypothesis', pdf)
            if importlib.util.find_spec('pypdf'):
                from pypdf import PdfReader
                extracted = '\n'.join(page.extract_text() or '' for page in PdfReader(io.BytesIO(pdf)).pages)
                self.assertIn('PDF synthetic case', extracted)
                self.assertIn('Synthetic hypothesis', extracted)
            self.assertTrue(db.verify_audit()['valid'])

    def test_snapshot_and_exports_are_case_scoped(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            db = Store(root / 'db')
            evidence = EvidenceStore(db, root / 'evidence')
            findings = Findings(db)
            reports = Reports(db)
            case = db.create_case('A', '', '')['id']
            other = db.create_case('B', '', '')['id']
            source = root / 'evidence.txt'
            source.write_bytes(b'evidence')
            item = evidence.register_file(case, source, source='synthetic', category='test')
            findings.add(case, 'Observed', 'Evidence exists', 'observed', [item['id']])
            report = reports.generate(case)
            self.assertEqual(reports.review(case, report['id'], 'approved')['review'], 'approved')
            findings.add_note(case, 'Added after report')
            snapshot = json.loads(reports.export(case, report['id'], 'json'))
            self.assertEqual(snapshot['findings'][0]['evidence_ids'], [item['id']])
            self.assertEqual(snapshot['custody_events'][0]['evidence_id'], item['id'])
            self.assertEqual(snapshot['notes'], [])
            rows = list(csv.DictReader(io.StringIO(reports.export(case, report['id'], 'csv'))))
            self.assertEqual(rows[0]['sha256'], item['sha256'])
            with self.assertRaises(KeyError):
                reports.export(other, report['id'], 'json')
            self.assertTrue(db.verify_audit()['valid'])
