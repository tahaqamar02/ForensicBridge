import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend'))
from forensicbridge.store import Store
from forensicbridge.evidence import EvidenceStore
from forensicbridge.findings import Findings


class FindingsTests(unittest.TestCase):
    def test_evidence_references_and_review(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            db = Store(root / 'db')
            es = EvidenceStore(db, root / 'evidence')
            findings = Findings(db)
            a = db.create_case('A', '', '')['id']
            b = db.create_case('B', '', '')['id']
            source = root / 'sample'
            source.write_bytes(b'sample')
            item = es.register_file(a, source, source='synthetic', category='test')
            with self.assertRaises(ValueError):
                findings.add(b, 'Cross case', 'Unacceptable', 'observed', [item['id']])
            with self.assertRaises(ValueError):
                findings.add(a, 'Unreferenced', 'Unacceptable', 'observed', [])
            finding = findings.add(a, 'Review item', 'Observed sample', 'observed', [item['id']])
            findings.review(a, finding['id'], 'accepted')
            self.assertEqual(findings.list(a)[0]['review'], 'accepted')
            self.assertEqual(findings.list(a)[0]['evidence_ids'], [item['id']])
            findings.add_note(a, 'Human note')
            self.assertEqual(findings.notes(a)[0]['text'], 'Human note')
            self.assertTrue(db.verify_audit()['valid'])

    def test_supporting_and_contradictory_records_are_case_scoped(self):
        import json
        from uuid import uuid4
        from forensicbridge.processing import Processing
        from forensicbridge.reports import Reports
        from forensicbridge.store import now
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            db = Store(root / 'db')
            es = EvidenceStore(db, root / 'evidence')
            engine = Processing(db, es, root, None)
            findings = Findings(db)
            case = db.create_case('A','','')['id']
            other = db.create_case('B','','')['id']
            source = root / 'fixture'
            source.write_bytes(b'synthetic')
            item = es.register_file(case, source, source='test', category='test')
            run = str(uuid4())
            with db.connect() as conn:
                conn.execute('INSERT INTO processing_runs VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, NULL)', (run,case,item['id'],'Srum','running',now()))
            output = root / 'output'
            output.mkdir()
            (output / 'srum.test.jsonl').write_text('{"value":"support"}\n{"value":"conflict"}\n')
            (output / 'run.json').write_text(json.dumps({'parser':'Srum','record_count':2,'files':['srum.test.jsonl']}))
            engine._ingest(case,item['id'],run,output)
            with db.connect() as conn:
                ids = [row['id'] for row in conn.execute('SELECT id FROM artifact_records ORDER BY line')]
            refs = [{'record_id':ids[0],'role':'supporting','note':'Observed record'}, {'record_id':ids[1],'role':'contradictory','note':'Contrary record'}]
            with self.assertRaises(ValueError):
                findings.add(case,'Incomplete','Not available','observed',[],refs)
            engine._finish(case,run,'completed',2,None)
            with self.assertRaises(ValueError):
                findings.add(other,'Cross case','Not allowed','observed',[],refs)
            with self.assertRaises(ValueError):
                findings.add(case,'No support','Not allowed','observed',[],[refs[1]])
            result = findings.add(case,'Finding','Assess both records','observed',[],refs)
            self.assertEqual(result['evidence_ids'], [item['id']])
            self.assertEqual({ref['role'] for ref in result['record_references']}, {'supporting','contradictory'})
            self.assertTrue(all(ref['output_file']=='srum.test.jsonl' for ref in result['record_references']))
            reports = Reports(db)
            report = reports.generate(case)
            snapshot = report['snapshot']
            self.assertEqual(len(snapshot['findings'][0]['record_references']),2)
            import importlib.util
            if importlib.util.find_spec('reportlab') and importlib.util.find_spec('pypdf'):
                import io
                from pypdf import PdfReader
                text = '\n'.join(page.extract_text() or '' for page in PdfReader(io.BytesIO(reports.export(case,report['id'],'pdf'))).pages)
                self.assertIn('Supporting record', text)
                self.assertIn('Contradictory record', text)
                self.assertIn(ids[0], text)
                self.assertIn(ids[1], text)
            self.assertTrue(db.verify_audit()['valid'])
