import json
import csv
import io
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend'))
from forensicbridge.store import Store, now
from forensicbridge.evidence import EvidenceStore
from forensicbridge.processing import Processing


class ProcessingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.store = Store(self.root / 'db')
        self.evidence = EvidenceStore(self.store, self.root / 'evidence')
        self.case = self.store.create_case('Case', '', '')['id']
        self.other = self.store.create_case('Other', '', '')['id']
        source = self.root / 'test.dat'
        source.write_bytes(b'synthetic')
        self.item = self.evidence.register_file(self.case, source, source='synthetic', category='SRUM')
        self.engine = Processing(self.store, self.evidence, self.root, None)

    def test_event_identifiers_filter_completed_case_records_exactly(self):
        ids = [str(uuid4()) for _ in range(5)]; completed, pending = str(uuid4()), str(uuid4())
        rows = [({'system':{'event_record_id':1,'event_id':403}}, 'windows_events', completed),
                ({'system':{'event_record_id':10,'event_id':403}}, 'windows_events', completed),
                ({'system':{'event_record_id':'1','event_id':403}}, 'windows_events', completed),
                ({'system':{'event_record_id':1,'event_id':403}}, 'other', completed),
                ({'system':{'event_record_id':1,'event_id':403}}, 'windows_events', pending)]
        with self.store.connect() as db:
            for run, status in ((completed,'completed'),(pending,'running')):
                db.execute('INSERT INTO processing_runs VALUES (?,?,?,?,?,?,?,?,?)',(run,self.case,self.item['id'],'evtx',status,now(),None,None,None))
            for n,(record,kind,run) in enumerate(rows):
                db.execute('INSERT INTO artifact_records VALUES (?,?,?,?,?,?,?,?)',(ids[n],self.case,self.item['id'],run,kind,'events.jsonl',n+1,json.dumps(record)))
        found = self.engine.records(self.case,event_record_number=1,event_id=403)
        self.assertEqual([row['id'] for row in found['records']],[ids[0]])
        self.assertFalse(found['truncated']); self.assertIsNone(found['next_offset'])
        self.assertEqual(self.engine.records(self.other,event_record_number=1)['records'],[])
        self.assertEqual(self.engine.records(self.case,event_record_number=1,event_id=404)['records'],[])
        for invalid in (-1, 2**63, True, '1'):
            with self.assertRaises(ValueError): self.engine.records(self.case,event_record_number=invalid)
        with self.assertRaises(ValueError): self.engine.records(self.case,data_type='srum',event_id=403)
        self.assertTrue(self.store.verify_audit()['valid'])

    def test_folder_preflight_and_record_source_validation(self):
        engine = Processing(self.store, self.evidence, self.root, None, 'sha256:' + 'a' * 64)
        entry = {'evidence_id':self.item['id'], 'parser':'evtx'}
        with self.assertRaises(ValueError):
            engine.process_folder(self.case, 'host', [entry, entry])
        with self.assertRaises(KeyError):
            engine.process_folder(self.other, 'host', [entry])
        with self.assertRaises(ValueError):
            engine.process_folder(self.case, 'host', [{'evidence_id':self.item['id'], 'parser':'shell'}])
        self.assertEqual(engine.list_runs(self.case), [])
        run_id = str(uuid4())
        with self.store.connect() as db:
            db.execute('INSERT INTO processing_runs VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, NULL)',
                       (run_id,self.case,self.item['id'],'evtx','running',now()))
        out = self.root / 'folder-output'
        out.mkdir()
        (out / 'ogre.windows_events.jsonl').write_text(json.dumps({'ogre_md':{'computer':'host','data_type':'windows_events','archive_filename':'wrong.evtx'}}) + '\n')
        (out / 'run.json').write_text(json.dumps({'parser':'evtx','record_count':1,'files':['ogre.windows_events.jsonl']}))
        with self.assertRaisesRegex(ValueError, 'source metadata'):
            engine._ingest(self.case,self.item['id'],run_id,out,prefix='ogre',expected_parser='evtx',expected_source='correct.evtx',expected_host='host')
        with self.store.connect() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM artifact_records').fetchone()[0], 0)

    def test_orc_preflight_and_metadata_validation(self):
        engine = Processing(self.store, self.evidence, self.root, None, 'sha256:' + 'a' * 64)
        orc_id = 'f879d036-b85e-4879-985e-4d4e6026fdae'
        for collection_id, timestamp in [('not-a-uuid','2024-01-01T00:00:00Z'),
                                         (orc_id,'2024-01-01T00:00:00'),
                                         (orc_id,'2024-01-01T00:00:00.123456789Z')]:
            with self.assertRaises(ValueError):
                engine.process_orc_evtx(self.case,self.item['id'],'fixture-host',collection_id,timestamp)
        with self.assertRaises(KeyError):
            engine.process_orc_evtx(self.other,self.item['id'],'fixture-host',orc_id,'2024-01-01T00:00:00Z')
        run_id = str(uuid4())
        with self.store.connect() as db:
            db.execute('INSERT INTO processing_runs VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, NULL)',
                       (run_id,self.case,self.item['id'],'orc_evtx','running',now()))
        out=self.root/'orc-invalid';out.mkdir()
        meta={'computer':'fixture-host','orc_id':orc_id,'archive':'other.7z','data_type':'windows_events',
              'orc_start_date':'2024-01-01T00:00:00Z','archive_filename':'evtx/source.data'}
        (out/'ogre.windows_events.jsonl').write_text(json.dumps({'ogre_md':meta})+'\n')
        (out/'run.json').write_text(json.dumps({'parser':'orc_evtx','record_count':1,'files':['ogre.windows_events.jsonl']}))
        context={'orc_id':orc_id,'host':'fixture-host','collection_start_utc':'2024-01-01T00:00:00.000000000Z'}
        with self.assertRaisesRegex(ValueError,'ORC record source'):
            engine._ingest(self.case,self.item['id'],run_id,out,prefix='ogre',expected_parser='orc_evtx',expected_orc=context)
        with self.store.connect() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM artifact_records').fetchone()[0],0)

    def test_native_orc_evtx_when_configured(self):
        import hashlib
        image, fixture = os.environ.get('FORENSICBRIDGE_TEST_ORC_IMAGE'), os.environ.get('FORENSICBRIDGE_TEST_ORC_FIXTURE')
        if not image or not fixture:
            self.skipTest('Set updated ORC worker image and pinned upstream ORC fixture')
        fixture=Path(fixture)
        self.assertEqual(hashlib.sha256(fixture.read_bytes()).hexdigest(),'c92b5c0dd511c74df330c9f9a46afbb754f0cc3de3c4e6cf3c13e013081147b0')
        item=self.evidence.register_file(self.case,fixture,source='pinned upstream fixture',category='DFIR-ORC')
        engine=Processing(self.store,self.evidence,self.root,None,image)
        run=engine.process_orc_evtx(self.case,item['id'],'fixture-host','f879d036-b85e-4879-985e-4d4e6026fdae','2024-01-01T05:00:00+05:00')
        self.assertEqual((run['status'],run['record_count']),('completed',22))
        self.assertEqual(run['context']['collection_start_supplied'],'2024-01-01T05:00:00+05:00')
        self.assertEqual(run['context']['collection_start_utc'],'2024-01-01T00:00:00.000000000Z')
        rows=engine.records(self.case,run_id=run['id'])['records']
        self.assertEqual(len(rows),22)
        self.assertTrue(all(row['evidence_id']==item['id'] for row in rows))
        self.assertEqual(len({row['record']['ogre_md']['archive_filename'] for row in rows}),3)
        self.assertTrue(all(row['record']['ogre_md']['subarchive']=='Event.7z' for row in rows))
        self.assertTrue(self.evidence.verify(self.case,item['id'])['match'])
        self.assertEqual(hashlib.sha256(fixture.read_bytes()).hexdigest(),'c92b5c0dd511c74df330c9f9a46afbb754f0cc3de3c4e6cf3c13e013081147b0')
        from forensicbridge.findings import Findings
        from forensicbridge.reports import Reports
        Findings(self.store); reports=Reports(self.store); snapshot=reports.generate(self.case)
        self.assertEqual(snapshot['snapshot']['processing_runs'][0]['context']['metadata_source'],'operator_supplied')
        import importlib.util
        if importlib.util.find_spec('pypdf'):
            from pypdf import PdfReader
            text='\n'.join(page.extract_text() or '' for page in PdfReader(io.BytesIO(reports.export(self.case,snapshot['id'],'pdf'))).pages)
            self.assertIn('ORC metadata supplied by investigator',text)
            self.assertIn('2024-01-01T05:00:00+05:00',text)
        self.assertTrue(self.store.verify_audit()['valid'])
        invalid=self.evidence.register_file(self.case,self.root/'test.dat',source='synthetic',category='ORC')
        with self.assertRaisesRegex(RuntimeError,'Container parser exited'):
            engine.process_orc_evtx(self.case,invalid['id'],'fixture-host','f879d036-b85e-4879-985e-4d4e6026fdae','2024-01-01T00:00:00Z')
        failed=engine.evidence_runs(self.case,invalid['id'])['runs'][0]
        self.assertEqual(failed['status'],'failed')
        self.assertEqual(engine.records(self.case,run_id=failed['id'])['records'],[])
        self.assertTrue(self.evidence.verify(self.case,invalid['id'])['match'])
        self.assertTrue(self.store.verify_audit()['valid'])

    def test_native_folder_collection_when_configured(self):
        image = os.environ.get('FORENSICBRIDGE_TEST_FOLDER_IMAGE')
        windows = os.environ.get('FORENSICBRIDGE_TEST_WINDOWS_DIR')
        if not image or not windows:
            self.skipTest('Set folder worker image and upstream fixture directory')
        windows = Path(windows) / 'tests/data'
        evtx = self.evidence.register_file(self.case, windows / 'evtx/kernel_pnp.evtx', source='fixture', category='evtx')
        prefetch = self.evidence.register_file(self.case, windows / 'prefetch/W10-22H2/CMD.EXE-6D6290C5.pf', source='fixture', category='prefetch')
        engine = Processing(self.store,self.evidence,self.root,None,image)
        result = engine.process_folder(self.case,'fixture-host',[{'evidence_id':evtx['id'],'parser':'evtx'},{'evidence_id':prefetch['id'],'parser':'prefetch'}])
        self.assertEqual([r['record_count'] for r in result['runs']], [123,5])
        for run, item in zip(result['runs'], [evtx,prefetch]):
            self.assertEqual(run['status'],'completed')
            self.assertEqual(run['context'], {'mode':'folder','collection_id':result['collection_id'], 'host':'fixture-host','host_source':'operator_supplied'})
            self.assertEqual(engine.evidence_runs(self.case,item['id'])['runs'][0]['context'],run['context'])
            records = engine.records(self.case,run_id=run['id'])['records']
            self.assertTrue(records)
            self.assertTrue(all(record['evidence_id']==item['id'] for record in records))
            self.assertTrue(self.evidence.verify(self.case,item['id'])['match'])
        from forensicbridge.findings import Findings
        from forensicbridge.reports import Reports
        Findings(self.store)
        reports = Reports(self.store)
        report = reports.generate(self.case)
        self.assertEqual([run['context']['collection_id'] for run in report['snapshot']['processing_runs']], [result['collection_id']]*2)
        import importlib.util
        if importlib.util.find_spec('pypdf'):
            from pypdf import PdfReader
            text = '\n'.join(page.extract_text() or '' for page in PdfReader(io.BytesIO(reports.export(self.case,report['id'],'pdf'))).pages)
            self.assertIn(result['collection_id'],text)
            self.assertIn('Host supplied by investigator',text)
        self.assertTrue(self.store.verify_audit()['valid'])
        invalid = self.evidence.register_file(self.case, self.root / 'test.dat', source='fixture', category='evtx')
        with self.assertRaisesRegex(RuntimeError, 'Collection processing failed'):
            engine.process_folder(self.case,'fixture-host',[{'evidence_id':invalid['id'],'parser':'evtx'}])
        history = engine.evidence_runs(self.case,invalid['id'])['runs']
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]['status'],'failed')
        self.assertEqual(history[0]['context']['mode'],'folder')
        self.assertNotEqual(history[0]['context']['collection_id'],result['collection_id'])
        self.assertEqual(engine.records(self.case,run_id=history[0]['id'])['records'],[])
        self.assertTrue(self.evidence.verify(self.case,invalid['id'])['match'])
        self.assertTrue(self.store.verify_audit()['valid'])

    def test_interrupted_processing_owner_recovery(self):
        from forensicbridge.process_owner import process_identity
        if process_identity(os.getpid()) is None:
            self.skipTest('Comparable Linux process identity unavailable')
        child = subprocess.Popen([sys.executable, '-c', 'import time; print("ready",flush=True); time.sleep(60)'], stdout=subprocess.PIPE, text=True)
        self.addCleanup(lambda: child.poll() is None and child.kill())
        self.assertEqual(child.stdout.readline().strip(), 'ready')
        owner = process_identity(child.pid)
        self.assertIsNotNone(owner)
        dead1, dead2, live, legacy, unknown, foreign = (str(uuid4()) for _ in range(6))
        shared_container = 'fb-folder-' + uuid4().hex
        with self.store.connect() as db:
            for run in (dead1, dead2, live, legacy, unknown, foreign):
                db.execute('INSERT INTO processing_runs VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, NULL)',
                           (run,self.case,self.item['id'],'evtx','running',now()))
            db.executemany('INSERT INTO processing_owners VALUES (?, ?, ?)', [
                (dead1,json.dumps(owner),shared_container), (dead2,json.dumps(owner),shared_container),
                (live,json.dumps(process_identity(os.getpid())),'fb-ogre-' + uuid4().hex),
                (unknown,None,'fb-ogre-' + uuid4().hex),
                (foreign,json.dumps({**owner,'namespace':owner['namespace']+1}),'fb-ogre-' + uuid4().hex)])
        with patch('forensicbridge.processing.subprocess.run') as cleanup:
            cleanup.return_value.returncode = 1
            self.assertEqual(self.engine.recover_interrupted(), 0)
            cleanup.assert_not_called()
            child.terminate()
            child.wait(timeout=5)
            child.stdout.close()
            self.assertEqual(self.engine.recover_interrupted(), 2)
            self.assertEqual(cleanup.call_count, 1)  # Shared folder container is cleaned up once.
            self.assertEqual(self.engine.recover_interrupted(), 0)
        runs = {run['id']:run for run in self.engine.list_runs(self.case)}
        self.assertEqual([runs[run]['status'] for run in (dead1,dead2)], ['interrupted','interrupted'])
        self.assertEqual([runs[run]['status'] for run in (live,legacy,unknown,foreign)], ['running'] * 4)
        self.assertTrue(self.store.verify_audit()['valid'])
        self.assertEqual(sum(row['action']=='parser.interrupted' for row in self.store.list_audit(self.case)),2)
        audit = next(row for row in self.store.list_audit(self.case) if row['action']=='parser.cleanup_attempted')
        self.assertFalse(json.loads(audit['details'])['removed'])

    def test_old_worker_protocol_fails_with_rebuild_guidance_when_configured(self):
        image=os.environ.get('FORENSICBRIDGE_TEST_OLD_OGRE_IMAGE')
        windows=os.environ.get('FORENSICBRIDGE_TEST_WINDOWS_DIR')
        if not image or not windows:
            self.skipTest('Set an old worker image and upstream fixture directory')
        item=self.evidence.register_file(self.case,Path(windows)/'tests/data/evtx/kernel_pnp.evtx',source='fixture',category='evtx')
        engine=Processing(self.store,self.evidence,self.root,None,image)
        with self.assertRaisesRegex(RuntimeError,'rebuild the worker image'):
            engine.process_ogre(self.case,item['id'],'fixture-host','evtx')
        history=engine.evidence_runs(self.case,item['id'])['runs']
        self.assertEqual(history[0]['status'],'failed')
        self.assertEqual(engine.records(self.case,run_id=history[0]['id'])['records'],[])
        self.assertTrue(self.evidence.verify(self.case,item['id'])['match'])
        self.assertTrue(self.store.verify_audit()['valid'])

    def test_invalid_image_and_disabled_processing(self):
        with self.assertRaises(ValueError):
            Processing(self.store, self.evidence, self.root, 'untrusted:latest')
        with self.assertRaises(RuntimeError):
            self.engine.process_srum(self.case, self.item['id'], 'host')
        self.assertEqual(self.engine.list_runs(self.case), [])

    def test_evidence_processing_history_is_case_scoped_and_bounded(self):
        self.assertEqual(self.engine.evidence_runs(self.case, self.item['id']), {'runs':[], 'truncated':False})
        with self.assertRaises(KeyError):
            self.engine.evidence_runs(self.other, self.item['id'])
        with self.store.connect() as db:
            for index in range(102):
                db.execute('INSERT INTO processing_runs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
                           (str(uuid4()), self.case, self.item['id'], 'evtx',
                            'failed' if index == 101 else 'completed',
                            f'2026-01-01T00:{index // 60:02d}:{index % 60:02d}+00:00',
                            None, None, 'Synthetic error' if index == 101 else None))
        history = self.engine.evidence_runs(self.case, self.item['id'])
        self.assertTrue(history['truncated'])
        self.assertEqual(len(history['runs']), 100)
        self.assertEqual(history['runs'][0]['status'], 'failed')
        self.assertEqual(history['runs'][0]['error'], 'Synthetic error')

    def test_host_validation_rejects_option_and_shell_metacharacters(self):
        engine = Processing(self.store, self.evidence, self.root, 'sha256:' + 'a' * 64)
        for host in ('-bad;id', 'host name', '../escape', 'x' * 65):
            with self.subTest(host=host), self.assertRaises(ValueError):
                engine.process_srum(self.case, self.item['id'], host)
        self.assertEqual(engine.list_runs(self.case), [])

    def test_untrusted_output_path_rejected_without_partial_index(self):
        run_id = str(uuid4())
        with self.store.connect() as db:
            db.execute('INSERT INTO processing_runs VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, NULL)', (run_id, self.case, self.item['id'], 'Srum', 'running', now()))
        out = self.root / 'output'
        out.mkdir()
        (out / 'srum.valid.jsonl').write_text('{"key":"value"}\n')
        (out / 'run.json').write_text(json.dumps({'parser':'Srum','record_count':1,'files':['srum.valid.jsonl', '../escape']}))
        with self.assertRaises(ValueError):
            self.engine._ingest(self.case, self.item['id'], run_id, out)
        with self.store.connect() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM artifact_records').fetchone()[0], 0)

    def test_record_pagination_handles_large_rows_and_audits_access(self):
        from forensicbridge.agent_output import collect_references
        run_id = str(uuid4())
        with self.store.connect() as db:
            db.execute('INSERT INTO processing_runs VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, NULL)',
                       (run_id, self.case, self.item['id'], 'Srum', 'running', now()))
        out = self.root / 'large-page'; out.mkdir()
        rows = [json.dumps({'text':'a'*600000}), json.dumps({'text':'b'*600000}),
                json.dumps({'text':'c'*1100000}), json.dumps({'text':'last record'})]
        (out / 'srum.test.jsonl').write_text('\n'.join(rows)+'\n')
        (out / 'run.json').write_text(json.dumps({'parser':'Srum','record_count':4,'files':['srum.test.jsonl']}))
        self.engine._ingest(self.case,self.item['id'],run_id,out)
        self.engine._finish(self.case,run_id,'completed',4,None)
        first = self.engine.records(self.case,run_id=run_id,limit=50)
        self.assertEqual(len(first['records']),1)
        self.assertTrue(first['truncated'])
        self.assertEqual(first['next_offset'],1)
        second = self.engine.records(self.case,run_id=run_id,limit=50,offset=first['next_offset'])
        self.assertEqual(len(second['records']),3)
        self.assertIsNone(second['next_offset'])
        oversized = second['records'][1]
        self.assertTrue(oversized['content_omitted'])
        self.assertIsNone(oversized['raw_json'])
        self.assertIsNone(oversized['record'])
        refs, record_refs = set(), set()
        collect_references('search_artifact_records',{'is_error':False,'content':second},refs,record_refs)
        self.assertNotIn(oversized['id'],record_refs)
        self.assertEqual(self.engine.record(self.case,oversized['id'])['raw_json'],rows[2])
        events = [entry for entry in self.store.list_audit(self.case) if entry['action']=='artifact.records_searched']
        self.assertEqual(len(events),2)
        latest = json.loads(events[0]['details'])
        self.assertEqual(latest['content_omitted'],1)
        self.assertEqual(latest['record_ids'],[entry['id'] for entry in second['records']])
        self.assertNotIn('last record',events[0]['details'])
        self.assertTrue(any(entry['action']=='artifact.accessed' for entry in self.store.list_audit(self.case)))
        self.assertTrue(self.store.verify_audit()['valid'])

    def test_exact_record_text_preserves_large_and_precise_numbers(self):
        run_id = str(uuid4())
        with self.store.connect() as db:
            db.execute('INSERT INTO processing_runs VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, NULL)', (run_id, self.case, self.item['id'], 'Srum', 'running', now()))
        out = self.root / 'exact-output'
        out.mkdir()
        raw = '{ "large": 3038287259199220000, "decimal": 1.234567890123456789 }'
        (out / 'srum.test.jsonl').write_text(raw + '\n')
        (out / 'run.json').write_text(json.dumps({'parser':'Srum', 'record_count':1, 'files':['srum.test.jsonl']}))
        self.assertEqual(self.engine._ingest(self.case, self.item['id'], run_id, out), 1)
        self.engine._finish(self.case, run_id, 'completed', 1, None)
        row = self.engine.records(self.case, run_id=run_id)['records'][0]
        self.assertEqual(row['raw_json'], raw)
        self.assertEqual(self.engine.record(self.case, row['id'])['raw_json'], raw)
        with self.assertRaises(KeyError):
            self.engine.record(self.other, row['id'])
        self.assertEqual(row['record']['large'], 3038287259199220000)

    def test_artifact_filters_and_annotations_scope(self):
        run_id = str(uuid4())
        with self.store.connect() as db:
            db.execute('INSERT INTO processing_runs VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, NULL)',
                       (run_id, self.case, self.item['id'], 'ntfs_info', 'running', now()))
        out = self.root / 'filter-output'
        out.mkdir()
        raw = {
            'file_name': 'sample.exe',
            'si_creation_date': '2024-01-01T00:00:00Z',
            'si_lastmod_date': '2024-01-03T00:00:00Z',
            'ogre_md': {'computer': 'Workstation-1'},
        }
        (out / 'ogre.ntfsinfo.jsonl').write_text(json.dumps(raw) + '\n')
        (out / 'run.json').write_text(json.dumps({'parser':'ntfs_info', 'record_count':1, 'files':['ogre.ntfsinfo.jsonl']}))
        self.engine._ingest(self.case, self.item['id'], run_id, out, prefix='ogre', expected_parser='ntfs_info')
        with self.store.connect() as db:
            record_id = db.execute('SELECT id FROM artifact_records WHERE run_id=?', (run_id,)).fetchone()['id']
        self.assertEqual(self.engine.records(self.case, host='workstation-1')['records'], [])
        with self.assertRaises(KeyError):
            self.engine.annotate(self.case, record_id, 'Unfinished', [])
        self.engine._finish(self.case, run_id, 'completed', 1, None)

        records = self.engine.records(self.case, host='WORKSTATION-1', query='sample.exe',
                                      start='2024-01-01T01:00:00+01:00', end='2024-01-01T00:00:00Z')
        self.assertEqual([row['id'] for row in records['records']], [record_id])
        self.assertEqual(self.engine.records(self.case, host='other')['records'], [])
        self.assertEqual(self.engine.records(self.case, start='2024-01-02T00:00:00Z',
                                            end='2024-01-02T23:59:59Z')['records'], [])
        with self.assertRaises(ValueError):
            self.engine.records(self.case, start='2024-01-02T00:00:00')
        with self.assertRaises(KeyError):
            self.engine.annotate(self.other, record_id, 'Wrong case', [])
        with self.assertRaises(KeyError):
            self.engine.annotations(self.other, record_id)
        with self.assertRaises(ValueError):
            self.engine.annotate(self.case, record_id, '', [])
        self.assertEqual(self.engine.annotations(self.case, record_id), [])
        annotation = self.engine.annotate(self.case, record_id, 'Review timestamp provenance', [' review ', 'review'])
        self.assertEqual(annotation['tags'], ['review'])
        self.assertEqual(self.engine.annotations(self.case, record_id), [annotation])
        self.assertEqual(self.engine.record(self.case, record_id)['raw_json'], json.dumps(raw))
        self.assertTrue(self.store.verify_audit()['valid'])
        self.assertTrue(any(event['action'] == 'artifact.annotated' for event in self.store.list_audit(self.case)))

    def test_output_commitment_detects_changes_and_is_case_scoped(self):
        run_id = str(uuid4())
        with self.store.connect() as db:
            db.execute('INSERT INTO processing_runs VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, NULL)', (run_id, self.case, self.item['id'], 'Srum', 'running', now()))
        out = self.root / 'derived' / self.case / run_id
        out.mkdir(parents=True)
        path = out / 'srum.test.jsonl'
        path.write_text('{"value":1}\n')
        (out / 'run.json').write_text(json.dumps({'parser':'Srum', 'record_count':1, 'files':[path.name]}))
        self.engine._ingest(self.case, self.item['id'], run_id, out)
        self.engine._finish(self.case, run_id, 'completed', 1, None)
        commitment = self.engine.outputs(self.case, run_id)[0]
        self.assertEqual(commitment['record_count'], 1)
        self.assertTrue(self.engine.verify_output(self.case, run_id, path.name)['match'])
        with self.assertRaises(KeyError):
            self.engine.outputs(self.other, run_id)
        with self.assertRaises(KeyError):
            self.engine.verify_output(self.other, run_id, path.name)
        with self.assertRaises(ValueError):
            self.engine.verify_output(self.case, run_id, '../srum.test.jsonl')
        path.write_text('{"value":2}\n')
        self.assertFalse(self.engine.verify_output(self.case, run_id, path.name)['match'])
        from forensicbridge.reports import Reports
        from forensicbridge.findings import Findings
        Findings(self.store)
        snapshot = Reports(self.store).generate(self.case)['snapshot']
        self.assertEqual(snapshot['processing_outputs'][0]['sha256'], commitment['sha256'])

    def test_selected_record_export_preserves_raw_data_and_rejects_other_cases(self):
        run_id = str(uuid4())
        with self.store.connect() as db:
            db.execute('INSERT INTO processing_runs VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, NULL)', (run_id, self.case, self.item['id'], 'Srum', 'running', now()))
        out = self.root / 'export-output'
        out.mkdir()
        raw = '{ "number":3038287259199220000, "text":"=formula" }'
        (out / 'srum.test.jsonl').write_text(raw + '\n')
        (out / 'run.json').write_text(json.dumps({'parser':'Srum', 'record_count':1, 'files':['srum.test.jsonl']}))
        self.engine._ingest(self.case, self.item['id'], run_id, out)
        record_id = self.engine.records(self.case)['records']
        self.assertEqual(record_id, [])  # unfinished runs are inaccessible
        self.engine._finish(self.case, run_id, 'completed', 1, None)
        record_id = self.engine.records(self.case)['records'][0]['id']
        exported = json.loads(self.engine.export_records(self.case, [record_id], 'json'))
        self.assertEqual(exported['records'][0]['raw_json'], raw)
        self.assertEqual(exported['records'][0]['evidence_id'], self.item['id'])
        row = next(csv.DictReader(io.StringIO(self.engine.export_records(self.case, [record_id], 'csv'))))
        self.assertEqual(row['raw_json'], raw)
        self.assertEqual(row['output_file'], 'srum.test.jsonl')
        with self.assertRaises(KeyError):
            self.engine.export_records(self.other, [record_id], 'json')
        with self.assertRaises(ValueError):
            self.engine.export_records(self.case, [record_id, record_id], 'json')
        self.assertTrue(self.store.verify_audit()['valid'])
        self.assertEqual(sum(item['action'] == 'artifact.records_exported' for item in self.store.list_audit(self.case)), 2)

    def test_timeline_export_filters_provenance_and_csv_safety(self):
        run_id = str(uuid4())
        with self.store.connect() as db:
            db.execute('INSERT INTO processing_runs VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, NULL)', (run_id, self.case, self.item['id'], 'Prefetch', 'running', now()))
        out = self.root / 'timeline-output'
        out.mkdir()
        rows = [{'run_date':'2023-05-15T08:40:54.446173+00:00','executable':'CMD.EXE','ogre_md':{'computer':'=HOST'}},
                {'run_date':'2023-05-16T08:40:54Z','executable':'OTHER.EXE','ogre_md':{'computer':'OTHER'}}]
        (out / 'ogre.prefetch.jsonl').write_text(''.join(json.dumps(row)+'\n' for row in rows))
        (out / 'run.json').write_text(json.dumps({'parser':'Prefetch','record_count':2,'files':['ogre.prefetch.jsonl']}))
        self.engine._ingest(self.case, self.item['id'], run_id, out, prefix='ogre', expected_parser='Prefetch')
        self.engine._finish(self.case, run_id, 'completed', 2, None)
        content, total, truncated = self.engine.export_timeline(self.case, format='json', host='=HOST', end='2023-05-15T09:00:00Z')
        result = json.loads(content)
        self.assertEqual((total,truncated), (1,False))
        self.assertEqual(result['events'][0]['timestamp_utc'], '2023-05-15T08:40:54.446173000Z')
        self.assertEqual(result['events'][0]['evidence_id'], self.item['id'])
        self.assertEqual((result['events'][0]['output_file'],result['events'][0]['line']), ('ogre.prefetch.jsonl',1))
        csv_content, _, _ = self.engine.export_timeline(self.case, format='csv', host='=HOST')
        row = next(csv.DictReader(io.StringIO(csv_content)))
        self.assertEqual(row['host'], "'=HOST")
        self.assertEqual(row['export_total'], '1')
        self.assertEqual(row['export_truncated'], 'False')
        self.assertEqual(self.engine.export_timeline(self.other, format='json')[1], 0)
        with self.assertRaises(ValueError):
            self.engine.export_timeline(self.case, format='json', start='2023-05-15T00:00:00')
        with self.store.connect() as db:
            event = db.execute('SELECT * FROM timeline_events WHERE case_id=? AND host=?', (self.case, '=HOST')).fetchone()
            db.executemany('INSERT INTO timeline_events VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                           [(f'bulk-{i}', *tuple(event)[1:]) for i in range(10000)])
        limited, total, truncated = self.engine.export_timeline(self.case, format='json')
        self.assertEqual((total,truncated,len(json.loads(limited)['events'])), (10002,True,10000))
        activity = self.engine.timeline_activity(self.case, host='=HOST', end='2023-05-15T10:00:00+01:00')
        self.assertEqual(activity['total'], 10001)
        self.assertEqual(len(activity['buckets']), 1)
        self.assertEqual(activity['buckets'][0]['first_event_at'], '2023-05-15T08:40:54.446173000Z')
        all_activity = self.engine.timeline_activity(self.case)
        self.assertEqual(sum(bucket['count'] for bucket in all_activity['buckets']), 10002)
        self.assertLessEqual(len(all_activity['buckets']), 32)
        self.assertTrue(any(bucket['count'] == 0 for bucket in all_activity['buckets']))
        self.assertEqual(self.engine.timeline_activity(self.other)['buckets'], [])
        self.assertTrue(self.store.verify_audit()['valid'])

    def test_native_ogre_fixtures_when_configured(self):
        image = os.environ.get('FORENSICBRIDGE_TEST_OGRE_IMAGE')
        windows = os.environ.get('FORENSICBRIDGE_TEST_WINDOWS_DIR')
        if not image or not windows:
            self.skipTest('Set native OGRE image and upstream fixture directory')
        fixtures = [('srum', 'tests/data/srum/SRUDB.dat', 2355), ('evtx', 'tests/data/evtx/kernel_pnp.evtx', 123),
                    ('prefetch', 'tests/data/prefetch/W10-22H2/CMD.EXE-6D6290C5.pf', 5),
                    ('firefox_history', 'tests/data/sqlite/firefox_places.sqlite', 21),
                    ('registry_search', 'tests/data/hive/NTUSER_WORD_WHEEL_QUERY.dat', 2),
                    ('ntfs_info', 'tests/data/csv/NTFSInfo.csv', 3)]
        engine = Processing(self.store, self.evidence, self.root, None, image)
        with self.assertRaises(ValueError):
            engine.process_ogre(self.case, self.item['id'], 'host', '../../bad')
        for parser, filename, expected in fixtures:
            with self.subTest(parser=parser):
                item = self.evidence.register_file(self.case, Path(windows) / filename, source='upstream fixture', category=parser)
                run = engine.process_ogre(self.case, item['id'], 'fixture-host', parser)
                self.assertEqual(run['record_count'], expected)
                self.assertTrue(self.evidence.verify(self.case, item['id'])['match'])
                if parser == 'evtx':
                    timeline = engine.timeline(self.case, start='2016-04-26T21:30:13Z', end='2016-04-26T21:30:14Z')['events']
                    self.assertTrue(any(e['evidence_id'] == item['id'] and e['timestamp_utc'] == '2016-04-26T21:30:13.520562000Z' for e in timeline))
                    first_ids = {event['id'] for event in timeline}
                    rebuilt = engine.rebuild_timeline(self.case, run['id'])
                    self.assertEqual(rebuilt['event_count'], 123)
                    after = engine.timeline(self.case, start='2016-04-26T21:30:13Z', end='2016-04-26T21:30:14Z')['events']
                    self.assertEqual(first_ids, {event['id'] for event in after})
                    with self.assertRaises(ValueError):
                        engine.timeline(self.case, start='2016-04-26T21:30:13')
                    self.assertEqual(engine.timeline(self.other)['events'], [])
                    links = engine.correlations(self.case, kind='host', query='fixture-host')['relationships']
                    self.assertTrue(links)
                    self.assertGreaterEqual(links[0]['artifact_type_count'], 2)
                    self.assertTrue(any(ref['data_type']=='windows_events' for ref in links[0]['references']))
                    self.assertTrue(any(ref['data_type'].startswith('srum_') for ref in links[0]['references']))
                    event = next(ref for ref in links[0]['references'] if ref['data_type']=='windows_events')
                    related = engine.correlations(self.case, record_id=event['record_id'],
                                                  kind='host', query='fixture-host')['relationships']
                    self.assertEqual(len(related), 1)
                    self.assertTrue(related[0]['references_truncated'])
                    self.assertTrue(all(ref['data_type'].startswith('srum_') for ref in related[0]['references']))
                    self.assertIn('collection metadata', {field['derivation'] for field in related[0]['selected_fields']})
                    self.assertTrue(any(ref['derivation'] == 'collection metadata' for ref in links[0]['references']))
                records = engine.records(self.case, run_id=run['id'], limit=500)['records']
                self.assertTrue(any(row['run_id'] == run['id'] and row['evidence_id'] == item['id'] for row in records))
        self.assertEqual(engine.records(self.other)['records'], [])
        from forensicbridge.findings import Findings
        from forensicbridge.reports import Reports
        Findings(self.store)
        snapshot = Reports(self.store).generate(self.case)['snapshot']
        self.assertEqual(len(snapshot['processing_runs']), 6)
        self.assertGreater(snapshot['timeline']['total'], 0)
        self.assertTrue(all(event['record_id'] and event['evidence_id'] for event in snapshot['timeline']['events']))
        self.assertEqual(snapshot['timeline']['truncated'], snapshot['timeline']['total'] > 500)
        self.assertTrue(self.store.verify_audit()['valid'])

    def test_real_srum_fixture_when_configured(self):
        image = os.environ.get('FORENSICBRIDGE_TEST_IMAGE')
        fixture = os.environ.get('FORENSICBRIDGE_TEST_SRUM_FIXTURE')
        if not image or not fixture:
            self.skipTest('Set test image and upstream SRUM fixture paths for container integration')
        real = self.evidence.register_file(self.case, Path(fixture), source='upstream fixture', category='SRUM')
        engine = Processing(self.store, self.evidence, self.root, image)
        run = engine.process_srum(self.case, real['id'], 'fixture-host')
        self.assertEqual(run['status'], 'completed')
        self.assertEqual(run['record_count'], 2355)
        found = engine.records(self.case, query='spoolsv.exe', data_type='srum_app_timeline')['records']
        self.assertTrue(found)
        self.assertTrue(all(r['evidence_id'] == real['id'] and r['run_id'] == run['id'] for r in found))
        self.assertTrue(all(json.loads(r['raw_json']) == r['record'] for r in found))
        self.assertEqual(engine.records(self.other)['records'], [])
        self.assertTrue(self.evidence.verify(self.case, real['id'])['match'])
        self.assertTrue(self.store.verify_audit()['valid'])
