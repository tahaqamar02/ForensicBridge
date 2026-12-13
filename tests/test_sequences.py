"""Case-scoped logon sequence regression tests with explicitly synthetic parser output."""
import json
import io
import os
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from forensicbridge.evidence import EvidenceStore
from forensicbridge.processing import Processing
from forensicbridge.store import Store, now


def synthetic_logon(number, event_id, timestamp, *, address='192.0.2.20', host='Lab-01',
                    provider='Microsoft-Windows-Security-Auditing'):
    return {
        'timestamp': timestamp,
        'system': {'provider': {'provider_name': provider}, 'Channel': 'Security',
                   'computer': host, 'event_id': event_id, 'event_record_id': number},
        'event_data': {'TargetUserName': 'operator', 'TargetDomainName': 'Lab',
                       'IpAddress': address, 'LogonType': 3},
        'ogre_md': {'computer': 'collection-host'},
    }


def index_synthetic_logons(root, store, engine, case, item, rows):
    run = str(uuid4())
    out = root / run
    out.mkdir()
    filename = 'ogre.windows_events.jsonl'
    (out / filename).write_text(''.join(json.dumps(row) + '\n' for row in rows), encoding='utf-8')
    (out / 'run.json').write_text(json.dumps({'parser':'evtx', 'files':[filename], 'record_count':len(rows)}))
    with store.connect() as db:
        db.execute('INSERT INTO processing_runs VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, NULL)',
                   (run, case, item, 'evtx', 'running', now()))
    engine._ingest(case, item, run, out, prefix='ogre', expected_parser='evtx')
    return run


class LogonSequenceTests(unittest.TestCase):
    def test_review_rule_scope_order_and_provenance(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = Store(root / 'forensicbridge.sqlite3')
            evidence = EvidenceStore(store, root / 'evidence')
            engine = Processing(store, evidence, root, None)
            case = store.create_case('Test case', '', '')['id']
            other = store.create_case('Other case', '', '')['id']
            fixture = root / 'synthetic-source'
            fixture.write_text('Synthetic test data. This is not an EVTX file.')
            item = evidence.register_file(case, fixture, source='synthetic test', category='EVTX')['id']

            first = synthetic_logon(1,4625,'2026-01-01T00:00:00.123456789Z')
            rows = [
                first,
                first,  # Duplicate collection of the same Windows record.
                synthetic_logon(2,4625,'2026-01-01T00:00:01Z',address='::ffff:192.0.2.20'),
                synthetic_logon(3,4625,'2026-01-01T00:00:02Z'),
                synthetic_logon(4,4625,'2026-01-01T00:00:03Z',host='Lab-02'),
                synthetic_logon(5,4625,'2026-01-01T00:00:04Z',provider='Unrelated Provider'),
                synthetic_logon(6,4625,'2026-01-01T00:10:00.123456789Z'),
                synthetic_logon(7,4624,'2026-01-01T00:10:00.123456789Z'),
                synthetic_logon(8,4624,'2026-01-01T00:10:01Z'),
            ]
            run = index_synthetic_logons(root, store, engine, case, item, rows)
            self.assertEqual(engine.logon_sequences(case)['records_scanned'], 0)
            engine._finish(case, run, 'completed', len(rows), None)

            result = engine.logon_sequences(case, host='collection-host')
            self.assertEqual((result['host_basis'],result['host_filter_basis']),('source_system_computer','collection_metadata'))
            self.assertEqual(result['records_scanned'], 8)
            self.assertEqual(len(result['sequences']), 1)
            match = result['sequences'][0]
            self.assertEqual(match['failure_count'], 3)
            self.assertEqual(match['first_failure_at'], '2026-01-01T00:00:00.123456789Z')
            self.assertEqual(match['success']['event_record_number'], 7)
            self.assertEqual([ref['event_record_number'] for ref in match['failures']], [1, 2, 3])
            for ref in [*match['failures'], match['success']]:
                original = engine.record(case, ref['record_id'])
                self.assertEqual(original['evidence_id'], item)
                self.assertEqual(original['output_file'], ref['output_file'])
                self.assertEqual(original['line'], ref['line'])
                self.assertEqual(original['record']['system']['event_record_id'], ref['event_record_number'])
            self.assertEqual(engine.logon_sequences(case,start='2026-01-01T00:00:01Z')['sequences'], [])
            self.assertEqual(engine.logon_sequences(case,host='wrong-host')['sequences'], [])
            self.assertEqual(engine.logon_sequences(other)['sequences'], [])

            from forensicbridge.findings import Findings
            from forensicbridge.reports import Reports
            Findings(store)
            reports = Reports(store)
            report = reports.generate(case)
            captured = report['snapshot']['logon_sequence_review']
            self.assertEqual(captured['sequences'], result['sequences'])
            self.assertEqual(reports.generate(other)['snapshot']['logon_sequence_review']['sequences'], [])
            # A later reindex or status change must not rewrite a saved report.
            with store.connect() as db:
                db.execute("UPDATE processing_runs SET status='failed' WHERE id=?", (run,))
            saved = reports.get(case, report['id'])['snapshot']['logon_sequence_review']
            self.assertEqual(saved, captured)
            with store.connect() as db:
                db.execute("UPDATE processing_runs SET status='completed' WHERE id=?", (run,))
            try:
                from pypdf import PdfReader
            except ImportError:
                pass
            else:
                pdf = PdfReader(io.BytesIO(reports.export(case, report['id'], 'pdf')))
                content = '\n'.join(page.extract_text() or '' for page in pdf.pages)
                self.assertIn('Windows logon sequence review', content)
                self.assertIn(match['success']['record_id'], content)
                self.assertIn(match['failures'][0]['record_id'], content)

            # A bounded scan must report that the later success was not examined.
            with patch('forensicbridge.processing.MAX_SCAN', 3):
                truncated = engine.logon_sequences(case)
            self.assertEqual(truncated['records_scanned'], 3)
            self.assertTrue(truncated['scan_truncated'])
            self.assertEqual(truncated['sequences'], [])

    def test_public_security_fixture_when_configured(self):
        image = os.environ.get('FORENSICBRIDGE_TEST_OGRE_IMAGE')
        fixture = os.environ.get('FORENSICBRIDGE_TEST_SECURITY_FIXTURE')
        if not image or not fixture:
            self.skipTest('Set the native image and public Security EVTX fixture')
        path = Path(fixture)
        expected = '5f29a03cf8c1b4bfbd82c4074ccc81ecfe85d7ee15375afc352ed5025c9a4d8d'
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), expected)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = Store(root / 'forensicbridge.sqlite3')
            evidence = EvidenceStore(store, root / 'evidence')
            engine = Processing(store, evidence, root, None, image)
            case = store.create_case('Public fixture', '', '')['id']
            item = evidence.register_file(case, path, source='public test fixture', category='EVTX')
            run = engine.process_ogre(case, item['id'], 'fixture-host', 'evtx')
            self.assertEqual((run['status'], run['record_count']), ('completed', 2261))
            result = engine.logon_sequences(case)
            self.assertEqual(result['records_scanned'], 583)
            self.assertFalse(result['scan_truncated'])
            self.assertEqual(result['sequences'], [])
            self.assertTrue(evidence.verify(case, item['id'])['match'])
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), expected)
            self.assertTrue(store.verify_audit()['valid'])

    def test_public_interactive_logon_fixture_when_configured(self):
        image = os.environ.get('FORENSICBRIDGE_TEST_OGRE_IMAGE')
        fixture = os.environ.get('FORENSICBRIDGE_TEST_INTERACTIVE_LOGON_FIXTURE')
        if not image or not fixture:
            self.skipTest('Set the native image and public interactive-logon fixture')
        path = Path(fixture)
        expected = '75f199b68d473172705bf874720b01820317fdd7aa4843545c98720dd6de197f'
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), expected)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = Store(root / 'forensicbridge.sqlite3')
            evidence = EvidenceStore(store, root / 'evidence')
            engine = Processing(store, evidence, root, None, image)
            case = store.create_case('Public interactive-logon fixture', '', '')['id']
            item = evidence.register_file(case, path, source='public test fixture', category='EVTX')
            run = engine.process_ogre(case, item['id'], 'fixture-host', 'evtx')
            self.assertEqual((run['status'], run['record_count']), ('completed', 4))
            with store.connect() as db:
                counts = {tuple(row) for row in db.execute('''SELECT
                    json_extract(raw_json,'$.system.event_id'),
                    json_extract(raw_json,'$.event_data.LogonType'), COUNT(*)
                    FROM artifact_records WHERE case_id=? GROUP BY 1,2''', (case,))}
            self.assertEqual(counts, {(4624, 2, 2), (4624, 5, 1), (4625, 2, 1)})
            review = engine.logon_sequences(case)
            self.assertEqual(review['records_scanned'], 4)
            self.assertEqual(review['sequences'], [])
            self.assertTrue(evidence.verify(case, item['id'])['match'])
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), expected)
