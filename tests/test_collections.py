import json
import io
import os
import stat
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend'))
from forensicbridge.collections import Collections
from forensicbridge.evidence import EvidenceStore
from forensicbridge.findings import Findings
from forensicbridge.processing import Processing
from forensicbridge.reports import Reports
from forensicbridge.store import Store


class CollectionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / 'db')
        self.evidence = EvidenceStore(self.store, self.root / 'evidence')
        self.collections = Collections(self.evidence)
        self.case = self.store.create_case('Collection', '', '')['id']
        self.other = self.store.create_case('Other', '', '')['id']

    def register_zip(self, path):
        return self.evidence.register_file(self.case, path, source='synthetic collection', category='ZIP')

    def test_member_import_preserves_archive_and_links_provenance(self):
        path = self.root / 'sample.zip'
        link = zipfile.ZipInfo('link')
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as archive:
            archive.writestr('host/logs/test.evtx', b'synthetic bytes')
            archive.writestr('../escape', b'bad')
            archive.writestr(link, 'target')
            archive.writestr('C:/windows', b'bad')
        parent = self.register_zip(path)
        members = self.collections.list_members(self.case, parent['id'])
        self.assertEqual([item['importable'] for item in members], [True,False,False,False])
        for index in (1,2,3,100):
            with self.assertRaises(ValueError):
                self.collections.import_member(self.case, parent['id'], index, 'EVTX')
        with self.assertRaises(KeyError):
            self.collections.import_member(self.other, parent['id'], 0, 'EVTX')
        item = self.collections.import_member(self.case, parent['id'], 0, 'EVTX', 'host')
        self.assertEqual(item['derivation']['parent_evidence_id'], parent['id'])
        self.assertEqual(item['derivation']['member_name'], 'host/logs/test.evtx')
        self.assertEqual(self.evidence._path(self.case, item['id']).read_bytes(), b'synthetic bytes')
        self.assertTrue(self.evidence.verify(self.case, parent['id'])['match'])
        self.assertTrue(self.evidence.verify(self.case, item['id'])['match'])
        Findings(self.store)
        reports = Reports(self.store)
        report = reports.generate(self.case)
        self.assertTrue(any(e['id']==item['id'] and e['derivation']['parent_evidence_id']==parent['id'] for e in report['snapshot']['evidence']))
        try:
            from pypdf import PdfReader
        except ImportError:
            pass
        else:
            pdf = PdfReader(io.BytesIO(reports.export(self.case, report['id'], 'pdf')))
            text = '\n'.join(page.extract_text() or '' for page in pdf.pages)
            self.assertIn('host/logs/test.evtx', text)
            self.assertIn(parent['id'], text)
        self.assertTrue(self.store.verify_audit()['valid'])
        self.assertFalse((self.root / 'escape').exists())

    def test_invalid_and_tampered_archive_rejected(self):
        path = self.root / 'bad.zip'
        path.write_bytes(b'not zip')
        bad = self.register_zip(path)
        with self.assertRaises(ValueError):
            self.collections.list_members(self.case, bad['id'])
        path2 = self.root / 'good.zip'
        with zipfile.ZipFile(path2, 'w') as archive:
            archive.writestr('a', 'data')
        parent = self.register_zip(path2)
        stored = self.evidence._path(self.case, parent['id'])
        stored.chmod(0o600)
        stored.write_bytes(b'tampered')
        with self.assertRaises(ValueError):
            self.collections.import_member(self.case, parent['id'], 0, 'test')

    def test_crc_failure_and_extreme_compression_do_not_register_members(self):
        path = self.root / 'corrupt.zip'
        with zipfile.ZipFile(path, 'w', zipfile.ZIP_STORED) as archive:
            archive.writestr('test.dat', b'unique-data-for-crc')
        raw = path.read_bytes().replace(b'unique-data-for-crc', b'unique-Xata-for-crc')
        path.write_bytes(raw)
        parent = self.register_zip(path)
        with self.assertRaises(ValueError):
            self.collections.import_member(self.case, parent['id'], 0, 'test')
        self.assertEqual(len(self.evidence.list(self.case)), 1)
        bomb = self.root / 'dense.zip'
        with zipfile.ZipFile(bomb, 'w', zipfile.ZIP_DEFLATED) as archive:
            archive.writestr('dense.bin', b'0' * (2 * 1024 * 1024))
        item = self.register_zip(bomb)
        self.assertFalse(self.collections.list_members(self.case, item['id'])[0]['importable'])

    def test_worker_timeout_and_credential_environment_isolation(self):
        archive = self.root / 'sample.zip'
        with zipfile.ZipFile(archive, 'w') as output:
            output.writestr('a', 'data')
        parent = self.register_zip(archive)
        fake_worker = self.root / 'worker.py'
        fake_worker.write_text("import json,os\nprint(json.dumps({'members':[], 'credential_present': 'NVIDIA_API_KEY' in os.environ}))\n")
        with patch('forensicbridge.collections.WORKER', fake_worker), patch.dict(os.environ, {'NVIDIA_API_KEY':'fake-test-credential'}):
            response = self.collections._run(self.case, parent['id'], 'list')
            self.assertFalse(response['credential_present'])
        fake_worker.write_text('import time\ntime.sleep(30)\n')
        with patch('forensicbridge.collections.WORKER', fake_worker), patch('forensicbridge.collections.WORKER_TIMEOUT', 0.2):
            with self.assertRaisesRegex(ValueError, 'timed out'):
                self.collections.import_member(self.case, parent['id'], 0, 'test')
        self.assertEqual(len(self.evidence.list(self.case)), 1)
        self.assertFalse(list(self.evidence.root.glob('fb-member-*')))
        self.assertTrue(any(row['action'] == 'collection.worker_error' for row in self.store.list_audit(self.case)))
        self.assertTrue(self.store.verify_audit()['valid'])

    def test_zip_member_can_be_processed_by_native_worker_when_configured(self):
        image = os.getenv('FORENSICBRIDGE_TEST_OGRE_IMAGE')
        windows = os.getenv('FORENSICBRIDGE_TEST_WINDOWS_DIR')
        if not image or not windows:
            self.skipTest('Native OGRE image and fixtures not configured')
        path = self.root / 'fixture.zip'
        with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as archive:
            archive.write(Path(windows)/'tests/data/evtx/kernel_pnp.evtx', 'host/logs/kernel_pnp.evtx')
        parent = self.register_zip(path)
        child = self.collections.import_member(self.case, parent['id'], 0, 'EVTX', 'HOST')
        engine = Processing(self.store, self.evidence, self.root, None, image)
        result = engine.process_ogre(self.case, child['id'], 'HOST', 'evtx')
        self.assertEqual((result['status'],result['record_count']), ('completed',123))
        self.assertTrue(self.evidence.verify(self.case, parent['id'])['match'])
        self.assertTrue(self.evidence.verify(self.case, child['id'])['match'])

if __name__ == '__main__':
    unittest.main()
