import os
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend'))
from forensicbridge.store import Store
from forensicbridge.evidence import EvidenceStore


class EvidenceTests(unittest.TestCase):
    def test_metadata_update_preserves_integrity_and_detects_conflicts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = Store(root / 'case.db')
            evidence = EvidenceStore(store, root / 'evidence')
            case = store.create_case('A', '', '')['id']
            other = store.create_case('B', '', '')['id']
            source = root / 'source'
            source.write_bytes(b'synthetic evidence')
            item = evidence.register_file(case, source, source='Original source', category='EVTX')
            fields = ('name', 'category', 'source', 'host', 'acquisition')
            expected = {field:item[field] for field in fields}
            updated = {**expected, 'name':'renamed.evtx', 'host':'HOST-01',
                       'source':'Corrected source', 'acquisition':'Examiner statement'}
            with self.assertRaises(KeyError):
                evidence.update_metadata(other, item['id'], values=updated, expected=expected)
            result = evidence.update_metadata(case, item['id'], values=updated, expected=expected)
            self.assertEqual(result['sha256'], item['sha256'])
            self.assertEqual(result['size'], item['size'])
            self.assertEqual(evidence._path(case,item['id']).read_bytes(), b'synthetic evidence')
            self.assertTrue(evidence.verify(case,item['id'])['match'])
            with self.assertRaisesRegex(ValueError, 'changed'):
                evidence.update_metadata(case,item['id'],values={**updated,'host':'HOST-02'},expected=expected)
            with self.assertRaises(ValueError):
                evidence.update_metadata(case,item['id'],values={**updated,'name':'../escape'},expected=updated)
            events = [event for event in store.list_audit(case) if event['action']=='evidence.metadata_updated']
            self.assertEqual(len(events),1)
            changes = json.loads(events[0]['details'])['changes']
            self.assertEqual(changes['source'], {'before':'Original source','after':'Corrected source'})
            self.assertTrue(store.verify_audit()['valid'])

    def test_acquisition_hash_claims_are_append_only_and_case_scoped(self):
        import hashlib
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);store=Store(root/'case.db');evidence=EvidenceStore(store,root/'evidence')
            case=store.create_case('A','','')['id'];other=store.create_case('B','','')['id']
            source=root/'input';source.write_bytes(b'synthetic')
            expected=hashlib.sha256(source.read_bytes()).hexdigest()
            with self.assertRaises(ValueError):
                evidence.register_file(case,source,source='fixture',category='test',acquisition_sha256='invalid')
            item=evidence.register_file(case,source,source='fixture',category='test',acquisition_sha256=expected.upper())
            self.assertTrue(item['acquisition_hash_claim']['matches_registration'])
            self.assertEqual(item['acquisition_hash_claim']['sha256'],expected)
            false_claim=evidence.record_acquisition_hash(case,item['id'],'0'*64,'Different acquisition log')
            self.assertFalse(false_claim['matches_registration'])
            self.assertEqual(len(evidence.acquisition_hashes(case,item['id'])),2)
            self.assertFalse(evidence.list(case)[0]['acquisition_hash_claim']['matches_registration'])
            with self.assertRaises(KeyError):
                evidence.record_acquisition_hash(other,item['id'],expected)
            with self.assertRaises(KeyError):
                evidence.acquisition_hashes(other,item['id'])
            stored=evidence._path(case,item['id']);stored.chmod(0o600);stored.write_bytes(b'changed')
            later=evidence.record_acquisition_hash(case,item['id'],expected,'Compare with registration only')
            self.assertTrue(later['matches_registration'])
            self.assertFalse(evidence.verify(case,item['id'])['match'])
            self.assertEqual(len(evidence.acquisition_hashes(case,item['id'])),3)
            self.assertTrue(store.verify_audit()['valid'])

    def test_legacy_claim_history_is_migrated_and_stable_after_vacuum(self):
        from concurrent.futures import ThreadPoolExecutor
        from uuid import uuid4
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);store=Store(root/'db');evidence=EvidenceStore(store,root/'evidence')
            case=store.create_case('Legacy claims','','')['id'];source=root/'source';source.write_bytes(b'synthetic')
            first=evidence.register_file(case,source,source='fixture',category='test')
            second=evidence.register_file(case,source,source='fixture',category='test')
            ids=[str(uuid4()) for _ in range(3)]
            with store.connect() as db:
                db.execute('DROP TABLE evidence_acquisition_hashes')
                db.execute("""CREATE TABLE evidence_acquisition_hashes (
                    id TEXT PRIMARY KEY, evidence_id TEXT NOT NULL REFERENCES evidence(id),
                    case_id TEXT NOT NULL REFERENCES cases(id), sha256 TEXT NOT NULL,
                    matches_registration INTEGER NOT NULL, note TEXT NOT NULL, recorded_at TEXT NOT NULL)""")
                db.executemany('INSERT INTO evidence_acquisition_hashes VALUES (?,?,?,?,?,?,?)', [
                    (ids[0],first['id'],case,'0'*64,0,'first','2026-01-02T00:00:00Z'),
                    (ids[1],second['id'],case,'1'*64,0,'other','2026-01-02T00:00:00Z'),
                    (ids[2],first['id'],case,'2'*64,0,'second','2026-01-01T00:00:00Z'),
                ])
            with ThreadPoolExecutor(max_workers=3) as pool:
                stores=list(pool.map(lambda _:EvidenceStore(store,root/'evidence'),range(3)))
            upgraded=stores[0]
            history=upgraded.acquisition_hashes(case,first['id'])
            self.assertEqual([entry['id'] for entry in history],[ids[2],ids[0]])
            self.assertEqual([entry['sequence'] for entry in history],[2,1])
            self.assertEqual(upgraded.acquisition_hashes(case,second['id'])[0]['sequence'],1)
            third=upgraded.record_acquisition_hash(case,first['id'],'3'*64,'third')
            self.assertEqual(third['sequence'],3)
            with store.connect() as db:
                db.execute('VACUUM')
            self.assertEqual([entry['id'] for entry in upgraded.acquisition_hashes(case,first['id'])],[third['id'],ids[2],ids[0]])
            self.assertTrue(store.verify_audit()['valid'])

    def test_hash_claim_history_follows_append_order_when_clock_moves_back(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);store=Store(root/'db');evidence=EvidenceStore(store,root/'evidence')
            case=store.create_case('Clock','','')['id'];source=root/'source';source.write_bytes(b'synthetic')
            item=evidence.register_file(case,source,source='fixture',category='test')
            with patch('forensicbridge.evidence.now',return_value='2026-01-02T00:00:00+00:00'):
                evidence.record_acquisition_hash(case,item['id'],'0'*64)
            with patch('forensicbridge.evidence.now',return_value='2026-01-01T00:00:00+00:00'):
                last=evidence.record_acquisition_hash(case,item['id'],'1'*64)
            self.assertEqual(evidence.get(case,item['id'])['acquisition_hash_claim']['id'],last['id'])
            self.assertEqual(evidence.list(case)[0]['acquisition_hash_claim']['id'],last['id'])
            self.assertEqual(evidence.acquisition_hashes(case,item['id'])[0]['id'],last['id'])

    def test_registration_verification_tampering_and_case_isolation(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            store = Store(root / 'case.db')
            evidence = EvidenceStore(store, root / 'evidence')
            a = store.create_case('A', '', '')['id']
            b = store.create_case('B', '', '')['id']
            original = root / 'input'
            original.write_bytes(b'original')
            item = evidence.register_file(a, original, source='collected host', category='test', acquisition='synthetic')
            self.assertEqual(original.read_bytes(), b'original')
            self.assertTrue(evidence.verify(a, item['id'])['match'])
            with self.assertRaises(KeyError):
                evidence.get(b, item['id'])
            self.assertEqual(evidence.list(b), [])
            stored = evidence._path(a, item['id'])
            stored.chmod(0o600)
            stored.write_bytes(b'changed')
            self.assertFalse(evidence.verify(a, item['id'])['match'])
            self.assertEqual(evidence.get(a, item['id'])['integrity'], 'mismatch')
            self.assertTrue(store.verify_audit()['valid'])

    def test_bounded_preview_and_access_audit(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            store = Store(root / 'case.db')
            evidence = EvidenceStore(store, root / 'evidence')
            case = store.create_case('A', '', '')['id']
            other = store.create_case('B', '', '')['id']
            source = root / 'input'
            source.write_bytes(b'ABC\x00XYZ')
            item = evidence.register_file(case, source, source='synthetic', category='test')
            preview = evidence.preview(case, item['id'], offset=1, length=4)
            self.assertEqual(preview['hex'], '42430058')
            self.assertEqual(preview['ascii'], 'BC.X')
            with self.assertRaises(ValueError):
                evidence.preview(case, item['id'], length=4097)
            with self.assertRaises(KeyError):
                evidence.preview(other, item['id'])
            self.assertEqual(store.list_audit(case)[0]['action'], 'evidence.previewed')
            self.assertTrue(store.verify_audit()['valid'])

    def test_custody_is_case_scoped_and_audited(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            store = Store(root / 'case.db')
            evidence = EvidenceStore(store, root / 'evidence')
            case = store.create_case('A', '', '')['id']
            other = store.create_case('B', '', '')['id']
            source = root / 'input'
            source.write_bytes(b'test')
            item = evidence.register_file(case, source, source='synthetic', category='test')
            evidence.add_custody(case, item['id'], action='received', actor='Examiner', from_party='Collector', to_party='Examiner', notes='Self-reported transfer')
            self.assertEqual([x['action'] for x in evidence.custody(case, item['id'])], ['registered', 'received'])
            with self.assertRaises(KeyError):
                evidence.custody(other, item['id'])
            with self.assertRaises(KeyError):
                evidence.add_custody(other, item['id'], action='note', actor='Examiner')
            self.assertTrue(store.verify_audit()['valid'])

    def test_missing_evidence_is_recorded_as_verification_error(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            store = Store(root / 'case.db')
            evidence = EvidenceStore(store, root / 'evidence')
            case = store.create_case('A', '', '')['id']
            source = root / 'input'
            source.write_bytes(b'data')
            item = evidence.register_file(case, source, source='test', category='test')
            evidence._path(case, item['id']).unlink()
            with self.assertRaises(FileNotFoundError):
                evidence.verify(case, item['id'])
            self.assertEqual(evidence.get(case, item['id'])['integrity'], 'error')
            self.assertEqual(store.list_audit(case)[0]['action'], 'evidence.verification_error')

    def test_limits_and_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            store = Store(root / 'case.db')
            evidence = EvidenceStore(store, root / 'evidence', max_bytes=2)
            case = store.create_case('A', '', '')['id']
            source = root / 'input'
            source.write_bytes(b'large')
            with self.assertRaises(ValueError):
                evidence.register_file(case, source, source='test', category='test')
            if getattr(os, 'O_NOFOLLOW', 0):
                link = root / 'link'
                link.symlink_to(source)
                with self.assertRaises(OSError):
                    evidence.register_file(case, link, source='test', category='test')
            self.assertEqual(evidence.list(case), [])
