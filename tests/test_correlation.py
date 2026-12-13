import json
import sys
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend'))
from forensicbridge.correlation import extract_entities
from forensicbridge.evidence import EvidenceStore
from forensicbridge.processing import Processing
from forensicbridge.store import Store, now


class CorrelationTests(unittest.TestCase):
    def test_host_matches_expose_metadata_and_source_field_basis(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp); db=Store(root/'db'); evidence=EvidenceStore(db,root/'evidence'); engine=Processing(db,evidence,root,None)
            case=db.create_case('A','','')['id']; source=root/'source';source.write_bytes(b'synthetic')
            item=evidence.register_file(case,source,source='test',category='test');run=str(uuid4())
            with db.connect() as conn:
                conn.execute('INSERT INTO processing_runs VALUES (?,?,?,?,?,?,NULL,NULL,NULL)',(run,case,item['id'],'synthetic','running',now()))
            output=root/'output';output.mkdir()
            (output/'srum.windows_events.jsonl').write_text('\n'.join(json.dumps(row) for row in [
                {'ogre_md':{'computer':'metadata-only'}},
                {'system':{'computer':'mixed-host'}}])+'\n')
            (output/'srum.prefetch.jsonl').write_text('\n'.join(json.dumps(row) for row in [
                {'ogre_md':{'computer':'metadata-only'}}, {'ogre_md':{'computer':'mixed-host'}}])+'\n')
            (output/'run.json').write_text(json.dumps({'parser':'Srum','record_count':4,'files':['srum.windows_events.jsonl','srum.prefetch.jsonl']}))
            engine._ingest(case,item['id'],run,output);engine._finish(case,run,'completed',4,None)
            links={item['normalized']:item for item in engine.correlations(case,kind='host')['relationships']}
            self.assertEqual(links['metadata-only']['host_match_basis'],'collection_metadata_only')
            self.assertEqual(links['mixed-host']['host_match_basis'],'mixed')
            ref=links['metadata-only']['references'][0]['record_id']
            self.assertEqual(engine.correlations(case,kind='host',record_id=ref)['relationships'][0]['host_match_basis'],'collection_metadata_only')
            with db.connect() as conn:
                conn.execute("UPDATE artifact_entities SET source_field='future.host' WHERE record_id=? AND kind='host'",(ref,))
            links={item['normalized']:item for item in engine.correlations(case,kind='host')['relationships']}
            self.assertEqual(links['metadata-only']['host_match_basis'],'unclassified')
            self.assertTrue(db.verify_audit()['valid'])

    def test_extraction_is_explicit_and_preserves_derivation(self):
        values = extract_entities('srum_app_timeline', {'app_id':'!!CMD.EXE!metadata!', 'user_id':'S-1-5-18'})
        name = next(item for item in values if item['kind'] == 'file_name')
        self.assertEqual(name['normalized'], 'cmd.exe')
        self.assertEqual(name['derivation'], 'token extracted from SRUM app_id')
        self.assertFalse(any(x['kind']=='file_name' for x in extract_entities('srum_app_timeline', {'app_id':'unstructured'})))
        spaced = extract_entities('prefetch', {'executable':' CMD.EXE '})[0]
        self.assertEqual(spaced['normalized'], ' cmd.exe ')

    def test_cross_artifact_matching_references_and_case_isolation(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            db = Store(root / 'db')
            es = EvidenceStore(db, root / 'evidence')
            engine = Processing(db, es, root, None)
            case = db.create_case('A', '', '')['id']
            other = db.create_case('B', '', '')['id']
            source = root / 'sample'
            source.write_bytes(b'synthetic')
            item = es.register_file(case, source, source='test', category='test')
            run = str(uuid4())
            with db.connect() as conn:
                conn.execute('INSERT INTO processing_runs VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, NULL)', (run, case, item['id'], 'synthetic', 'running', now()))
            output = root / 'output'
            output.mkdir()
            (output / 'srum.prefetch.jsonl').write_text((json.dumps({'executable':'CMD.EXE'})+'\n') * 2)
            (output / 'srum.ntfsinfo.jsonl').write_text(json.dumps({'file_name':'cmd.exe'})+'\n')
            (output / 'run.json').write_text(json.dumps({'parser':'Srum','record_count':3,'files':['srum.prefetch.jsonl','srum.ntfsinfo.jsonl']}))
            engine._ingest(case, item['id'], run, output)
            self.assertEqual(engine.correlations(case)['relationships'], [])
            with db.connect() as conn:
                selected = conn.execute("SELECT id FROM artifact_records WHERE data_type='prefetch' AND line=1").fetchone()['id']
            with self.assertRaises(KeyError):
                engine.correlations(case, record_id=selected)
            engine._finish(case, run, 'completed', 3, None)
            matches = engine.correlations(case, kind='file_name', query='CMD.EXE')['relationships']
            self.assertEqual(len(matches), 1)
            self.assertEqual(matches[0]['record_count'], 3)
            self.assertEqual({ref['data_type'] for ref in matches[0]['references']}, {'prefetch', 'ntfsinfo'})
            self.assertTrue(all(ref['evidence_id'] == item['id'] for ref in matches[0]['references']))
            self.assertEqual(engine.correlations(other)['relationships'], [])
            related = engine.correlations(case, record_id=selected)['relationships']
            self.assertEqual(len(related), 1)
            self.assertEqual(related[0]['selected_fields'],
                             [{'source_field':'executable', 'value':'CMD.EXE', 'derivation':'direct'}])
            refs = related[0]['references']
            self.assertEqual([(ref['data_type'], ref['output_file'], ref['line']) for ref in refs],
                             [('ntfsinfo', 'srum.ntfsinfo.jsonl', 1)])
            self.assertEqual(engine.record(case, refs[0]['record_id'])['record']['file_name'], 'cmd.exe')
            with self.assertRaises(KeyError):
                engine.correlations(other, record_id=selected)
            old = matches[0]['references']
            engine.rebuild_entities(case, run)
            self.assertEqual(engine.correlations(case, kind='file_name')['relationships'][0]['references'], old)
            self.assertTrue(db.verify_audit()['valid'])
