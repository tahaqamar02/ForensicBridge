import sqlite3
import sys
import tempfile
import threading
import tracemalloc
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend'))
from forensicbridge.store import Store


class StoreTests(unittest.TestCase):
    def test_recent_case_activity_excludes_system_noise_and_closed_cases(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Store(Path(directory) / 'db')
            active = store.create_case('Active', '', '')['id']
            closed = store.create_case('Closed', '', '')['id']
            with store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                store._audit(db, 'mcp.invoked', active, {'tool':'engine_status'})
                store._audit(db, 'report.generated', active, {'report_id':'one'})
                store._audit(db, 'report.generated', closed, {'report_id':'two'})
                store._audit(db, 'mcp.invoked', None, {'tool':'engine_status'})
            item = store.get_case(closed)
            store.update_case(closed, title=item['title'], description=item['description'],
                              objective=item['objective'], priority=item['priority'], status='closed')
            activity = store.recent_case_activity()
            self.assertEqual([(row['case_id'], row['action']) for row in activity],
                             [(active, 'report.generated'), (active, 'case.created')])
            self.assertTrue(store.verify_audit()['valid'])
            with self.assertRaises(ValueError): store.recent_case_activity(21)

    def test_report_metrics_count_only_audited_exports_in_recent_window(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Store(Path(directory) / 'db')
            case = store.create_case('Report metrics', '', '')['id']
            self.assertEqual(store.report_metrics()['total_exports'], 0)
            old = (datetime.now(timezone.utc) - timedelta(days=8)).isoformat()
            with store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                with patch('forensicbridge.store.now', return_value=old):
                    store._audit(db, 'report.exported', case, {'report_id':'old','format':'json'})
                store._audit(db, 'report.generated', case, {'report_id':'new'})
                store._audit(db, 'report.exported', case, {'report_id':'new','format':'pdf'})
                store._audit(db, 'report.exported', case, {'report_id':'new','format':'csv'})
            metrics = store.report_metrics()
            self.assertEqual((metrics['total_exports'],metrics['exports_last_7_days']),(3,2))
            self.assertIsNotNone(metrics['last_exported_at'])
            self.assertTrue(store.verify_audit()['valid'])

    def test_mcp_metrics_use_audited_invocations_only(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Store(Path(directory) / 'db')
            case = store.create_case('Metrics case', '', '')['id']
            self.assertEqual(store.mcp_metrics()['total_calls'], 0)
            with store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                store._audit(db, 'mcp.invoked', case, {'tool':'engine_status','result':'success'})
                store._audit(db, 'mcp.invoked', case, {'tool':'process_ogre','result':'error','error_type':'ValueError'})
                store._audit(db, 'mcp.invoked', None, {'tool':'engine_status','result':'success'})
                store._audit(db, 'processing.finished', case, {'tool':'process_ogre','result':'error'})
            metrics = store.mcp_metrics()
            self.assertEqual((metrics['total_calls'],metrics['successes'],metrics['errors']),(3,2,1))
            self.assertEqual({row['tool']:(row['calls'],row['errors']) for row in metrics['by_tool']},
                             {'engine_status':(2,0),'process_ogre':(1,1)})
            self.assertEqual(metrics['recent_errors'][0]['error_type'],'ValueError')
            self.assertEqual(metrics['recent_errors'][0]['case_id'],case)
            self.assertTrue(store.verify_audit()['valid'])

    def test_audit_verification_streams_large_history(self):
        with tempfile.TemporaryDirectory() as directory:
            store=Store(Path(directory)/'db')
            with store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                for number in range(5000):
                    store._audit(db,'synthetic.large',None,{'n':number,'payload':'x'*4096})
            already_tracing=tracemalloc.is_tracing()
            if not already_tracing: tracemalloc.start()
            try:
                baseline,_=tracemalloc.get_traced_memory()
                tracemalloc.reset_peak()
                result=store.verify_audit()
                _,peak=tracemalloc.get_traced_memory()
            finally:
                if not already_tracing: tracemalloc.stop()
            self.assertTrue(result['valid']);self.assertEqual(result['entries_checked'],5000)
            self.assertLess(peak-baseline,6*1024*1024)
            with self.assertRaises(ValueError): store.verify_audit([])

    def test_audit_verification_uses_one_snapshot_during_concurrent_append(self):
        import forensicbridge.store as module
        with tempfile.TemporaryDirectory() as directory:
            store=Store(Path(directory)/'db');store.create_case('Initial','','')
            initial=store.audit_checkpoint(); started=threading.Event(); entering=threading.Event(); errors=[]
            original=module.audit_hash
            def writer():
                try:
                    if not started.wait(5): raise TimeoutError('verification did not start')
                    entering.set()
                    store.create_case('Concurrent','','')
                except Exception as exc: errors.append(exc)
            worker=threading.Thread(target=writer);worker.start()
            def observed_hash(*args):
                if threading.current_thread() is threading.main_thread() and not started.is_set():
                    started.set()
                    if not entering.wait(5): raise TimeoutError('writer did not start')
                return original(*args)
            try:
                with patch.object(module,'audit_hash',side_effect=observed_hash):
                    result=store.verify_audit(initial)
            finally:
                worker.join(timeout=10)
            self.assertFalse(worker.is_alive());self.assertFalse(errors)
            self.assertTrue(result['valid']);self.assertEqual(result['entries_checked'],initial['sequence'])
            after=store.verify_audit(initial)
            self.assertTrue(after['valid']);self.assertEqual(after['entries_checked'],initial['sequence']+1)

    def test_audit_search_paginates_filters_and_preserves_chain(self):
        with tempfile.TemporaryDirectory() as d:
            store=Store(Path(d)/'db');first=store.create_case('First','','')['id'];second=store.create_case('Second','','')['id']
            with store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                for i in range(230):
                    store._audit(db,'evidence.test' if i%2 else 'parser.test',first if i%3 else second,{'tag':'needle' if i%7==0 else 'other','ordinal':i})
                store._audit(db,'system.test',None,{'tag':'needle'})
            original=[entry['seq'] for entry in store.list_audit()]
            cursor=None;seen=[]
            page=store.search_audit(limit=17)
            seen.extend(entry['seq'] for entry in page['entries']);cursor=page['next_before']
            with store.connect() as db:
                db.execute('BEGIN IMMEDIATE');store._audit(db,'system.new',None,{})
            while cursor is not None:
                page=store.search_audit(limit=17,before_sequence=cursor)
                seen.extend(entry['seq'] for entry in page['entries']);cursor=page['next_before']
            self.assertEqual(seen,original)
            self.assertEqual(len(seen),len(set(seen)))
            filtered=store.search_audit(case_id=first,action='EVIDENCE',query='NEEDLE',limit=200)['entries']
            self.assertTrue(filtered)
            self.assertTrue(all(row['case_id']==first and row['action']=='evidence.test' and 'needle' in row['details'] for row in filtered))
            system=store.search_audit(system_only=True,limit=200)['entries']
            self.assertTrue(system);self.assertTrue(all(row['case_id'] is None for row in system))
            self.assertEqual(store.search_audit(query="' OR 1=1 --")['entries'],[])
            for kwargs in ({'limit':0},{'limit':201},{'before_sequence':0},{'case_id':first,'system_only':True},{'query':'x'*257}):
                with self.assertRaises(ValueError): store.search_audit(**kwargs)
            self.assertEqual(len(store.list_audit(limit=5)),5)
            self.assertTrue(store.verify_audit()['valid'])

    def test_case_assets_are_scoped_validated_and_audited(self):
        with tempfile.TemporaryDirectory() as d:
            store = Store(Path(d) / 'store.db')
            a = store.create_case('A', '', '')['id']
            b = store.create_case('B', '', '')['id']
            host = store.add_case_asset(a, ' workstation ', 'host', 'Investigator observation')
            self.assertEqual(host['name'], 'workstation')
            self.assertEqual(store.case_assets(b), [])
            with self.assertRaises(KeyError):
                store.set_case_asset_status(b, host['id'], 'archived')
            for name, kind, details in [('', 'host', ''), ('x', 'invalid', ''), ('x', 'device', 'x' * 2001)]:
                with self.assertRaises(ValueError):
                    store.add_case_asset(a, name, kind, details)
            self.assertEqual(store.set_case_asset_status(a, host['id'], 'archived')['status'], 'archived')
            self.assertEqual(store.set_case_asset_status(a, host['id'], 'active')['status'], 'active')
            self.assertEqual([x['action'] for x in store.list_audit(a) if x['action'].startswith('case.asset')].count('case.asset_status_updated'), 2)
            self.assertTrue(store.verify_audit()['valid'])

    def test_case_and_audit_are_persisted_together(self):
        with tempfile.TemporaryDirectory() as d:
            store = Store(Path(d) / 'store.db')
            case = store.create_case('Case one', 'Description', 'Objective', 'high')
            self.assertEqual(store.get_case(case['id'])['title'], 'Case one')
            self.assertEqual(len(store.list_cases()), 1)
            self.assertEqual(store.verify_audit()['entries_checked'], 1)
            self.assertTrue(store.verify_audit()['valid'])
            with self.assertRaises(ValueError):
                store.create_case(' ', '', '')
            self.assertEqual(store.verify_audit()['entries_checked'], 1)

    def test_case_update_archival_and_history(self):
        with tempfile.TemporaryDirectory() as d:
            store = Store(Path(d) / 'store.db')
            case = store.create_case('One', '', '')
            changed = store.update_case(case['id'], title='Updated', description='Case description', objective='Trace activity', priority='high', status='archived')
            self.assertEqual(changed['status'], 'archived')
            self.assertEqual(changed['title'], 'Updated')
            self.assertEqual(len(store.list_audit(case['id'])), 2)
            with self.assertRaises(ValueError):
                store.update_case(case['id'], title='Updated', description='', objective='', priority='high', status='invalid')
            self.assertTrue(store.verify_audit()['valid'])

    def test_independent_checkpoint_detects_truncation_and_rewritten_chain(self):
        from forensicbridge.store import audit_hash, GENESIS
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / 'store.db'
            store = Store(path)
            store.create_case('One', '', '')
            store.create_case('Two', '', '')
            checkpoint = store.audit_checkpoint()
            with sqlite3.connect(path) as db:
                rows = db.execute('SELECT seq,time,action,case_id,details FROM audit ORDER BY seq').fetchall()
                previous = GENESIS
                for seq, time, action, case_id, details in rows:
                    modified = '{}' if seq == 1 else details
                    digest = audit_hash(seq, time, action, case_id, modified, previous)
                    db.execute('UPDATE audit SET details=?, previous_hash=?, hash=? WHERE seq=?', (modified, previous, digest, seq))
                    previous = digest
            self.assertTrue(store.verify_audit()['valid'])
            self.assertFalse(store.verify_audit(checkpoint)['valid'])
            with sqlite3.connect(path) as db:
                db.execute('DELETE FROM audit WHERE seq=2')
            self.assertFalse(store.verify_audit(checkpoint)['valid'])

    def test_tampering_or_interior_deletion_is_detected(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / 'store.db'
            store = Store(path)
            store.create_case('One', '', '')
            store.create_case('Two', '', '')
            with sqlite3.connect(path) as db:
                db.execute("UPDATE audit SET details = '{}' WHERE seq = 1")
            self.assertFalse(store.verify_audit()['valid'])
            with sqlite3.connect(path) as db:
                db.execute('DELETE FROM audit WHERE seq = 1')
            self.assertFalse(store.verify_audit()['valid'])
