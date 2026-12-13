import json
import os
import select
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'backend'))
from forensicbridge.store import Store
from forensicbridge.evidence import EvidenceStore
from forensicbridge.processing import Processing
from forensicbridge.worker_slots import WorkerCapacityError, worker_slot


@unittest.skipUnless(sys.platform.startswith('linux'),'Linux advisory locks required')
class WorkerSlotTests(unittest.TestCase):
    def test_capacity_is_shared_across_processes_and_released_on_exit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);store=Store(root/'db');evidence=EvidenceStore(store,root/'evidence')
            case=store.create_case('Capacity fixture','','')['id']
            source=root/'fixture';source.write_bytes(b'synthetic')
            item=evidence.register_file(case,source,source='fixture',category='evtx')
            engine=Processing(store,evidence,root,None,'sha256:'+'a'*64)
            code='''import sys
from pathlib import Path
from forensicbridge.worker_slots import worker_slot
with worker_slot(Path(sys.argv[1])):
 print('ready',flush=True)
 sys.stdin.readline()
'''
            env=os.environ.copy();env['PYTHONPATH']=str(Path(__file__).resolve().parents[1]/'backend')
            children=[]
            try:
                for _ in range(2):
                    process=subprocess.Popen([sys.executable,'-c',code,str(root)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,env=env)
                    children.append(process)
                    self.assertTrue(select.select([process.stdout],[],[],10)[0],'Lock holder did not start')
                    self.assertEqual(process.stdout.readline().strip(),'ready')
                operations=[
                    lambda:engine.process_ogre(case,item['id'],'fixture-host','evtx'),
                    lambda:engine.process_srum(case,item['id'],'fixture-host'),
                    lambda:engine.process_orc_evtx(case,item['id'],'fixture-host','f879d036-b85e-4879-985e-4d4e6026fdae','2024-01-01T00:00:00Z'),
                    lambda:engine.process_folder(case,'fixture-host',[{'evidence_id':item['id'],'parser':'evtx'}]),
                ]
                for operation in operations:
                    with self.assertRaisesRegex(WorkerCapacityError,'capacity is full'):
                        operation()
                self.assertEqual(engine.list_runs(case),[])
                events=[row for row in store.list_audit(case) if row['action']=='parser.capacity_rejected']
                self.assertEqual(len(events),4)
                self.assertTrue(all(json.loads(row['details'])['reason']=='worker_limit_reached' for row in events))
                children[0].kill();children[0].wait(timeout=5)
                with worker_slot(root):
                    with self.assertRaises(WorkerCapacityError):
                        with worker_slot(root):
                            pass
                self.assertTrue(store.verify_audit()['valid'])
            finally:
                for child in children:
                    if child.poll() is None:
                        child.kill();child.wait(timeout=5)
                    for stream in (child.stdin,child.stdout,child.stderr):
                        if stream: stream.close()

    def test_symlinked_lock_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);slots=root/'.worker-slots';slots.mkdir()
            target=root/'target';target.write_text('unchanged')
            (slots/'slot-0').symlink_to(target)
            with self.assertRaises(OSError):
                with worker_slot(root):
                    pass
            self.assertEqual(target.read_text(),'unchanged')
