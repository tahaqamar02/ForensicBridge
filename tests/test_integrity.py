import hashlib
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend'))
from forensicbridge.integrity import hash_regular_file


class IntegrityTests(unittest.TestCase):
    @unittest.skipUnless(hasattr(os, 'mkfifo') and getattr(os, 'O_NONBLOCK', 0), 'POSIX FIFO support required')
    def test_fifo_is_rejected_without_blocking_evidence_operations(self):
        script = r'''
import json, os, sys
from pathlib import Path
from unittest.mock import patch
from forensicbridge.store import Store
from forensicbridge.evidence import EvidenceStore
from forensicbridge.integrity import hash_regular_file
from forensicbridge.collections import Collections
root=Path(sys.argv[1]);db=Store(root/'db');es=EvidenceStore(db,root/'evidence');case=db.create_case('FIFO','','')['id']
source=root/'source';source.write_bytes(b'synthetic');item=es.register_file(case,source,source='test',category='test')
fifo=root/'pipe';os.mkfifo(fifo)
def rejected(fn):
    try: fn()
    except ValueError: return True
    return False
assert rejected(lambda:hash_regular_file(fifo))
assert rejected(lambda:es.register_file(case,fifo,source='test',category='test'))
stored=es._path(case,item['id']);stored.unlink();os.mkfifo(stored)
assert rejected(lambda:es.verify(case,item['id']))
assert es.get(case,item['id'])['integrity']=='error'
assert rejected(lambda:es.preview(case,item['id']))
with patch.object(es,'verify',return_value={'match':True}):
    assert rejected(lambda:Collections(es)._run(case,item['id'],'list'))
assert db.verify_audit()['valid']
print(json.dumps({'verified':True}))
'''
        with tempfile.TemporaryDirectory() as directory:
            env=os.environ.copy(); env['PYTHONPATH']=str(Path(__file__).resolve().parents[1]/'backend')
            result=subprocess.run([sys.executable,'-c',script,directory],env=env,capture_output=True,text=True,timeout=5)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertIn('"verified": true',result.stdout)

    def test_streamed_digest_matches_and_does_not_change_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'evidence'
            data = b'forensic test data' * 100000
            path.write_bytes(data)
            result = hash_regular_file(path)
            self.assertEqual(result.sha256, hashlib.sha256(data).hexdigest())
            self.assertEqual(result.size, len(data))
            self.assertEqual(path.read_bytes(), data)

    @unittest.skipUnless(getattr(os, 'O_NOFOLLOW', 0), 'no O_NOFOLLOW')
    def test_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'evidence').write_bytes(b'evidence')
            (root / 'link').symlink_to(root / 'evidence')
            with self.assertRaises(OSError):
                hash_regular_file(root / 'link')

    def test_directory_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                hash_regular_file(Path(directory))
