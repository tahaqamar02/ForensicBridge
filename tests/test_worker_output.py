import base64
import io
import os
import sys
import subprocess
import tarfile
import tempfile
import time
import unittest
from unittest.mock import patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend'))
from forensicbridge.worker_output import receive_worker_output


def archive_bytes(entries):
    buffer=io.BytesIO()
    with tarfile.open(fileobj=buffer,mode='w',format=tarfile.USTAR_FORMAT) as archive:
        for name, data, kind in entries:
            info=tarfile.TarInfo(name); info.size=len(data); info.type=kind
            archive.addfile(info,io.BytesIO(data) if info.isfile() else None)
    return buffer.getvalue()


def command(data):
    return [sys.executable,'-c','import sys,base64;sys.stdout.buffer.write(base64.b64decode(sys.argv[1]))',base64.b64encode(data).decode()]


class WorkerOutputTests(unittest.TestCase):
    def test_docker_tmpfs_quota_when_configured(self):
        image=os.environ.get('FORENSICBRIDGE_TEST_QUOTA_IMAGE')
        if not image:
            self.skipTest('Set an updated trusted worker image')
        code = """import errno,os
chunk=b'x'*(1024*1024)
try:
 with open('/output/test','wb',buffering=0) as stream:
  for _ in range(4): stream.write(chunk)
except OSError as error:
 if error.errno != errno.ENOSPC: raise
 print('quota enforced')
else:
 raise SystemExit('tmpfs quota was not enforced')
"""
        cmd=['docker','run','--rm','--network','none','--read-only','--cap-drop','ALL',
             '--security-opt','no-new-privileges','--memory','64m','--pids-limit','32',
             '--user',f'{os.getuid()}:{os.getgid()}', '--tmpfs',
             f'/output:rw,noexec,nosuid,nodev,size=2097152,uid={os.getuid()},gid={os.getgid()},mode=0700',
             '--entrypoint','python',image,'-c',code]
        result=subprocess.run(cmd,capture_output=True,text=True,timeout=30,check=True)
        self.assertIn('quota enforced',result.stdout)

    def test_valid_stream_extracts_only_expected_files(self):
        data=archive_bytes([('run.json',b'{}',tarfile.REGTYPE),('ogre.test.jsonl',b'{}\n',tarfile.REGTYPE)])
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            with patch('forensicbridge.worker_output.tempfile.TemporaryFile', wraps=tempfile.TemporaryFile) as transfer:
                receive_worker_output(command(data),root)
            self.assertEqual(transfer.call_args.kwargs['dir'],root)
            self.assertEqual((root/'run.json').read_bytes(),b'{}')
            self.assertEqual((root/'ogre.test.jsonl').read_bytes(),b'{}\n')
            self.assertEqual({path.name for path in root.iterdir()},{'run.json','ogre.test.jsonl'})

    def test_rejects_paths_links_duplicate_names_and_nonzero_trailer(self):
        bad_archives=[
            archive_bytes([('../escape',b'x',tarfile.REGTYPE)]),
            archive_bytes([('run.json',b'',tarfile.SYMTYPE)]),
            archive_bytes([('run.json',b'{}',tarfile.REGTYPE),('run.json',b'{}',tarfile.REGTYPE)]),
            archive_bytes([('run.json',b'{}',tarfile.REGTYPE)])+b'not padding',
            b'not a tar stream',
        ]
        for data in bad_archives:
            with self.subTest(size=len(data)), tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp)/'output'; root.mkdir()
                with self.assertRaises(ValueError):
                    receive_worker_output(command(data),root)
                self.assertFalse((Path(tmp)/'escape').exists())

    def test_rejects_symlinked_raw_directory(self):
        data=archive_bytes([('collection.json',b'{}',tarfile.REGTYPE),
                            ('raw/11111111-1111-4111-8111-111111111111.windows_events.jsonl',b'{}',tarfile.REGTYPE)])
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/'output';root.mkdir()
            outside=Path(tmp)/'outside';outside.mkdir()
            (root/'raw').symlink_to(outside,target_is_directory=True)
            with self.assertRaises(ValueError):
                receive_worker_output(command(data),root)
            self.assertEqual(list(outside.iterdir()),[])

    def test_transfer_limit_and_timeout_stop_receiver(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            with self.assertRaisesRegex(ValueError,'exceeded'):
                receive_worker_output(command(b'x'*1024),root,max_bytes=128)
            start=time.monotonic()
            with self.assertRaises(subprocess.TimeoutExpired):
                receive_worker_output([sys.executable,'-c','import time;time.sleep(5)'],root,timeout=0.2)
            self.assertLess(time.monotonic()-start,3)
