"""Bounded import of individual ZIP members as derived evidence.

ZIP parsing is performed in a separate resource-limited process. This is not a
privilege or network sandbox, and paths in the archive are never extracted.
"""
from __future__ import annotations

import json
import os
import signal
import stat
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath

from .evidence import EvidenceStore

MAX_ARCHIVE = 64 * 1024 * 1024
MAX_MEMBER = 128 * 1024 * 1024
MAX_WORKER_RESPONSE = 4 * 1024 * 1024
WORKER_TIMEOUT = 30
WORKER = Path(__file__).with_name('sandbox') / 'zip_worker.py'


class Collections:
    def __init__(self, evidence: EvidenceStore):
        self.evidence = evidence

    def _run(self, case_id: str, archive_id: str, operation: str, index: int = -1, output_fd: int = -1) -> dict:
        item = self.evidence.get(case_id, archive_id)
        if item['size'] > MAX_ARCHIVE:
            raise ValueError('ZIP archive exceeds the 64 MiB limit')
        if not self.evidence.verify(case_id, archive_id)['match']:
            raise ValueError('Archive integrity verification failed')
        flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, 'O_CLOEXEC', 0) | getattr(os, 'O_NONBLOCK', 0)
        fd = os.open(self.evidence._path(case_id, archive_id), flags)
        identity = lambda x: (x.st_dev, x.st_ino, x.st_size, x.st_mtime_ns, x.st_ctime_ns)
        try:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode) or before.st_size != item['size']:
                raise ValueError('Invalid archive file')
            pass_fds = (fd,) if output_fd < 0 else (fd, output_fd)
            env = {'PATH':os.defpath, 'LANG':'C.UTF-8'}
            with tempfile.TemporaryFile(dir=self.evidence.root) as response:
                proc = subprocess.Popen([sys.executable, '-I', str(WORKER), operation, str(fd), str(output_fd), str(index)],
                                        stdin=subprocess.DEVNULL, stdout=response, stderr=subprocess.DEVNULL,
                                        close_fds=True, pass_fds=pass_fds, cwd='/', env=env, start_new_session=True)
                try:
                    status = proc.wait(timeout=WORKER_TIMEOUT)
                except subprocess.TimeoutExpired as exc:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    proc.wait()
                    raise ValueError('ZIP worker timed out') from exc
                if status != 0:
                    raise ValueError('ZIP archive or member is invalid, unsupported, or exceeds resource limits')
                response.seek(0)
                content = response.read(MAX_WORKER_RESPONSE + 1)
                if len(content) > MAX_WORKER_RESPONSE:
                    raise ValueError('ZIP worker response exceeds limit')
                try:
                    result = json.loads(content)
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise ValueError('Invalid ZIP worker response') from exc
            if identity(before) != identity(os.fstat(fd)):
                raise ValueError('Archive changed during ZIP operation')
            if not self.evidence.verify(case_id, archive_id)['match']:
                raise ValueError('Archive changed during ZIP operation')
            if not isinstance(result, dict):
                raise ValueError('Invalid ZIP worker response')
            return result
        except (ValueError, OSError) as exc:
            with self.evidence.store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                self.evidence.store._audit(db, 'collection.worker_error', case_id, {'archive_id':archive_id, 'operation':operation, 'error_type':type(exc).__name__})
            raise
        finally:
            os.close(fd)

    def list_members(self, case_id: str, archive_id: str) -> list[dict]:
        result = self._run(case_id, archive_id, 'list')
        members = result.get('members')
        if not isinstance(members, list) or len(members) > 5000:
            raise ValueError('Invalid ZIP worker response')
        with self.evidence.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            self.evidence.store._audit(db, 'collection.inspected', case_id, {'archive_id':archive_id,'entries':len(members)})
        return members

    def import_member(self, case_id: str, archive_id: str, index: int, category: str, host: str = '') -> dict:
        if isinstance(index, bool) or not isinstance(index, int) or not 0 <= index < 5000:
            raise ValueError('Invalid ZIP member index')
        with tempfile.TemporaryDirectory(prefix='fb-member-', dir=self.evidence.root) as directory:
            path = Path(directory) / 'member'
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_CLOEXEC', 0), 0o600)
            try:
                result = self._run(case_id, archive_id, 'extract', index=index, output_fd=fd)
            finally:
                os.close(fd)
            name, size = result.get('name'), result.get('size')
            if (result.get('index') != index or not isinstance(name, str) or not name or len(name) > 1024
                    or not isinstance(size, int) or not 0 <= size <= MAX_MEMBER or path.stat().st_size != size):
                raise ValueError('Invalid ZIP worker response')
            return self.evidence.register_file(case_id, path, source=f'ZIP evidence {archive_id}', category=category, host=host,
                acquisition='Derived from registered ZIP evidence; original acquisition details belong to the parent.',
                name=PurePosixPath(name).name[:255], derivation={'parent_evidence_id':archive_id,'method':'zip_member','member_name':name,'member_index':index})
