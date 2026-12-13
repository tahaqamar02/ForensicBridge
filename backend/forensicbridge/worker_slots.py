"""Cross-process advisory capacity limits for local parser workers."""
from __future__ import annotations

import errno
import os
import stat
from contextlib import contextmanager
from pathlib import Path

try:
    import fcntl
except ImportError:  # Fail closed where the lock primitive is unavailable.
    fcntl = None

MAX_CONCURRENT_WORKERS = 2


class WorkerCapacityError(RuntimeError):
    pass


@contextmanager
def worker_slot(root: Path):
    """Hold one of two nonblocking OS locks for the duration of a worker call."""
    if fcntl is None or not getattr(os, 'O_NOFOLLOW', 0):
        raise RuntimeError('Secure local worker locking is unavailable on this platform')
    directory = root / '.worker-slots'
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if directory.is_symlink() or not directory.is_dir():
        raise RuntimeError('Invalid worker lock directory')
    held = None
    try:
        for index in range(MAX_CONCURRENT_WORKERS):
            fd = os.open(directory / f'slot-{index}', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | getattr(os, 'O_CLOEXEC', 0), 0o600)
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
                    raise RuntimeError('Invalid worker lock file')
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError as exc:
                    if exc.errno not in (errno.EACCES, errno.EAGAIN):
                        raise
                else:
                    held = fd
                    break
            finally:
                if held != fd:
                    os.close(fd)
        if held is None:
            raise WorkerCapacityError('Parser worker capacity is full; wait for an active operation to finish and retry')
        yield
    finally:
        if held is not None:
            try:
                fcntl.flock(held, fcntl.LOCK_UN)
            finally:
                os.close(held)
