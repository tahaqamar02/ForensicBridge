"""Streaming SHA-256 checks for regular evidence files.

A digest establishes only that the bytes observed during two checks match. It
is not a substitute for a controlled acquisition or complete chain of custody.
"""
from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Digest:
    sha256: str
    size: int


def hash_regular_file(path: Path) -> Digest:
    """Hash a regular file without following a final symlink; reject changes during read."""
    # Opening a FIFO for reading can block before fstat can reject it.
    flags = os.O_RDONLY | getattr(os, 'O_CLOEXEC', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    if not getattr(os, 'O_NOFOLLOW', 0):
        raise RuntimeError('Platform does not provide no-follow file opening')
    fd = os.open(path, flags)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError('Evidence must be a regular file')
        h = hashlib.sha256()
        size = 0
        with os.fdopen(fd, 'rb', closefd=False) as f:
            while chunk := f.read(1024 * 1024):
                h.update(chunk)
                size += len(chunk)
        after = os.fstat(fd)
        identity_before = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
        identity_after = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
        if identity_before != identity_after or size != before.st_size:
            raise RuntimeError('Evidence changed while hashing')
        return Digest(h.hexdigest(), size)
    finally:
        os.close(fd)
