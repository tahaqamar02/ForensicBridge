"""Receive bounded parser-worker tar streams without trusting archive paths."""
from __future__ import annotations

import os
import re
import select
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path

MAX_TRANSFER_BYTES = 514 * 1024 * 1024
MAX_OUTPUT_FILES = 65
MAX_MEMBER_BYTES = 256 * 1024 * 1024
SAFE_NAME = re.compile(r'(?:run\.json|collection\.json|(?:ogre|srum)\.[a-z0-9_]+\.jsonl|raw/[0-9a-f-]{36}\.(?:windows_events|prefetch)\.jsonl)')


def receive_worker_output(cmd: list[str], destination: Path, *, timeout: float = 120, max_bytes: int = MAX_TRANSFER_BYTES) -> None:
    """Collect a time/size-limited stdout stream and materialize allowed regular files."""
    deadline = time.monotonic() + timeout
    # Keep the bounded transfer on the protected case-data filesystem. In the
    # application container /tmp is a shared, smaller tmpfs, so concurrent
    # workers can otherwise exhaust it before reaching their individual caps.
    with tempfile.TemporaryFile(dir=destination) as transfer:
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        try:
            total = 0
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(cmd, timeout)
                ready, _, _ = select.select([proc.stdout], [], [], min(remaining, 1.0))
                if not ready:
                    continue
                chunk = os.read(proc.stdout.fileno(), 1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError('Worker output transfer exceeded the limit')
                transfer.write(chunk)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(cmd, timeout)
            status = proc.wait(timeout=remaining)
            if status:
                raise RuntimeError(f'Container parser exited with status {status}')
        finally:
            if proc.poll() is None:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass  # The caller still attempts daemon-side container cleanup.
            if proc.stdout:
                proc.stdout.close()
        transfer.seek(0)
        seen, total_contents = set(), 0
        try:
            while True:
                header = transfer.read(512)
                if len(header) != 512:
                    raise ValueError('Invalid worker output archive')
                if header == b'\0' * 512:
                    # A worker may only append zero padding after the end marker.
                    while padding := transfer.read(1024 * 1024):
                        if any(padding):
                            raise ValueError('Invalid worker output archive')
                    break
                member = tarfile.TarInfo.frombuf(header, encoding='utf-8', errors='strict')
                name = member.name
                if (member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or not SAFE_NAME.fullmatch(name)
                        or name in seen or len(seen) >= MAX_OUTPUT_FILES
                        or member.size < 0 or member.size > MAX_MEMBER_BYTES):
                    raise ValueError('Invalid worker output archive')
                total_contents += member.size
                if total_contents > max_bytes:
                    raise ValueError('Worker output transfer exceeded the limit')
                seen.add(name)
                path = destination / name
                if name.startswith('raw/'):
                    path.parent.mkdir(mode=0o700, exist_ok=True)
                    if path.parent.is_symlink() or not path.parent.is_dir():
                        raise ValueError('Invalid worker output directory')
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
                fd = os.open(path, flags, 0o600)
                with os.fdopen(fd, 'wb') as output:
                    left = member.size
                    while left:
                        chunk = transfer.read(min(left, 1024 * 1024))
                        if not chunk:
                            raise ValueError('Invalid worker output archive')
                        output.write(chunk)
                        left -= len(chunk)
                pad = (-member.size) % 512
                if len(transfer.read(pad)) != pad:
                    raise ValueError('Invalid worker output archive')
            if ('run.json' in seen) == ('collection.json' in seen):
                raise ValueError('Invalid worker output archive')
            if 'run.json' in seen and any(name.startswith('raw/') for name in seen):
                raise ValueError('Invalid worker output archive')
            if 'collection.json' in seen and any(name != 'collection.json' and not name.startswith('raw/') for name in seen):
                raise ValueError('Invalid worker output archive')
        except (tarfile.TarError, EOFError, UnicodeError) as exc:
            raise ValueError('Invalid worker output archive; rebuild the worker image') from exc
