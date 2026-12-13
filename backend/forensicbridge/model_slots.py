"""Cooperative per-data-directory limit on concurrent model requests."""
from __future__ import annotations

import errno
import os
import stat
from contextlib import contextmanager
from pathlib import Path

try:
    import fcntl
except ImportError:
    fcntl = None

MAX_CONCURRENT_MODEL_REQUESTS = 2
MAX_CONCURRENT_INVESTIGATIONS = 2


class ModelCapacityError(RuntimeError):
    pass


class ModelSlotError(RuntimeError):
    pass


class InvestigationCapacityError(RuntimeError):
    pass


class InvestigationSlotError(RuntimeError):
    pass


@contextmanager
def model_slot(root: Path):
    with _slot(root, '.model-slots', MAX_CONCURRENT_MODEL_REQUESTS, ModelCapacityError, ModelSlotError,
               'Model request capacity is full; wait for active requests to finish and retry',
               'Model request capacity control is unavailable'):
        yield


@contextmanager
def investigation_slot(root: Path):
    with _slot(root, '.investigation-slots', MAX_CONCURRENT_INVESTIGATIONS, InvestigationCapacityError, InvestigationSlotError,
               'Investigation capacity is full; wait for an active investigation to finish and retry',
               'Investigation capacity control is unavailable'):
        yield


@contextmanager
def _slot(root: Path, directory_name: str, limit: int, capacity_error, slot_error, full_message: str, unavailable_message: str):
    if fcntl is None or not getattr(os, 'O_NOFOLLOW', 0):
        raise slot_error(unavailable_message)
    directory = root / directory_name
    try:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if directory.is_symlink() or not directory.is_dir():
            raise slot_error(unavailable_message)
    except OSError as exc:
        raise slot_error(unavailable_message) from exc
    held = None
    try:
        for index in range(limit):
            try:
                fd = os.open(directory / f'slot-{index}', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | getattr(os, 'O_CLOEXEC', 0) | getattr(os, 'O_NONBLOCK', 0), 0o600)
            except OSError as exc:
                raise slot_error(unavailable_message) from exc
            try:
                try:
                    info = os.fstat(fd)
                except OSError as exc:
                    raise slot_error(unavailable_message) from exc
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
                    raise slot_error(unavailable_message)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError as exc:
                    if exc.errno not in (errno.EACCES, errno.EAGAIN):
                        raise slot_error(unavailable_message) from exc
                else:
                    held = fd
                    break
            finally:
                if held != fd:
                    os.close(fd)
        if held is None:
            raise capacity_error(full_message)
        yield
    finally:
        if held is not None:
            try:
                fcntl.flock(held, fcntl.LOCK_UN)
            finally:
                os.close(held)
