#!/usr/bin/env python3
"""Launch locally using a private, persistent application API token file."""
from __future__ import annotations

import os
import secrets
import stat
import sys
from pathlib import Path


def load_or_create_token(path: Path) -> str:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory = path.parent.lstat()
    if not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.geteuid() or stat.S_IMODE(directory.st_mode) & 0o077:
        raise ValueError('Token directory must be owned by the current user and inaccessible to others')
    if not getattr(os, 'O_NOFOLLOW', 0):
        raise ValueError('This launcher requires no-follow file opening')
    flags = os.O_NOFOLLOW | getattr(os, 'O_CLOEXEC', 0) | getattr(os, 'O_NONBLOCK', 0)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | flags, 0o600)
    except FileExistsError:
        fd = os.open(path, os.O_RDONLY | flags)
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) not in (0o400,0o600):
                raise ValueError('Token file must be an owner-only regular file')
            contents = stream.read(257)
        if len(contents) > 256:
            raise ValueError('Token file is too large')
        try:
            token = contents.decode('ascii').strip()
        except UnicodeDecodeError:
            raise ValueError('Token file must contain one ASCII token') from None
    else:
        token = secrets.token_urlsafe(48)
        with os.fdopen(fd, 'w', encoding='ascii') as stream:
            stream.write(token + '\n')
    if len(token) < 32 or any(not 33 <= ord(char) <= 126 for char in token):
        raise ValueError('Token must be a single printable ASCII value of at least 32 characters')
    return token


def main() -> None:
    token_file = Path.home()/'.config'/'forensicbridge'/'local-api-token'
    try:
        token = load_or_create_token(token_file)
    except (OSError, ValueError) as exc:
        raise SystemExit(f'Unable to use private local API token: {exc}') from None
    os.environ['FORENSICBRIDGE_API_TOKEN'] = token
    print(f'Local API token is stored privately at {token_file}; enter it in the browser.', file=sys.stderr, flush=True)
    launcher = Path(__file__).resolve().with_name('run-local.sh')
    os.execv(str(launcher), [str(launcher)])


if __name__ == '__main__':
    main()
