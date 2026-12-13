"""Container entrypoint; the published host port must remain loopback-only."""
from __future__ import annotations

import os
import stat
from pathlib import Path

import uvicorn

from .api import create_app


def token_from_file(path: Path) -> str:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, 'O_NONBLOCK', 0))
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) not in (0o400, 0o600):
            raise ValueError('API token file must be an owner-only regular file')
        contents = stream.read(257)
    if len(contents) > 256:
        raise ValueError('API token file is too large')
    try:
        token = contents.decode('ascii').strip()
    except UnicodeDecodeError:
        raise ValueError('API token must contain printable ASCII only') from None
    if len(token) < 32 or any(not 33 <= ord(char) <= 126 for char in token):
        raise ValueError('API token must be a single printable ASCII value of at least 32 characters')
    return token


def main() -> None:
    token = token_from_file(Path(os.environ['FORENSICBRIDGE_API_TOKEN_FILE']))
    root = Path(os.environ['FORENSICBRIDGE_DATA_DIR'])
    ui = Path(os.environ['FORENSICBRIDGE_UI_DIR'])
    app = create_app(root, token, ui_dir=ui)
    uvicorn.run(app, host='0.0.0.0', port=8765, access_log=False, proxy_headers=False)


if __name__ == '__main__':
    main()
