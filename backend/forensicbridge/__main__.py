"""Launch the local API and optional built frontend on loopback only."""
import os
from pathlib import Path

import uvicorn

from .api import create_app


def main():
    token = os.environ.get('FORENSICBRIDGE_API_TOKEN', '')
    root = Path(os.environ.get('FORENSICBRIDGE_DATA_DIR', str(Path.home() / '.local/share/forensicbridge'))).expanduser()
    configured_ui = os.environ.get('FORENSICBRIDGE_UI_DIR')
    checkout_ui = Path(__file__).resolve().parents[2] / 'frontend' / 'dist'
    ui_dir = Path(configured_ui).expanduser() if configured_ui else (checkout_ui if checkout_ui.is_dir() else None)
    app = create_app(root, token, ui_dir=ui_dir)
    uvicorn.run(app, host='127.0.0.1', port=int(os.environ.get('FORENSICBRIDGE_PORT', '8765')), access_log=False)


if __name__ == '__main__':
    main()
