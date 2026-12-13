#!/usr/bin/env python3
"""Export the local API's OpenAPI schema without starting a server."""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'backend'))

from forensicbridge.api import create_app  # noqa: E402


def main() -> None:
    with tempfile.TemporaryDirectory(prefix='forensicbridge-api-schema-') as directory:
        schema = create_app(Path(directory), 'schema-only-synthetic-token-123456789').openapi()
    destination = ROOT / 'docs' / 'openapi.json'
    destination.write_text(json.dumps(schema, ensure_ascii=False, sort_keys=True, indent=2) + '\n')
    print(f'Wrote {len(schema["paths"])} paths to {destination.relative_to(ROOT)}')


if __name__ == '__main__':
    main()
