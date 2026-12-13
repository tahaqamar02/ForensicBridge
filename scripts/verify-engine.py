#!/usr/bin/env python3
"""Exercise the upstream SRUM fixture with the installed, real OGRE CLI."""
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
fixture = ROOT / 'vendor/dfir-ogre-plugin-windows/tests/data/srum/SRUDB.dat'
config = ROOT / 'vendor/dfir-ogre-plugin-windows/configuration/srum.xml'
cli = ROOT / '.venv/bin/dfir-ogre'
expected = 'fb3b913c8a94fae7d73f6d5641af9dd1a0040133744e07927082214a436d5c00'

def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()

if digest(fixture) != expected:
    raise SystemExit('Unexpected fixture digest; refusing to make claims about the upstream test sample')
with tempfile.TemporaryDirectory(prefix='forensicbridge-engine-check-') as out:
    run = subprocess.run([str(cli), 'plugin', '--filename', str(fixture), '--plugin_config', str(config), '--computer_name', 'fixture-host', '--output_folder', out, '--output_format', 'jsonl', '--timeout', '30'], capture_output=True, text=True, timeout=60)
    logs = run.stdout + run.stderr
    if run.returncode or ' - ERROR - ' in logs or ' - CRITICAL - ' in logs or 'Traceback (' in logs:
        raise SystemExit(f'Engine execution failed ({run.returncode}):\n{logs}')
    records = [json.loads(line) for line in (Path(out) / 'SRUDB.srum_app_timeline.jsonl').read_text().splitlines()]
    sample = next(row for row in records if row['incremental_id'] == 94)
    assert len(records) == 1660 and sample['timestamp'] == '2022-03-10T16:34:59.999999+00:00'
    assert sample['app_id'] == '!!spoolsv.exe!2015/05/01:18:16:33!d7253!'
    assert digest(fixture) == expected
    print(f'Validated {len(records)} SRUM timeline records, expected sample fields, and unchanged fixture SHA-256.')
