#!/usr/bin/env python3
"""Run installed OGRE CLI on pinned upstream fixtures; does not test the sandbox."""
from __future__ import annotations
import argparse
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('cli', nargs='?', type=Path, default=root / 'vendor/engine-venv/bin/dfir-ogre', help='Installed native CLI path')
parser.add_argument('windows', nargs='?', type=Path, default=root / 'vendor/dfir-ogre-plugin-windows', help='Pinned Windows plugin checkout')
args = parser.parse_args()
cli, windows = args.cli, args.windows
fixtures = [
    ('srum', 'tests/data/srum/SRUDB.dat', 'configuration/srum.xml', 'fb3b913c8a94fae7d73f6d5641af9dd1a0040133744e07927082214a436d5c00'),
    ('evtx', 'tests/data/evtx/kernel_pnp.evtx', 'configuration/evtx.xml', '0c7c258dd3c8c79362ec6b94e472c7fd74abb5133266a7823e0c3607876ebfab'),
    ('prefetch', 'tests/data/prefetch/W10-22H2/CMD.EXE-6D6290C5.pf', 'configuration/prefetch.xml', '05d1cae985440b8404f85f3e279cedacf94ec1fd0bc24e5c8d3a938e538aeaba'),
    ('firefox_history', 'tests/data/sqlite/firefox_places.sqlite', 'configuration/firefox_history.xml', 'cbfae33a6501edad40d5c0d1d6d4bbfad406e9092acf85f0a69d0ce5e227df8f'),
    ('registry_search', 'tests/data/hive/NTUSER_WORD_WHEEL_QUERY.dat', 'configuration/registry/explorer_search_history.xml', '672abb15ae62fa8c002c5ee0a730cf83cd5f40706d5ffdec8f1179cf47a0bd03'),
    ('ntfs_info', 'tests/data/csv/NTFSInfo.csv', 'configuration/ntfs_info.xml', '06a76315da8f36e09b3c14178effa26242501822f843335c928be9e4716c96f1'),
]
for name, filename, configuration, expected in fixtures:
    source = windows / filename
    digest = lambda: hashlib.sha256(source.read_bytes()).hexdigest()
    if digest() != expected:
        raise SystemExit(f'{name}: unexpected source hash')
    with tempfile.TemporaryDirectory(prefix='fb-native-check-') as folder:
        result = subprocess.run([str(cli), 'plugin', '--filename', str(source), '--plugin_config', str(windows / configuration),
                                 '--computer_name', 'fixture-host', '--output_folder', folder, '--output_format', 'jsonl', '--timeout', '30'],
                                capture_output=True, text=True, timeout=90)
        logs = result.stdout + result.stderr
        if result.returncode or ' - ERROR - ' in logs or ' - CRITICAL - ' in logs or 'Traceback (' in logs:
            raise SystemExit(f'{name}: CLI failure ({result.returncode}): {logs[-3000:]}')
        files = list(Path(folder).glob('*.jsonl'))
        records = [json.loads(line) for path in files for line in path.read_text().splitlines()]
        if name == 'srum':
            timeline = [x for x in records if x.get('ogre_md', {}).get('data_type') == 'srum_app_timeline']
            sample = next(x for x in timeline if x.get('incremental_id') == 94)
            assert len(records) == 2355 and len(timeline) == 1660 and sample['timestamp'] == '2022-03-10T16:34:59.999999+00:00'
        elif name == 'evtx':
            assert len(records) == 123 and next(x for x in records if x['system']['event_record_id'] == 1)['system']['event_id'] == 403
        elif name == 'prefetch':
            assert len(records) == 5 and all(x['run_count'] == 5 for x in records)
        elif name == 'firefox_history':
            assert len(records) == 21 and records[0]['url'] == 'http://doc.ubuntu-fr.org/visual_studio_code'
        elif name == 'registry_search':
            assert [x['search_request'] for x in records] == ['rar.exe', 'hyth']
        elif name == 'ntfs_info':
            assert len(records) == 3
        if digest() != expected:
            raise SystemExit(f'{name}: source hash changed')
        print(f'{name}: {len(records)} records, {len(files)} output files, source hash unchanged')
