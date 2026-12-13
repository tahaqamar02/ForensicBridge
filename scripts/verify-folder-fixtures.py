#!/usr/bin/env python3
"""Validate native DFIR-OGRE folder mode on two pinned public fixtures.

This checks the upstream command in a restricted container; it does not integrate
folder processing into ForensicBridge or prove safety for arbitrary collections.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

FIXTURES = (
    ('tests/data/evtx/kernel_pnp.evtx', 'logs/kernel.evtx', '0c7c258dd3c8c79362ec6b94e472c7fd74abb5133266a7823e0c3607876ebfab'),
    ('tests/data/prefetch/W10-22H2/CMD.EXE-6D6290C5.pf', 'prefetch/CMD.EXE-6D6290C5.pf', '05d1cae985440b8404f85f3e279cedacf94ec1fd0bc24e5c8d3a938e538aeaba'),
)


def digest(path: Path) -> str:
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', required=True, help='Trusted immutable local OGRE worker image ID')
    parser.add_argument('--windows', type=Path, required=True, help='Pinned upstream Windows plugin checkout')
    args = parser.parse_args()
    if not re.fullmatch(r'sha256:[0-9a-f]{64}', args.image):
        parser.error('image must be an immutable sha256 image ID')
    with tempfile.TemporaryDirectory(prefix='fb-ogre-folder-') as directory:
        root = Path(directory)
        source, output, temp = (root / name for name in ('input', 'output', 'temp'))
        for path in (source, output, temp):
            path.mkdir()
        for relative, target, expected in FIXTURES:
            original = args.windows / relative
            if digest(original) != expected:
                raise SystemExit(f'Unexpected source fixture hash: {relative}')
            dest = source / target
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(original, dest)
        # Identical basenames in separate directories must retain distinct sources.
        second = source / 'other' / 'kernel.evtx'
        second.parent.mkdir()
        shutil.copyfile(source / 'logs' / 'kernel.evtx', second)
        # A matching symlink must not be treated as a second evidence file.
        (source / 'logs' / 'skipped.evtx').symlink_to('kernel.evtx')
        config = {
            'case': 'synthetic', 'plugin_prefixes': ['dfir_ogre_plugin_windows'],
            'plugin_folder': '/opt/forensicbridge/configuration', 'temp_folder': '/work/temp',
            'output_folder': '/work/output', 'report_folder': '/work/output', 'default_timeout': 30,
            'mapping': [
                {'archive_file_pattern': r'.*\.evtx$', 'plugin_file': '/opt/forensicbridge/configuration/evtx.xml', 'mapping_label': 'evtx', 'output': ['json']},
                {'archive_file_pattern': r'.*\.pf$', 'plugin_file': '/opt/forensicbridge/configuration/prefetch.xml', 'mapping_label': 'prefetch', 'output': ['json']},
            ],
            'output': {'json': {'type': 'file', 'format': 'jsonl', 'date_format': 'iso_utc',
                                'output_folder': '$output_folder', 'base_file_name': '$file_name'}},
        }
        config_path = root / 'config.json'
        config_path.write_text(json.dumps(config), encoding='utf-8')  # JSON is valid YAML.
        command = ['docker', 'run', '--rm', '--network', 'none', '--read-only', '--cap-drop', 'ALL',
                   '--security-opt', 'no-new-privileges', '--memory', '1g', '--pids-limit', '128', '--cpus', '2',
                   '--ulimit', 'fsize=536870912:536870912', '--user', f'{os.getuid()}:{os.getgid()}',
                   '--tmpfs', '/tmp:rw,nosuid,nodev,size=128m',
                   '-v', f'{source}:/input:ro', '-v', f'{output}:/work/output:rw',
                   '-v', f'{temp}:/work/temp:rw', '-v', f'{config_path}:/config.json:ro',
                   '--entrypoint', 'python', args.image, '-I', '-c', 'from ogre import main; main()',
                   'folder', '--folder', '/input', '--configuration', '/config.json', '--computer_name', 'fixture-host']
        result = subprocess.run(command, capture_output=True, text=True, timeout=120, check=False)
        if result.returncode:
            raise SystemExit(f'Folder command failed ({result.returncode}): {(result.stdout + result.stderr)[-3000:]}')
        reports = list(output.glob('report_*.json'))
        if len(reports) != 1:
            raise SystemExit('Expected exactly one native report')
        report = json.loads(reports[0].read_text())
        if report['extract_errors'] or report['parsing_errors']:
            raise SystemExit('Native report contains errors')
        results = {}
        for path in output.glob('*.jsonl'):
            for line in path.read_text().splitlines():
                record = json.loads(line)
                metadata = record['ogre_md']
                key = (metadata['data_type'], metadata['archive_filename'])
                if metadata['computer'] != 'fixture-host':
                    raise SystemExit('Unexpected host metadata')
                results[key] = results.get(key, 0) + 1
        expected = {('windows_events', 'logs/kernel.evtx'): 123,
                    ('windows_events', 'other/kernel.evtx'): 123,
                    ('prefetch', 'prefetch/CMD.EXE-6D6290C5.pf'): 5}
        if results != expected:
            raise SystemExit(f'Unexpected records or source paths: {results}')
        for relative, target, expected_hash in FIXTURES:
            if digest(args.windows / relative) != expected_hash or digest(source / target) != expected_hash:
                raise SystemExit(f'Fixture hash changed: {relative}')
        if digest(second) != FIXTURES[0][2]:
            raise SystemExit('Duplicate fixture hash changed')
        print('Native folder mode: 246 EVTX and 5 Prefetch records, distinct duplicate-name source paths, symlink skipped; source hashes unchanged.')


if __name__ == '__main__':
    main()
