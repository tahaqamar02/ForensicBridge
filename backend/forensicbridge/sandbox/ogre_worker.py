"""Run allowlisted DFIR-OGRE CLI plugins in a restricted container."""
import hashlib
import json
import os
import tarfile
import re
import shutil
import subprocess
import sys
from pathlib import Path
from uuid import UUID

PARSERS = {
    'srum': 'srum.xml',
    'evtx': 'evtx.xml',
    'prefetch': 'prefetch.xml',
    'firefox_history': 'firefox_history.xml',
    'registry_search': 'registry/explorer_search_history.xml',
    'ntfs_info': 'ntfs_info.xml',
}


def folder(host):
    """Run the fixture-validated EVTX and Prefetch folder mappings."""
    inputs = sorted(Path('/input').iterdir())
    pattern = re.compile(r'([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.(evtx|pf)')
    if not 1 <= len(inputs) <= 20 or any(not pattern.fullmatch(p.name) or p.is_symlink() or not p.is_file() for p in inputs):
        raise SystemExit('Invalid collection inputs')
    output = Path('/output/raw')
    report = Path('/output/reports')
    output.mkdir()
    report.mkdir()
    config = {
        'case':'collection', 'plugin_prefixes':['dfir_ogre_plugin_windows'],
        'plugin_folder':'/opt/forensicbridge/configuration', 'temp_folder':'/tmp/fb-folder',
        'output_folder':str(output), 'report_folder':str(report), 'default_timeout':90,
        'mapping':[
            {'archive_file_pattern':r'.*\.evtx$', 'plugin_file':'/opt/forensicbridge/configuration/evtx.xml', 'mapping_label':'evtx', 'output':['json']},
            {'archive_file_pattern':r'.*\.pf$', 'plugin_file':'/opt/forensicbridge/configuration/prefetch.xml', 'mapping_label':'prefetch', 'output':['json']},
        ],
        'output':{'json':{'type':'file','format':'jsonl','date_format':'iso_utc',
                          'output_folder':'$output_folder','base_file_name':'$file_name'}},
    }
    config_path = Path('/tmp/fb-folder-config.json')
    config_path.write_text(json.dumps(config), encoding='utf-8')
    cmd = [sys.executable, '-I', '-c', 'from ogre import main; main()', 'folder', '--folder', '/input',
           '--configuration', str(config_path), '--computer_name', host]
    try:
        result = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=100, check=False)
    except subprocess.TimeoutExpired:
        raise SystemExit('DFIR-OGRE folder command timed out')
    if result.returncode:
        raise SystemExit('DFIR-OGRE folder command reported failure')
    reports = list(report.glob('report_*.json'))
    if len(reports) != 1 or reports[0].is_symlink() or reports[0].stat().st_size > 1024 * 1024:
        raise SystemExit('Invalid folder report')
    document = json.loads(reports[0].read_text(encoding='utf-8'))
    runs = document.get('run_results')
    if document.get('extract_errors') or document.get('parsing_errors') or not isinstance(runs, list):
        raise SystemExit('Folder report contains errors')
    seen = []
    for run in runs:
        metadata = run.get('metadata') or {}
        name = metadata.get('archive_filename')
        if run.get('num_errors') != 0 or name not in {p.name for p in inputs} or metadata.get('computer') != host:
            raise SystemExit('Invalid folder report source')
        seen.append(name)
    if sorted(seen) != sorted(p.name for p in inputs):
        raise SystemExit('Folder report does not cover all inputs')
    files = sorted(output.iterdir())
    allowed = {p.stem + ('.windows_events.jsonl' if p.suffix == '.evtx' else '.prefetch.jsonl') for p in inputs}
    if {p.name for p in files} != allowed or any(p.is_symlink() or not p.is_file() for p in files):
        raise SystemExit('Unexpected folder outputs')
    Path('/output/collection.json').write_text(json.dumps({'files':sorted(allowed)}), encoding='utf-8')


def orc_evtx(host, orc_id, timestamp):
    """Run one fixed mapping against a single registered unencrypted archive."""
    try:
        if str(UUID(orc_id)) != orc_id:
            raise ValueError('Invalid identifier')
    except ValueError:
        raise SystemExit('Invalid collection identifier')
    if not re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{9}Z', timestamp):
        raise SystemExit('Invalid collection timestamp')
    definition = {'id':orc_id, 'hostname':host, 'timestamp':timestamp, 'unencrypted_data_files':['/input/evidence.7z']}
    config = {'case':'collection', 'plugin_prefixes':['dfir_ogre_plugin_windows'],
              'plugin_folder':'/opt/forensicbridge/configuration', 'temp_folder':'/tmp/ogre',
              'output_folder':'/output', 'report_folder':'/output', 'default_timeout':90,
              'mapping':[{'archive_file_pattern':r'evtx/.*\.evtx_.*\.data$',
                          'plugin_file':'/opt/forensicbridge/configuration/evtx.xml',
                          'mapping_label':'evtx', 'output':['json']}],
              'output':{'json':{'type':'file','format':'jsonl','date_format':'iso_utc',
                                'output_folder':'$output_folder','base_file_name':'$mapping_label'}}}
    config_path = Path('/tmp/fb-orc-config.json')
    config_path.write_text(json.dumps(config), encoding='utf-8')
    cmd = [sys.executable, '-I', '-c', 'from ogre import main; main()', 'orc',
           '--archive', json.dumps(definition), '--configuration', str(config_path)]
    try:
        result = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=100, check=False)
    except subprocess.TimeoutExpired:
        raise SystemExit('DFIR-OGRE ORC command timed out')
    if result.returncode:
        raise SystemExit('DFIR-OGRE ORC command failed')
    reports = list(Path('/output').glob('report_*.json'))
    if len(reports) != 1 or reports[0].is_symlink() or reports[0].stat().st_size > 1024 * 1024:
        raise SystemExit('Invalid ORC report')
    report = json.loads(reports[0].read_text(encoding='utf-8'))
    if report.get('extract_errors') or report.get('parsing_errors') or not report.get('run_results'):
        raise SystemExit('ORC parsing failed or no configured artifacts matched')
    source = Path('/output/evtx.windows_events.jsonl')
    if source.is_symlink() or not source.is_file() or source.stat().st_size > 256 * 1024 * 1024:
        raise SystemExit('Invalid ORC output')
    files = list(Path('/output').glob('*.jsonl'))
    if files != [source]:
        raise SystemExit('Unexpected ORC output')
    target = Path('/output/ogre.windows_events.jsonl')
    source.rename(target)
    count, last = 0, b''
    with target.open('rb') as stream:
        while chunk := stream.read(1024 * 1024):
            count += chunk.count(b'\n')
            last = chunk[-1:]
            if count > 500000:
                raise SystemExit('ORC output exceeds record limit')
    count += bool(last and last != b'\n')
    if not count:
        raise SystemExit('No ORC event records were emitted')
    Path('/output/run.json').write_text(json.dumps({'parser':'orc_evtx','record_count':count,'files':[target.name]}), encoding='utf-8')


def main():
    if len(sys.argv) == 5 and sys.argv[1] == 'orc_evtx':
        if not re.fullmatch(r'[A-Za-z0-9_.-]{1,64}', sys.argv[2]):
            raise SystemExit('Invalid host identifier')
        orc_evtx(*sys.argv[2:])
        return
    if len(sys.argv) != 3 or sys.argv[1] not in {*PARSERS, 'folder'} or not re.fullmatch(r'[A-Za-z0-9_.-]{1,64}', sys.argv[2]):
        raise SystemExit('Invalid parser or host identifier')
    parser, host = sys.argv[1:]
    if parser == 'folder':
        folder(host)
        return
    config = '/opt/forensicbridge/configuration/' + PARSERS[parser]
    input_path = '/input/evidence'
    copy_hash = None
    if parser == 'firefox_history':
        # The upstream SQLite plugin opens databases in read/write mode. Work on
        # an ephemeral bounded copy; the registered original remains read-only.
        if Path(input_path).stat().st_size > 256 * 1024 * 1024:
            raise SystemExit('SQLite working copy exceeds the configured limit')
        input_path = '/tmp/firefox-history.sqlite'
        shutil.copyfile('/input/evidence', input_path)
        with open(input_path, 'rb') as working_copy:
            copy_hash = hashlib.file_digest(working_copy, 'sha256').hexdigest()
    cmd = [sys.executable, '-I', '-c', 'from ogre import main; main()', 'plugin', '--filename', input_path,
           '--plugin_config', config, '--computer_name', host, '--output_folder', '/output', '--output_format', 'jsonl',
           '--output_name', 'ogre', '--output_date_format', 'iso_utc', '--timeout', '90']
    try:
        result = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=100, check=False)
    except subprocess.TimeoutExpired:
        raise SystemExit('DFIR-OGRE CLI timed out')
    if copy_hash is not None:
        with open(input_path, 'rb') as working_copy:
            if hashlib.file_digest(working_copy, 'sha256').hexdigest() != copy_hash:
                raise SystemExit('SQLite working copy changed during parsing')
    if result.returncode:
        raise SystemExit('DFIR-OGRE CLI reported a failure')
    files = sorted(path for path in Path('/output').glob('ogre.*.jsonl') if path.is_file() and not path.is_symlink())
    if not files or len(files) > 64:
        raise SystemExit('Invalid DFIR-OGRE outputs')
    total = 0
    for path in files:
        with path.open('rb') as stream:
            total += sum(1 for _ in stream)
    Path('/output/run.json').write_text(json.dumps({'parser': parser, 'record_count': total, 'files': [path.name for path in files]}), encoding='utf-8')


def emit_outputs():
    """Stream only expected regular files from the bounded output tmpfs."""
    root = Path('/output')
    if (root / 'collection.json').is_file():
        files = [root / 'collection.json', *sorted((root / 'raw').glob('*.jsonl'))]
    else:
        files = [root / 'run.json', *sorted(root.glob('ogre.*.jsonl')), *sorted(root.glob('srum.*.jsonl'))]
    if len(files) < 2 or len(files) > 65:
        raise SystemExit('Invalid worker output set')
    with tarfile.open(fileobj=sys.stdout.buffer, mode='w|', format=tarfile.USTAR_FORMAT) as archive:
        for path in files:
            if path.is_symlink() or not path.is_file():
                raise SystemExit('Invalid worker output file')
            info = tarfile.TarInfo(path.relative_to(root).as_posix())
            info.size = path.stat().st_size
            info.mode = 0o600
            with path.open('rb') as source:
                archive.addfile(info, source)
    sys.stdout.buffer.flush()


if __name__ == '__main__':
    # Native parsers sometimes write to fd 1. Keep their logs out of the binary protocol.
    saved_stdout = os.dup(1)
    os.dup2(2, 1)
    main()
    sys.stdout.flush()
    os.dup2(saved_stdout, 1)
    os.close(saved_stdout)
    emit_outputs()
