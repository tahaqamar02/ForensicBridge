"""Run the pinned upstream SRUM plugin inside a restricted container.

The image contains the actual DFIR-OGRE common runtime and Windows plugin
source. This narrow worker is not the full DFIR-OGRE CLI.
"""
import importlib
import json
import os
import tarfile
import re
import sys
import types
from pathlib import Path

from dfir_ogre_common import Metadata, OutputConfiguration, RunConfiguration


def main():
    if len(sys.argv) != 2 or not re.fullmatch(r'[A-Za-z0-9_.-]{1,64}', sys.argv[1]):
        raise SystemExit('Invalid host identifier')
    package = types.ModuleType('dfir_ogre_plugin_windows')
    package.__path__ = ['/opt/forensicbridge/windows']
    sys.modules[package.__name__] = package
    parser = importlib.import_module('dfir_ogre_plugin_windows.srum').Srum()
    metadata = Metadata(sys.argv[1])
    metadata.archive_filename = '/input/evidence'
    report = parser.parse('/input/evidence', '/opt/forensicbridge/srum.xml', RunConfiguration([OutputConfiguration('srum', '/output')]), metadata)
    if report.num_errors:
        raise SystemExit('SRUM parser reported errors')
    count = sum(file.num_lines for output in report.output_reports for file in output.file_reports)
    files = sorted(path.name for path in Path('/output').glob('srum.*.jsonl') if path.is_file() and not path.is_symlink())
    Path('/output/run.json').write_text(json.dumps({'parser': 'Srum', 'record_count': count, 'files': files}), encoding='utf-8')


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
