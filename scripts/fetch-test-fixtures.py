#!/usr/bin/env python3
"""Fetch pinned public parser fixtures into a persistent local test cache."""
from __future__ import annotations

import argparse
import hashlib
import os
import tempfile
from pathlib import Path
from urllib.parse import quote
from urllib.request import urlopen

WINDOWS = ('ANSSI-FR/dfir-ogre-plugin-windows', '1f9af43efc8d25a1195626adc83445c9b4d878bb')
OGRE = ('ANSSI-FR/dfir-ogre', 'c48507b238e9a3e6b89af8863e46e0fc1a9b2faf')
EVTX = ('williballenthin/python-evtx', '4d8ba92d934d8c08975ecb325124d480249312a6')
ATTACK = ('sbousseaden/EVTX-ATTACK-SAMPLES', '4ceed2f4706daf601c212a8f91c113dd85349a2c')

FIXTURES = (
    ('windows/tests/data/srum/SRUDB.dat', WINDOWS, 'tests/data/srum/SRUDB.dat', 'fb3b913c8a94fae7d73f6d5641af9dd1a0040133744e07927082214a436d5c00'),
    ('windows/tests/data/evtx/kernel_pnp.evtx', WINDOWS, 'tests/data/evtx/kernel_pnp.evtx', '0c7c258dd3c8c79362ec6b94e472c7fd74abb5133266a7823e0c3607876ebfab'),
    ('windows/tests/data/prefetch/W10-22H2/CMD.EXE-6D6290C5.pf', WINDOWS, 'tests/data/prefetch/W10-22H2/CMD.EXE-6D6290C5.pf', '05d1cae985440b8404f85f3e279cedacf94ec1fd0bc24e5c8d3a938e538aeaba'),
    ('windows/tests/data/sqlite/firefox_places.sqlite', WINDOWS, 'tests/data/sqlite/firefox_places.sqlite', 'cbfae33a6501edad40d5c0d1d6d4bbfad406e9092acf85f0a69d0ce5e227df8f'),
    ('windows/tests/data/hive/NTUSER_WORD_WHEEL_QUERY.dat', WINDOWS, 'tests/data/hive/NTUSER_WORD_WHEEL_QUERY.dat', '672abb15ae62fa8c002c5ee0a730cf83cd5f40706d5ffdec8f1179cf47a0bd03'),
    ('windows/tests/data/csv/NTFSInfo.csv', WINDOWS, 'tests/data/csv/NTFSInfo.csv', '06a76315da8f36e09b3c14178effa26242501822f843335c928be9e4716c96f1'),
    ('SampleOrc.7z', OGRE, 'test/data/archive/SampleOrc.7z', 'c92b5c0dd511c74df330c9f9a46afbb754f0cc3de3c4e6cf3c13e013081147b0'),
    ('security.evtx', EVTX, 'tests/data/security.evtx', '5f29a03cf8c1b4bfbd82c4074ccc81ecfe85d7ee15375afc352ed5025c9a4d8d'),
    ('logontype2.evtx', ATTACK, 'Credential Access/CA_4624_4625_LogonType2_LogonProc_chrome.evtx', '75f199b68d473172705bf874720b01820317fdd7aa4843545c98720dd6de197f'),
)


def digest(path: Path) -> str:
    result = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            result.update(chunk)
    return result.hexdigest()


def fetch(root: Path, entry: tuple) -> None:
    relative, (repo, revision), source, expected = entry
    target = root / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        if target.is_symlink() or not target.is_file() or digest(target) != expected:
            raise ValueError(f'Existing fixture is not the pinned file: {target}')
        print(f'verified {relative}')
        return
    url = f'https://raw.githubusercontent.com/{repo}/{revision}/{quote(source)}'
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=target.parent, prefix='.fixture-', delete=False) as output:
            temporary = Path(output.name)
            sha = hashlib.sha256()
            size = 0
            with urlopen(url, timeout=30) as response:
                while chunk := response.read(1024 * 1024):
                    size += len(chunk)
                    if size > 128 * 1024 * 1024:
                        raise ValueError(f'Fixture exceeds size limit: {relative}')
                    sha.update(chunk)
                    output.write(chunk)
            output.flush()
            os.fsync(output.fileno())
        if sha.hexdigest() != expected:
            raise ValueError(f'Fixture SHA-256 mismatch: {relative}')
        os.replace(temporary, target)
        print(f'downloaded and verified {relative}')
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--destination', type=Path, default=Path.home() / '.cache' / 'forensicbridge-fixtures')
    root = parser.parse_args().destination.expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    for entry in FIXTURES:
        fetch(root, entry)
    print(f'All {len(FIXTURES)} pinned fixtures verified under {root}')


if __name__ == '__main__':
    main()
