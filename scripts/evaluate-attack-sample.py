#!/usr/bin/env python3
"""Run a pinned public attack EVTX through the native DFIR-OGRE worker."""

import argparse
import hashlib
import json
import sys
import tempfile
from collections import Counter
from pathlib import Path
from urllib.parse import quote
from urllib.request import Request, urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend'))
from forensicbridge.evidence import EvidenceStore
from forensicbridge.processing import Processing
from forensicbridge.store import Store


COMMIT = '4ceed2f4706daf601c212a8f91c113dd85349a2c'
UPSTREAM_PATH = 'Credential Access/kerberos_pwd_spray_4771.evtx'
SHA256 = '4a0a1c7132e216dbc704c806e9429df9ae3ac00485d5238e50c776e3099ae11d'
URL = f'https://raw.githubusercontent.com/sbousseaden/EVTX-ATTACK-SAMPLES/{COMMIT}/{quote(UPSTREAM_PATH)}'


def load_fixture(path: Path) -> bytes:
    if path.exists():
        data = path.read_bytes()
    else:
        request = Request(URL, headers={'User-Agent': 'ForensicBridge-fixture-evaluation'})
        with urlopen(request, timeout=30) as response:
            data = response.read(1_048_577)
        if len(data) > 1_048_576:
            raise ValueError('Fixture exceeds the 1 MiB download limit')
        if hashlib.sha256(data).hexdigest() == SHA256:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise ValueError('Public fixture SHA-256 does not match the pinned value')
    return data


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', required=True, help='Trusted immutable DFIR-OGRE worker image ID')
    parser.add_argument('--fixture', type=Path, required=True, help='Pinned cache path')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    load_fixture(args.fixture)

    with tempfile.TemporaryDirectory(prefix='fb-attack-eval-') as temporary:
        root = Path(temporary)
        store = Store(root / 'forensicbridge.sqlite3')
        evidence = EvidenceStore(store, root / 'evidence')
        engine = Processing(store, evidence, root, None, args.image)
        case = store.create_case('Pinned public attack sample', '', '')['id']
        item = evidence.register_file(case, args.fixture, source=URL, category='EVTX')
        run = engine.process_ogre(case, item['id'], 'public-sample', 'evtx')
        page = engine.records(case, run_id=run['id'], limit=100)
        rows = page['records']
        counts = Counter(str(row['record'].get('system', {}).get('event_id')) for row in rows)
        event_ids = dict(sorted(counts.items()))
        timeline = engine.timeline(case, limit=100)['events']
        sequences = engine.logon_sequences(case)
        integrity = evidence.verify(case, item['id'])
        audit = store.verify_audit()
        cited = [row for row in rows if row['record'].get('system', {}).get('event_id') == 4771]
        provenance_valid = all(row['evidence_id'] == item['id'] and row['run_id'] == run['id']
                               and row['output_file'] and row['line'] > 0 for row in cited)

    result = {
        'schema': 'forensicbridge.attack-evtx-fixture.v1',
        'source': {'repository': 'sbousseaden/EVTX-ATTACK-SAMPLES', 'commit': COMMIT,
                   'path': UPSTREAM_PATH, 'url': URL, 'sha256': SHA256},
        'transport': 'local processing with restricted Docker DFIR-OGRE worker',
        'model_egress': False,
        'worker_image_id': args.image,
        'processing_status': run['status'],
        'record_count': run['record_count'],
        'indexed_record_count': len(rows),
        'event_id_counts': event_ids,
        'timeline_event_count': len(timeline),
        'logon_sequence_count': len(sequences['sequences']),
        'event_4771_provenance_valid': provenance_valid,
        'evidence_hash_match': integrity['match'],
        'audit_chain_valid': audit['valid'],
        'limitations': ('The filename describes a password-spray sample, but this check does not independently '
                        'establish attacker intent, all expected records, or detector accuracy across a corpus. '
                        'The 4624/4625 sequence rule is inapplicable to this fixture.'),
    }
    result['passed'] = (result['processing_status'] == 'completed' and result['record_count'] == 12
                        and result['indexed_record_count'] == 12 and result['event_id_counts'] ==
                        {'1102': 1, '4768': 9, '4771': 2} and result['timeline_event_count'] == 12
                        and result['logon_sequence_count'] == 0 and len(cited) == 2
                        and result['event_4771_provenance_valid'] and result['evidence_hash_match']
                        and result['audit_chain_valid'])
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(f"Attack sample check {'passed' if result['passed'] else 'failed'}; result: {args.output}")
    if not result['passed']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
