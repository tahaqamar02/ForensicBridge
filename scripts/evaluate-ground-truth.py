#!/usr/bin/env python3
"""Measure parsing/analysis accuracy against a labeled ground-truth manifest.

For each labeled fixture the tool processes the real artifact through the restricted
DFIR-OGRE worker, then the recovered records, timeline and logon-sequence results are
scored against the independently known-correct answers in
evaluation/ground-truth/manifest.json. Reports exact-count match, event-distribution
match, key-event recall/precision, and overall accuracy.

Usage:
  FORENSICBRIDGE_OGRE_IMAGE=sha256:<id> python3 scripts/evaluate-ground-truth.py \
    [--fixtures DIR] [--manifest FILE] [--output FILE]

Requires the DFIR-OGRE worker image and the cached public fixtures
(scripts/fetch-test-fixtures.py). Exits non-zero if any fixture fails its labels.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend'))
from forensicbridge.store import Store
from forensicbridge.evidence import EvidenceStore
from forensicbridge.processing import Processing


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def score_fixture(engine: Processing, store: Store, fixtures_root: Path, spec: dict) -> dict:
    source = fixtures_root / spec['path']
    checks: list[dict] = []

    def check(name: str, passed: bool, detail: str = '') -> None:
        checks.append({'check': name, 'passed': bool(passed), 'detail': detail})

    if not source.is_file():
        return {'name': spec['name'], 'role': spec['role'], 'status': 'missing_fixture',
                'passed': False, 'checks': [{'check': 'fixture_present', 'passed': False, 'detail': str(source)}]}

    observed_hash = digest(source)
    check('source_sha256', observed_hash == spec['sha256'], observed_hash)

    case_id = store.create_case(spec['name'], spec.get('incident', ''), '')['id']
    item = engine.evidence.register_file(case_id, source, source='ground-truth fixture', category=spec['parser'])
    run = engine.process_ogre(case_id, item['id'], 'GT-HOST', spec['parser'])
    check('run_completed', run['status'] == 'completed', run['status'])

    records = engine.records(case_id, run_id=run['id'], limit=500)['records'] if run['status'] == 'completed' else []
    parsed = [r['record'] for r in records]

    # Exact record count against the independently known answer.
    total = run.get('record_count')
    check('total_records', total == spec['expected_total_records'],
          f"expected {spec['expected_total_records']}, got {total}")

    # Event-ID distribution (when labeled).
    if 'expected_event_distribution' in spec:
        observed = Counter(str(rec.get('system', {}).get('event_id')) for rec in parsed)
        expected = {k: v for k, v in spec['expected_event_distribution'].items()}
        check('event_distribution', dict(observed) == expected,
              f"expected {expected}, got {dict(observed)}")

    # Key-event recall: each labeled malicious/significant event must be recovered with
    # the correct record number and field values. Precision here = no key event is
    # recovered with a wrong record number for its event id.
    key_events = spec.get('key_events', [])
    recovered = 0
    for key in key_events:
        hit = None
        for rec, raw in zip(parsed, (r['raw_json'] for r in records)):
            system = rec.get('system', {})
            if system.get('event_id') == key['event_id'] and system.get('event_record_id') == key['event_record_id']:
                if all(text in raw for text in key.get('match_text', [])):
                    hit = True
                break
        if hit:
            recovered += 1
        check(f"key_event:{key['label']}", bool(hit),
              f"event_id={key['event_id']} record={key['event_record_id']}")
    key_recall = recovered / len(key_events) if key_events else None

    # Timeline coverage (when labeled).
    if 'expected_timeline_events' in spec:
        timeline_total = engine.timeline(case_id, limit=500)['events']
        check('timeline_events', len(timeline_total) == spec['expected_timeline_events'],
              f"expected {spec['expected_timeline_events']}, got {len(timeline_total)}")

    # Logon-sequence detection (brute-force rule) against the known answer.
    if 'expected_logon_sequences' in spec:
        sequences = engine.logon_sequences(case_id)['sequences']
        check('logon_sequences', len(sequences) == spec['expected_logon_sequences'],
              f"expected {spec['expected_logon_sequences']}, got {len(sequences)}")

    # Evidence integrity preserved end to end.
    after = engine.evidence.verify(case_id, item['id'])
    check('evidence_hash_unchanged', bool(after['match']), observed_hash)

    passed = all(c['passed'] for c in checks)
    return {'name': spec['name'], 'role': spec['role'], 'status': 'scored', 'passed': passed,
            'record_count': total, 'key_event_recall': key_recall, 'checks': checks}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('--fixtures', type=Path, default=Path.home() / '.cache' / 'forensicbridge-fixtures')
    parser.add_argument('--manifest', type=Path, default=Path(__file__).resolve().parents[1] / 'evaluation' / 'ground-truth' / 'manifest.json')
    parser.add_argument('--output', type=Path, default=Path(__file__).resolve().parents[1] / 'evaluation' / 'ground-truth-results.json')
    args = parser.parse_args()

    image = os.environ.get('FORENSICBRIDGE_OGRE_IMAGE')
    if not image:
        print('Set FORENSICBRIDGE_OGRE_IMAGE to the DFIR-OGRE worker image id.', file=sys.stderr)
        return 2

    manifest = json.loads(args.manifest.read_text(encoding='utf-8'))
    results = []
    with tempfile.TemporaryDirectory(prefix='fb-ground-truth-') as tmp:
        root = Path(tmp)
        store = Store(root / 'db.sqlite3')
        evidence = EvidenceStore(store, root / 'evidence')
        engine = Processing(store, evidence, root, None, image)
        for spec in manifest['fixtures']:
            try:
                results.append(score_fixture(engine, store, args.fixtures, spec))
            except Exception as exc:  # noqa: BLE001 - record and continue scoring the rest
                results.append({'name': spec['name'], 'role': spec.get('role'), 'status': 'error',
                                'passed': False, 'error': f'{type(exc).__name__}: {exc}'})

    scored = [r for r in results if r['status'] == 'scored']
    passed = [r for r in scored if r['passed']]
    total_checks = sum(len(r['checks']) for r in scored)
    passed_checks = sum(sum(c['passed'] for c in r['checks']) for r in scored)
    key_recalls = [r['key_event_recall'] for r in scored if r.get('key_event_recall') is not None]
    summary = {
        'schema': 'forensicbridge.ground-truth-results.v1',
        'checked_at_utc': datetime.now(timezone.utc).isoformat(),
        'worker_image': image,
        'fixtures_scored': len(scored),
        'fixtures_passed': len(passed),
        'check_accuracy': round(passed_checks / total_checks, 4) if total_checks else None,
        'key_event_recall': round(sum(key_recalls) / len(key_recalls), 4) if key_recalls else None,
        'all_passed': len(results) > 0 and all(r['passed'] for r in results),
        'results': results,
        'scope_note': 'A small labeled suite (one attack incident plus baselines), not a large representative corpus. It measures parser/timeline/sequence recovery against known answers; model-interpretation accuracy is evaluated separately.',
    }
    args.output.write_text(json.dumps(summary, indent=2), encoding='utf-8')
    for r in results:
        mark = 'PASS' if r.get('passed') else 'FAIL'
        print(f"[{mark}] {r['name']} ({r.get('status')})"
              + (f" recall={r['key_event_recall']}" if r.get('key_event_recall') is not None else ''))
        for c in r.get('checks', []):
            if not c['passed']:
                print(f"       x {c['check']}: {c['detail']}")
    print(f"\nFixtures passed: {len(passed)}/{len(scored)} | check accuracy: {summary['check_accuracy']} "
          f"| key-event recall: {summary['key_event_recall']}")
    print(f"Results: {args.output}")
    return 0 if summary['all_passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
