#!/usr/bin/env python3
"""Create a disposable two-artifact folder-processing fixture for the browser check."""
import argparse
import json
from pathlib import Path

from forensicbridge.evidence import EvidenceStore
from forensicbridge.processing import Processing
from forensicbridge.store import Store


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path, help='Empty disposable data directory')
    parser.add_argument('--windows-dir', type=Path, required=True, help='Pinned upstream Windows plugin checkout')
    parser.add_argument('--image', required=True, help='Local immutable folder-capable worker image ID')
    args = parser.parse_args()
    args.root.mkdir(parents=True, exist_ok=True)
    if any(args.root.iterdir()):
        raise SystemExit('Fixture directory must be empty')
    db = Store(args.root / 'forensicbridge.sqlite3')
    evidence = EvidenceStore(db, args.root / 'evidence')
    case = db.create_case('Folder run filter fixture','','')['id']
    fixture = args.windows_dir / 'tests/data'
    files = ['evtx/kernel_pnp.evtx','prefetch/W10-22H2/CMD.EXE-6D6290C5.pf']
    items = [evidence.register_file(case,fixture / path,source='upstream fixture',category='test') for path in files]
    engine = Processing(db,evidence,args.root,None,args.image)
    result = engine.process_folder(case,'fixture-host',[{'evidence_id':item['id'],'parser':kind} for item,kind in zip(items,['evtx','prefetch'])])
    if [run['record_count'] for run in result['runs']] != [123,5]:
        raise RuntimeError('Fixture record counts differ from the expected upstream fixture')
    (args.root / 'fixture.json').write_text(json.dumps({'case':case,'collection':result['collection_id'],'items':items}),encoding='utf-8')


if __name__ == '__main__':
    main()
