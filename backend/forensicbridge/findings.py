"""Human-authored findings with case-scoped evidence references."""
from __future__ import annotations

import json
from uuid import uuid4

from .store import Store, canonical, now

KINDS = {'observed', 'derived', 'ai_interpretation', 'hypothesis', 'missing_evidence'}
REVIEWS = {'pending', 'accepted', 'rejected'}


class Findings:
    def __init__(self, store: Store):
        self.store = store
        with store.connect() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS findings (
                  id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id),
                  title TEXT NOT NULL, narrative TEXT NOT NULL, kind TEXT NOT NULL,
                  review TEXT NOT NULL, created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS finding_evidence (
                  finding_id TEXT NOT NULL REFERENCES findings(id),
                  evidence_id TEXT NOT NULL REFERENCES evidence(id),
                  PRIMARY KEY(finding_id, evidence_id)
                );
                CREATE TABLE IF NOT EXISTS finding_record_refs (
                  finding_id TEXT NOT NULL REFERENCES findings(id),
                  record_id TEXT NOT NULL REFERENCES artifact_records(id),
                  role TEXT NOT NULL, note TEXT NOT NULL,
                  PRIMARY KEY(finding_id, record_id)
                );
                CREATE TABLE IF NOT EXISTS case_notes (
                  id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id),
                  text TEXT NOT NULL, created_at TEXT NOT NULL
                );
            ''')

    def add(self, case_id: str, title: str, narrative: str, kind: str, evidence_ids: list[str], record_references: list[dict] | None = None) -> dict:
        title, narrative = title.strip(), narrative.strip()
        if not title or len(title) > 200 or not narrative or len(narrative) > 20000 or kind not in KINDS:
            raise ValueError('Invalid finding')
        if len(evidence_ids) > 100 or len(evidence_ids) != len(set(evidence_ids)):
            raise ValueError('Invalid evidence references')
        refs = record_references or []
        if not isinstance(refs, list) or len(refs) > 100:
            raise ValueError('Invalid record references')
        for ref in refs:
            if not isinstance(ref, dict) or set(ref) != {'record_id', 'role', 'note'} or not isinstance(ref['record_id'], str) or ref['role'] not in {'supporting', 'contradictory'} or not isinstance(ref['note'], str) or len(ref['note']) > 2000:
                raise ValueError('Invalid record reference')
        if len({ref['record_id'] for ref in refs}) != len(refs):
            raise ValueError('Duplicate record references')
        if kind in {'observed', 'derived', 'ai_interpretation'} and not evidence_ids and not any(ref['role'] == 'supporting' for ref in refs):
            raise ValueError('This finding requires evidence or a supporting record reference')
        finding_id = str(uuid4())
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('SELECT 1 FROM cases WHERE id=?', (case_id,)).fetchone() is None:
                raise KeyError(case_id)
            for eid in evidence_ids:
                if db.execute('SELECT 1 FROM evidence WHERE id=? AND case_id=?', (eid, case_id)).fetchone() is None:
                    raise ValueError('Evidence does not belong to case')
            all_evidence = set(evidence_ids)
            if refs and not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='artifact_records'").fetchone():
                raise ValueError('Parsed records are unavailable')
            for ref in refs:
                record = db.execute("SELECT a.evidence_id FROM artifact_records a JOIN processing_runs p ON p.id=a.run_id WHERE a.id=? AND a.case_id=? AND p.status='completed'", (ref['record_id'], case_id)).fetchone()
                if record is None:
                    raise ValueError('Record is unavailable or does not belong to case')
                all_evidence.add(record['evidence_id'])
            db.execute('INSERT INTO findings VALUES (?, ?, ?, ?, ?, ?, ?)', (finding_id, case_id, title, narrative, kind, 'pending', now()))
            db.executemany('INSERT INTO finding_evidence VALUES (?, ?)', [(finding_id, eid) for eid in sorted(all_evidence)])
            if refs:
                db.executemany('INSERT INTO finding_record_refs VALUES (?, ?, ?, ?)', [(finding_id, ref['record_id'], ref['role'], ref['note']) for ref in refs])
            self.store._audit(db, 'finding.created', case_id, {'finding_id': finding_id, 'kind': kind, 'evidence_ids': sorted(all_evidence), 'record_references':refs})
        return next(f for f in self.list(case_id) if f['id'] == finding_id)

    def list(self, case_id: str) -> list[dict]:
        self.store.get_case(case_id)
        with self.store.connect() as db:
            findings = [dict(row) for row in db.execute('SELECT * FROM findings WHERE case_id=? ORDER BY created_at DESC', (case_id,))]
            for finding in findings:
                finding['evidence_ids'] = [r['evidence_id'] for r in db.execute('SELECT evidence_id FROM finding_evidence WHERE finding_id=? ORDER BY evidence_id', (finding['id'],))]
                has_records = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='artifact_records'").fetchone()
                finding['record_references'] = [dict(r) for r in db.execute('''SELECT f.record_id,f.role,f.note,a.evidence_id,a.run_id,a.data_type,a.output_file,a.line
                    FROM finding_record_refs f JOIN artifact_records a ON a.id=f.record_id
                    WHERE f.finding_id=? ORDER BY f.role,f.record_id''', (finding['id'],))] if has_records else []
        return findings

    def review(self, case_id: str, finding_id: str, review: str) -> None:
        if review not in REVIEWS:
            raise ValueError('Invalid review state')
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT review FROM findings WHERE id=? AND case_id=?', (finding_id, case_id)).fetchone()
            if row is None:
                raise KeyError(finding_id)
            db.execute('UPDATE findings SET review=? WHERE id=?', (review, finding_id))
            self.store._audit(db, 'finding.reviewed', case_id, {'finding_id': finding_id, 'before': row['review'], 'after': review})

    def add_note(self, case_id: str, text: str) -> dict:
        text = text.strip()
        if not text or len(text) > 20000:
            raise ValueError('Invalid note')
        note = {'id': str(uuid4()), 'case_id': case_id, 'text': text, 'created_at': now()}
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('SELECT 1 FROM cases WHERE id=?', (case_id,)).fetchone() is None:
                raise KeyError(case_id)
            db.execute('INSERT INTO case_notes VALUES (:id, :case_id, :text, :created_at)', note)
            self.store._audit(db, 'note.created', case_id, {'note_id': note['id']})
        return note

    def notes(self, case_id: str) -> list[dict]:
        self.store.get_case(case_id)
        with self.store.connect() as db:
            return [dict(row) for row in db.execute('SELECT * FROM case_notes WHERE case_id=? ORDER BY created_at', (case_id,))]
