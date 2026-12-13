"""Local case and append-only audit primitives.

The hash chain detects edits and interior deletions; it cannot independently
prove that its tail has not been truncated. Anchor checkpoints externally when
that distinction matters. This module does not implement user authentication.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4


SCHEMA = """
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS cases (
 id TEXT PRIMARY KEY, title TEXT NOT NULL, description TEXT NOT NULL,
 objective TEXT NOT NULL, priority TEXT NOT NULL, status TEXT NOT NULL,
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
 seq INTEGER PRIMARY KEY, time TEXT NOT NULL, action TEXT NOT NULL,
 case_id TEXT, details TEXT NOT NULL, previous_hash TEXT NOT NULL, hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_case_seq_idx ON audit(case_id, seq DESC);
CREATE INDEX IF NOT EXISTS audit_action_time_idx ON audit(action, time);
CREATE TABLE IF NOT EXISTS case_assets (
 id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id),
 name TEXT NOT NULL, kind TEXT NOT NULL, details TEXT NOT NULL,
 status TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS case_assets_case_idx ON case_assets(case_id, status, name);
"""
GENESIS = '0' * 64


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def canonical(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'))


def audit_hash(seq: int, time: str, action: str, case_id: str | None, details: str, previous_hash: str) -> str:
    return hashlib.sha256(canonical([seq, time, action, case_id, details, previous_hash]).encode()).hexdigest()


class Store:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.executescript(SCHEMA)

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=30)
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA foreign_keys = ON')
        try:
            with db:
                yield db
        finally:
            db.close()

    @staticmethod
    def _audit(db: sqlite3.Connection, action: str, case_id: str | None, details: dict) -> None:
        last = db.execute('SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1').fetchone()
        seq, prev = (last['seq'] + 1, last['hash']) if last else (1, GENESIS)
        timestamp, payload = now(), canonical(details)
        digest = audit_hash(seq, timestamp, action, case_id, payload, prev)
        db.execute('INSERT INTO audit VALUES (?, ?, ?, ?, ?, ?, ?)', (seq, timestamp, action, case_id, payload, prev, digest))

    def create_case(self, title: str, description: str, objective: str, priority: str = 'medium') -> dict:
        title = title.strip()
        if not title or len(title) > 200 or len(description) > 10000 or len(objective) > 10000:
            raise ValueError('Invalid case fields')
        if priority not in {'low', 'medium', 'high', 'critical'}:
            raise ValueError('Invalid priority')
        case_id, timestamp = str(uuid4()), now()
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('INSERT INTO cases VALUES (?, ?, ?, ?, ?, ?, ?, ?)', (case_id, title, description, objective, priority, 'open', timestamp, timestamp))
            self._audit(db, 'case.created', case_id, {'title': title, 'priority': priority})
        return self.get_case(case_id)

    def update_case(self, case_id: str, *, title: str, description: str, objective: str, priority: str, status: str) -> dict:
        title = title.strip()
        if not title or len(title) > 200 or len(description) > 10000 or len(objective) > 10000:
            raise ValueError('Invalid case fields')
        if priority not in {'low', 'medium', 'high', 'critical'}:
            raise ValueError('Invalid priority')
        if status not in {'open', 'in_analysis', 'on_hold', 'closed', 'archived'}:
            raise ValueError('Invalid status')
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            old = db.execute('SELECT * FROM cases WHERE id = ?', (case_id,)).fetchone()
            if old is None:
                raise KeyError(case_id)
            values = {'title': title, 'description': description, 'objective': objective, 'priority': priority, 'status': status}
            changes = {key: {'before': old[key], 'after': value} for key, value in values.items() if old[key] != value}
            if changes:
                db.execute('UPDATE cases SET title=?, description=?, objective=?, priority=?, status=?, updated_at=? WHERE id=?',
                           (title, description, objective, priority, status, now(), case_id))
                self._audit(db, 'case.updated', case_id, {'changes': changes})
        return self.get_case(case_id)

    def list_audit(self, case_id: str | None = None, *, limit: int | None = None) -> list[dict]:
        if limit is not None and (isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000):
            raise ValueError('Invalid audit limit')
        where = 'WHERE case_id = ?' if case_id is not None else ''
        args = [case_id] if case_id is not None else []
        clause = ' LIMIT ?' if limit is not None else ''
        if limit is not None:
            args.append(limit)
        with self.connect() as db:
            rows = db.execute('SELECT * FROM audit ' + where + ' ORDER BY seq DESC' + clause, args).fetchall()
        return [dict(row) for row in rows]

    def mcp_metrics(self) -> dict:
        """Count only recorded MCP invocations; these are not parser-success metrics."""
        with self.connect() as db:
            totals = dict(db.execute("""
                SELECT COUNT(*) AS total_calls,
                       COALESCE(SUM(json_extract(details,'$.result')='success'),0) AS successes,
                       COALESCE(SUM(json_extract(details,'$.result')='error'),0) AS errors,
                       MAX(time) AS last_invoked_at
                FROM audit WHERE action='mcp.invoked'
            """).fetchone())
            by_tool = [dict(row) for row in db.execute("""
                SELECT json_extract(details,'$.tool') AS tool, COUNT(*) AS calls,
                       COALESCE(SUM(json_extract(details,'$.result')='success'),0) AS successes,
                       COALESCE(SUM(json_extract(details,'$.result')='error'),0) AS errors
                FROM audit WHERE action='mcp.invoked'
                GROUP BY tool ORDER BY calls DESC, tool LIMIT 100
            """)]
            recent_errors = [dict(row) for row in db.execute("""
                SELECT seq, time, case_id, json_extract(details,'$.tool') AS tool,
                       json_extract(details,'$.error_type') AS error_type
                FROM audit WHERE action='mcp.invoked'
                  AND json_extract(details,'$.result')='error'
                ORDER BY seq DESC LIMIT 5
            """)]
        return {**totals, 'by_tool':by_tool, 'recent_errors':recent_errors,
                'scope':'Recorded MCP server invocations in this local data directory only.'}

    def report_metrics(self) -> dict:
        """Count completed report exports recorded in the local audit chain."""
        cutoff = (datetime.now(timezone.utc) - timedelta(days=7)).isoformat()
        with self.connect() as db:
            metrics = dict(db.execute("""
                SELECT COUNT(*) AS total_exports,
                       COALESCE(SUM(CASE WHEN time >= ? THEN 1 ELSE 0 END),0) AS exports_last_7_days,
                       MAX(time) AS last_exported_at
                FROM audit WHERE action='report.exported'
            """, (cutoff,)).fetchone())
        return {**metrics,
                'scope':'Recorded report exports in this local data directory; verify the audit chain separately.'}

    def recent_case_activity(self, limit: int = 5) -> list[dict]:
        """Show substantive events for active cases, excluding system/tool noise."""
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 20:
            raise ValueError('Invalid activity limit')
        actions = ('case.created', 'case.updated', 'evidence.registered', 'evidence.verified',
                   'parser.started', 'parser.finished', 'agent.started', 'agent.finished',
                   'finding.created', 'finding.reviewed', 'report.generated', 'report.reviewed')
        placeholders = ','.join('?' for _ in actions)
        with self.connect() as db:
            rows = db.execute(f'''SELECT audit.seq, audit.time, audit.action, audit.case_id
                FROM audit JOIN cases ON cases.id = audit.case_id
                WHERE cases.status NOT IN ('closed', 'archived') AND audit.action IN ({placeholders})
                ORDER BY audit.seq DESC LIMIT ?''', (*actions, limit)).fetchall()
        return [dict(row) for row in rows]

    def global_search(self, query: str) -> dict:
        """Bounded substring search over cases, evidence, and completed records."""
        if not isinstance(query, str) or not 2 <= len(query.strip()) <= 100 or any(ord(char) < 32 for char in query):
            raise ValueError('Search text must contain 2 to 100 printable characters')
        needle = query.strip()
        with self.connect() as db:
            cases = [dict(row) for row in db.execute('''
                SELECT id, title, status FROM cases
                WHERE instr(lower(id),lower(?))>0 OR instr(lower(title),lower(?))>0
                   OR instr(lower(description),lower(?))>0
                ORDER BY updated_at DESC, id LIMIT 5''', (needle,) * 3)]
            evidence = [dict(row) for row in db.execute('''
                SELECT id, case_id, name, category, source FROM evidence
                WHERE instr(lower(id),lower(?))>0 OR instr(lower(name),lower(?))>0
                   OR instr(lower(category),lower(?))>0 OR instr(lower(source),lower(?))>0
                   OR instr(lower(host),lower(?))>0
                ORDER BY registered_at DESC, id LIMIT 5''', (needle,) * 5)]
            artifacts = [dict(row) for row in db.execute('''
                SELECT a.id, a.case_id, a.evidence_id, a.run_id, a.data_type,
                       a.output_file, a.line, e.name AS evidence_name
                FROM artifact_records a JOIN processing_runs p ON p.id=a.run_id
                JOIN evidence e ON e.id=a.evidence_id
                WHERE p.status='completed' AND
                    (instr(lower(a.id),lower(?))>0 OR instr(lower(a.data_type),lower(?))>0
                     OR instr(lower(a.raw_json),lower(?))>0)
                ORDER BY p.created_at DESC, a.line DESC, a.id LIMIT 5''', (needle,) * 3)]
        return {'query':needle, 'cases':cases, 'evidence':evidence, 'artifacts':artifacts,
                'scope':'Up to five matches per category in this local data directory; ASCII case-insensitive substring matching.'}

    def search_audit(self, *, case_id: str = '', system_only: bool = False, action: str = '', query: str = '',
                     before_sequence: int | None = None, limit: int = 100) -> dict:
        """Search the audit chain without logging searches into the chain itself."""
        if (not isinstance(case_id, str) or len(case_id) > 64 or not isinstance(action, str) or len(action) > 100
                or not isinstance(query, str) or len(query) > 256 or not isinstance(system_only, bool)
                or (case_id and system_only) or isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 200
                or (before_sequence is not None and (isinstance(before_sequence, bool) or not isinstance(before_sequence, int)
                    or not 1 <= before_sequence <= 9223372036854775807))):
            raise ValueError('Invalid audit search parameters')
        filters, args = [], []
        if case_id:
            filters.append('case_id=?')
            args.append(case_id)
        if system_only:
            filters.append('case_id IS NULL')
        if action:
            filters.append('instr(lower(action),lower(?))>0')
            args.append(action)
        if query:
            filters.append("(instr(lower(action),lower(?))>0 OR instr(lower(details),lower(?))>0 OR instr(lower(COALESCE(case_id,'')),lower(?))>0 OR instr(lower(time),lower(?))>0 OR instr(CAST(seq AS TEXT),?)>0)")
            args.extend([query]*5)
        if before_sequence is not None:
            filters.append('seq<?')
            args.append(before_sequence)
        where = 'WHERE ' + ' AND '.join(filters) if filters else ''
        with self.connect() as db:
            rows = db.execute('SELECT * FROM audit ' + where + ' ORDER BY seq DESC LIMIT ?', (*args,limit+1)).fetchall()
        entries = [dict(row) for row in rows[:limit]]
        return {'entries':entries, 'limit':limit,
                'next_before':entries[-1]['seq'] if len(rows)>limit and entries else None}

    def get_case(self, case_id: str) -> dict:
        with self.connect() as db:
            row = db.execute('SELECT * FROM cases WHERE id = ?', (case_id,)).fetchone()
        if row is None:
            raise KeyError(case_id)
        return dict(row)

    def list_cases(self) -> list[dict]:
        with self.connect() as db:
            return [dict(row) for row in db.execute('SELECT * FROM cases ORDER BY created_at DESC')]

    def case_assets(self, case_id: str) -> list[dict]:
        self.get_case(case_id)
        with self.connect() as db:
            return [dict(row) for row in db.execute(
                'SELECT * FROM case_assets WHERE case_id=? ORDER BY status, name, id', (case_id,))]

    def add_case_asset(self, case_id: str, name: str, kind: str, details: str) -> dict:
        name = name.strip()
        if (not name or len(name) > 200 or kind not in {'host', 'device'}
                or len(details) > 2000 or any(ord(char) < 32 for char in name)):
            raise ValueError('Invalid host or device details')
        asset = {'id':str(uuid4()), 'case_id':case_id, 'name':name, 'kind':kind,
                 'details':details, 'status':'active', 'created_at':now()}
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('SELECT 1 FROM cases WHERE id=?', (case_id,)).fetchone() is None:
                raise KeyError(case_id)
            db.execute('''INSERT INTO case_assets(id,case_id,name,kind,details,status,created_at)
                VALUES(:id,:case_id,:name,:kind,:details,:status,:created_at)''', asset)
            self._audit(db, 'case.asset_added', case_id, {'asset_id':asset['id'], 'name':name, 'kind':kind})
        return asset

    def set_case_asset_status(self, case_id: str, asset_id: str, status: str) -> dict:
        if status not in {'active', 'archived'}:
            raise ValueError('Invalid asset status')
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT * FROM case_assets WHERE case_id=? AND id=?', (case_id,asset_id)).fetchone()
            if row is None:
                raise KeyError(asset_id)
            if row['status'] != status:
                db.execute('UPDATE case_assets SET status=? WHERE case_id=? AND id=?', (status,case_id,asset_id))
                self._audit(db, 'case.asset_status_updated', case_id,
                            {'asset_id':asset_id, 'before':row['status'], 'after':status})
            result = dict(row)
            result['status'] = status
            return result

    def verify_audit(self, checkpoint: dict | None = None) -> dict:
        if checkpoint is not None:
            if not isinstance(checkpoint, dict):
                raise ValueError('Invalid audit checkpoint')
            seq, head = checkpoint.get('sequence'), checkpoint.get('head_hash')
            if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0 or not isinstance(head, str) or len(head) != 64 or any(ch not in '0123456789abcdef' for ch in head):
                raise ValueError('Invalid audit checkpoint')
        previous, expected = GENESIS, 1
        checkpoint_match = checkpoint is None or (checkpoint['sequence'] == 0 and checkpoint['head_hash'] == GENESIS)
        with self.connect() as db:
            # Keep one SQLite read snapshot while streaming instead of materializing
            # the complete history in Python memory.
            for row in db.execute('SELECT * FROM audit ORDER BY seq'):
                digest = audit_hash(row['seq'], row['time'], row['action'], row['case_id'], row['details'], row['previous_hash'])
                if row['seq'] != expected or row['previous_hash'] != previous or row['hash'] != digest:
                    return {'valid': False, 'first_invalid_sequence': row['seq'], 'entries_checked': expected - 1}
                if checkpoint is not None and row['seq'] == checkpoint['sequence']:
                    checkpoint_match = digest == checkpoint['head_hash']
                previous, expected = digest, expected + 1
        checked = expected - 1
        if checkpoint is not None and not checkpoint_match:
            return {'valid': False, 'entries_checked': checked, 'checkpoint_match': False, 'reason': 'Checkpoint does not match this audit history or the history was truncated.'}
        return {'valid': True, 'entries_checked': checked, 'head_hash': previous, 'checkpoint_match': checkpoint_match if checkpoint is not None else None,
                'limitation': 'An independently protected checkpoint detects changes only through its recorded sequence; later truncation remains undetectable.'}

    def audit_checkpoint(self) -> dict:
        result = self.verify_audit()
        if not result['valid']:
            raise ValueError('Cannot create a checkpoint from an invalid audit chain')
        return {'schema': 'forensicbridge.audit-checkpoint.v1', 'sequence': result['entries_checked'], 'head_hash': result['head_hash'], 'created_at': now()}

