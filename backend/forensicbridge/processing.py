"""Case-scoped processing with allowlisted restricted DFIR-OGRE workers."""
from __future__ import annotations

import hashlib
import csv
import importlib.util
import io
import json
import os
import re
import signal
import stat
import subprocess
import shutil
import sys
import tempfile
from pathlib import Path
from contextlib import contextmanager
from uuid import UUID, uuid4

from .evidence import EvidenceStore
from .process_owner import process_identity, owner_is_gone
from .integrity import hash_regular_file
from .sequences import MAX_SCAN, MIN_FAILURES, RULE, WINDOW_SECONDS, find_logon_sequences
from .store import Store, canonical, now
from .worker_output import receive_worker_output
from .worker_slots import worker_slot, WorkerCapacityError
from .timeline import normalize_timestamp, project
from .correlation import extract_entities

MAX_OUTPUT_BYTES = 512 * 1024 * 1024
MAX_RECORDS = 500_000
MAX_LINE_BYTES = 2 * 1024 * 1024
OGRE_PARSERS = {'srum', 'evtx', 'prefetch', 'firefox_history', 'registry_search', 'ntfs_info'}
GiB = 1024 * 1024 * 1024
# In-process (bounded subprocess) parsers for evidence formats DFIR-OGRE does not
# handle. Each worker runs with resource limits and a minimal environment; this is
# process isolation, not an OS security sandbox.
LOCAL_PARSERS = {
    'pcap': {'worker': 'pcap_worker.py', 'prefix': 'cap', 'manifest': 'Pcap',
             'max_bytes': GiB, 'timeout': 180, 'label': 'Network capture (pcap/pcapng)'},
    'disk_image': {'worker': 'diskimage_worker.py', 'prefix': 'disk', 'manifest': 'DiskImage',
                   'max_bytes': 64 * GiB, 'timeout': 120, 'label': 'Raw disk image (MBR/GPT)'},
    'lnk': {'worker': 'lnk_worker.py', 'prefix': 'lnk', 'manifest': 'Lnk',
            'max_bytes': 16 * 1024 * 1024, 'timeout': 60, 'label': 'Windows shortcut (LNK)'},
    'memory': {'worker': 'memory_worker.py', 'prefix': 'mem', 'manifest': 'Memory',
               'max_bytes': 64 * GiB, 'timeout': 120, 'label': 'Memory image (triage)'},
}
WORKER_DIR = Path(__file__).with_name('sandbox')
MAX_WORKER_RECORD_PREFIXES = ('srum', 'ogre', 'cap', 'disk', 'lnk', 'mem')
LNK_GUID = b'\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46'
TIMELINE_WHERE = '''FROM timeline_events t JOIN processing_runs p ON p.id=t.run_id JOIN artifact_records a ON a.id=t.record_id
    WHERE t.case_id=? AND p.status='completed'
    AND (?='' OR t.timestamp_utc>=?) AND (?='' OR t.timestamp_utc<=?) AND (?='' OR t.host=?)
    AND (?='' OR t.data_type=?) AND (?='' OR instr(lower(t.description),lower(?))>0)'''
ACTIVITY_MAX_BUCKETS = 32
ACTIVITY_WIDTHS = (1, 5, 15, 60, 300, 900, 3600, 14400, 86400, 604800, 2592000, 31536000)


class Processing:
    def __init__(self, store: Store, evidence: EvidenceStore, root: Path, image: str | None, ogre_image: str | None = None):
        self.store, self.evidence, self.root, self.image, self.ogre_image = store, evidence, root.resolve(), image, ogre_image
        for configured in (image, ogre_image):
            if configured and not re.fullmatch(r'sha256:[0-9a-f]{64}', configured):
                raise ValueError('Parser image must be configured by immutable local image ID')
        with store.connect() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS processing_runs (
                  id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id),
                  evidence_id TEXT NOT NULL REFERENCES evidence(id), parser TEXT NOT NULL,
                  status TEXT NOT NULL, created_at TEXT NOT NULL, finished_at TEXT,
                  record_count INTEGER, error TEXT
                );
                CREATE INDEX IF NOT EXISTS processing_case_evidence_idx
                  ON processing_runs(case_id, evidence_id, created_at DESC, id DESC);
                CREATE TABLE IF NOT EXISTS processing_owners (
                  run_id TEXT PRIMARY KEY REFERENCES processing_runs(id),
                  identity TEXT, container TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS processing_run_context (
                  run_id TEXT PRIMARY KEY REFERENCES processing_runs(id), context TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS artifact_records (
                  id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id),
                  evidence_id TEXT NOT NULL REFERENCES evidence(id), run_id TEXT NOT NULL REFERENCES processing_runs(id),
                  data_type TEXT NOT NULL, output_file TEXT NOT NULL, line INTEGER NOT NULL,
                  raw_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS artifact_case_run_idx ON artifact_records(case_id, run_id);
                CREATE TABLE IF NOT EXISTS artifact_annotations (
                  id INTEGER PRIMARY KEY, record_id TEXT NOT NULL REFERENCES artifact_records(id),
                  note TEXT NOT NULL, tags TEXT NOT NULL, created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS artifact_annotation_record_idx ON artifact_annotations(record_id, id);
                CREATE TABLE IF NOT EXISTS processing_outputs (
                  case_id TEXT NOT NULL REFERENCES cases(id), evidence_id TEXT NOT NULL REFERENCES evidence(id),
                  run_id TEXT NOT NULL REFERENCES processing_runs(id), output_file TEXT NOT NULL,
                  sha256 TEXT NOT NULL, size INTEGER NOT NULL, record_count INTEGER NOT NULL,
                  PRIMARY KEY(run_id,output_file)
                );

                CREATE TABLE IF NOT EXISTS timeline_events (
                  id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id),
                  evidence_id TEXT NOT NULL REFERENCES evidence(id), run_id TEXT NOT NULL REFERENCES processing_runs(id),
                  record_id TEXT NOT NULL REFERENCES artifact_records(id), data_type TEXT NOT NULL,
                  timestamp_utc TEXT NOT NULL, timestamp_original TEXT NOT NULL, timestamp_field TEXT NOT NULL,
                  meaning TEXT NOT NULL, description TEXT NOT NULL, host TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS timeline_case_time_idx ON timeline_events(case_id, timestamp_utc);
                CREATE INDEX IF NOT EXISTS timeline_record_time_idx ON timeline_events(record_id, timestamp_utc);
                CREATE TABLE IF NOT EXISTS artifact_entities (
                  case_id TEXT NOT NULL REFERENCES cases(id), evidence_id TEXT NOT NULL REFERENCES evidence(id),
                  run_id TEXT NOT NULL REFERENCES processing_runs(id), record_id TEXT NOT NULL REFERENCES artifact_records(id),
                  data_type TEXT NOT NULL, kind TEXT NOT NULL, normalized TEXT NOT NULL,
                  value TEXT NOT NULL, source_field TEXT NOT NULL, derivation TEXT NOT NULL,
                  PRIMARY KEY(record_id, kind, normalized, source_field)
                );
                CREATE INDEX IF NOT EXISTS entity_case_value_idx ON artifact_entities(case_id, kind, normalized);
            ''')

    def recover_interrupted(self) -> int:
        """Mark only confirmed-dead local owners interrupted; never replay work.

        Runs from old versions or inaccessible/different PID namespaces remain
        untouched. The container cleanup is best-effort and independently
        audited; interruption does not prove the worker was stopped.
        """
        current = process_identity(os.getpid())
        with self.store.connect() as db:
            candidates = [dict(row) for row in db.execute("""SELECT p.id,p.case_id,o.identity,o.container
                FROM processing_runs p JOIN processing_owners o ON o.run_id=p.id
                WHERE p.status='running' AND o.identity IS NOT NULL""")]
        recovered = 0
        containers = {}
        for candidate in candidates:
            try:
                owner = json.loads(candidate['identity'])
                if not isinstance(owner, dict) or not owner_is_gone(owner, current):
                    continue
            except (ValueError, TypeError):
                continue
            with self.store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                updated = db.execute("""UPDATE processing_runs SET status='interrupted',finished_at=?,
                    error='Owner process exited; processing outcome may be unknown'
                    WHERE id=? AND case_id=? AND status='running'""", (now(),candidate['id'],candidate['case_id'])).rowcount
                if updated:
                    self.store._audit(db, 'parser.interrupted', candidate['case_id'],
                                      {'run_id':candidate['id'], 'reason':'owner_process_exited'})
                    recovered += 1
                    if re.fullmatch(r'fb-(?:ogre|folder)-[0-9a-f]{32}', candidate['container']):
                        containers.setdefault(candidate['container'], candidate['case_id'])
        for container, case_id in containers.items():
            try:
                result = subprocess.run(['docker','rm','--force',container], stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10, check=False)
                removed = result.returncode == 0
            except (OSError, subprocess.TimeoutExpired):
                removed = False
            with self.store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                self.store._audit(db, 'parser.cleanup_attempted', case_id,
                                  {'container':container,'removed':removed,'note':'A failed cleanup does not establish whether the container exists or is running.'})
        return recovered

    def list_runs(self, case_id: str) -> list[dict]:
        self.store.get_case(case_id)
        with self.store.connect() as db:
            rows = db.execute('SELECT p.*, c.context FROM processing_runs p LEFT JOIN processing_run_context c ON c.run_id=p.id WHERE p.case_id=? ORDER BY p.created_at DESC', (case_id,))
            return [{**dict(row), 'context':json.loads(row['context']) if row['context'] else None} for row in rows]

    def evidence_runs(self, case_id: str, evidence_id: str) -> dict:
        """List the most recent parser runs for one evidence item."""
        with self.store.connect() as db:
            if db.execute('SELECT 1 FROM evidence WHERE id=? AND case_id=?', (evidence_id, case_id)).fetchone() is None:
                raise KeyError(evidence_id)
            rows = db.execute('''SELECT p.id,p.case_id,p.evidence_id,p.parser,p.status,p.created_at,p.finished_at,p.record_count,p.error,c.context
                FROM processing_runs p LEFT JOIN processing_run_context c ON c.run_id=p.id
                WHERE p.case_id=? AND p.evidence_id=?
                ORDER BY p.created_at DESC,p.id DESC LIMIT 101''', (case_id, evidence_id)).fetchall()
        return {'runs':[{**dict(row), 'context':json.loads(row['context']) if row['context'] else None} for row in rows[:100]], 'truncated':len(rows)>100}

    def artifact_summary(self, case_id: str) -> dict:
        """Count indexed records in completed runs, grouped by exact data type."""
        self.store.get_case(case_id)
        with self.store.connect() as db:
            db.execute('BEGIN')
            rows = db.execute('''SELECT a.data_type,COUNT(*) AS count FROM artifact_records a
                JOIN processing_runs p ON p.id=a.run_id
                WHERE a.case_id=? AND p.case_id=? AND p.status='completed'
                GROUP BY a.data_type ORDER BY count DESC,a.data_type LIMIT 8''', (case_id,case_id)).fetchall()
            total = db.execute('''SELECT COUNT(*) FROM artifact_records a
                JOIN processing_runs p ON p.id=a.run_id
                WHERE a.case_id=? AND p.case_id=? AND p.status='completed' ''', (case_id,case_id)).fetchone()[0]
        categories = [dict(row) for row in rows]
        return {'total':total, 'categories':categories, 'other_count':total-sum(row['count'] for row in categories)}

    def records(self, case_id: str, *, query: str = '', data_type: str = '', run_id: str = '',
                host: str = '', start: str = '', end: str = '', limit: int = 100, offset: int = 0,
                event_record_number: int | None = None, event_id: int | None = None) -> dict:
        self.store.get_case(case_id)
        if len(query) > 256 or len(data_type) > 128 or len(run_id) > 64 or not 1 <= limit <= 500 or not 0 <= offset <= 1_000_000:
            raise ValueError('Invalid record search parameters')
        if len(host) > 256:
            raise ValueError('Invalid record host filter')
        if any(value is not None and (type(value) is not int or not 0 <= value <= 9223372036854775807) for value in (event_record_number, event_id)):
            raise ValueError('Event identifiers must be nonnegative integers within the SQLite integer range')
        if (event_record_number is not None or event_id is not None) and data_type not in ('', 'windows_events'):
            raise ValueError('Event identifier filters require the windows_events data type')
        start_utc, end_utc = self._time_bounds(start, end)
        filters = ["a.case_id=?", "p.status='completed'"]
        params = [case_id]
        for value, path in ((event_record_number, '$.system.event_record_id'), (event_id, '$.system.event_id')):
            if value is not None:
                filters.append("a.data_type='windows_events' AND json_type(a.raw_json, ?)='integer' AND json_extract(a.raw_json, ?)=?")
                params.extend((path, path, value))
        if data_type:
            filters.append('a.data_type=?')
            params.append(data_type)
        if run_id:
            filters.append('a.run_id=?')
            params.append(run_id)
        if query:
            filters.append('instr(lower(a.raw_json), lower(?))>0')
            params.append(query)
        if host:
            filters.append("EXISTS (SELECT 1 FROM artifact_entities e WHERE e.record_id=a.id AND e.kind='host' AND e.normalized=?)")
            params.append(host.casefold())
        if start_utc or end_utc:
            timestamp_filter = ['t.record_id=a.id']
            if start_utc:
                timestamp_filter.append('t.timestamp_utc>=?')
                params.append(start_utc)
            if end_utc:
                timestamp_filter.append('t.timestamp_utc<=?')
                params.append(end_utc)
            filters.append('EXISTS (SELECT 1 FROM timeline_events t WHERE ' + ' AND '.join(timestamp_filter) + ')')
        result, total_bytes, truncated, has_more = [], 0, False, False
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            rows = db.execute('''SELECT a.* FROM artifact_records a JOIN processing_runs p ON p.id=a.run_id
                WHERE ''' + ' AND '.join(filters) + ' ORDER BY a.run_id, a.output_file, a.line, a.id LIMIT ? OFFSET ?',
                (*params, limit + 1, offset))
            for row in rows:
                if len(result) == limit:
                    has_more = True
                    break
                size = len(row['raw_json'].encode('utf-8'))
                value = dict(row)
                if size > 1024 * 1024:
                    # Keep a navigable reference without sending large content in a list.
                    value['raw_json'] = None
                    value['record'] = None
                    value['content_omitted'] = True
                elif total_bytes + size > 1024 * 1024:
                    truncated, has_more = True, True
                    break
                else:
                    value['record'] = json.loads(value['raw_json'])
                    value['content_omitted'] = False
                    total_bytes += size
                result.append(value)
            proposed = offset + len(result)
            capped = has_more and proposed > 1_000_000
            next_offset = proposed if has_more and not capped else None
            self.store._audit(db, 'artifact.records_searched', case_id, {
                'record_ids':[row['id'] for row in result],
                'evidence_ids':sorted({row['evidence_id'] for row in result}),
                'count':len(result), 'offset':offset, 'limit':limit,
                'query_supplied':bool(query), 'truncated':truncated,
                'event_record_number':event_record_number, 'event_id':event_id,
                'content_omitted':sum(row['content_omitted'] for row in result),
                'next_offset':next_offset, 'offset_limit_reached':capped,
            })
        return {'records':result, 'limit':limit, 'offset':offset, 'truncated':truncated,
                'next_offset':next_offset, 'offset_limit_reached':capped}

    @staticmethod
    def _require_completed_record(db, case_id: str, record_id: str):
        row = db.execute("""SELECT a.* FROM artifact_records a JOIN processing_runs p ON p.id=a.run_id
            WHERE a.case_id=? AND a.id=? AND p.status='completed'""", (case_id, record_id)).fetchone()
        if row is None:
            raise KeyError(record_id)
        return row

    def annotations(self, case_id: str, record_id: str) -> list[dict]:
        with self.store.connect() as db:
            self._require_completed_record(db, case_id, record_id)
            rows = db.execute('SELECT id,note,tags,created_at FROM artifact_annotations WHERE record_id=? ORDER BY id DESC', (record_id,))
            return [{**dict(row), 'tags': json.loads(row['tags'])} for row in rows]

    def annotate(self, case_id: str, record_id: str, note: str, tags: list[str]) -> dict:
        note = note.strip()
        cleaned = list(dict.fromkeys(tag.strip() for tag in tags if tag.strip()))
        if len(note) > 2000 or len(tags) > 10 or any(len(tag) > 40 or any(ord(c) < 32 for c in tag) for tag in cleaned):
            raise ValueError('Use up to 2,000 note characters and 10 tags of up to 40 characters each')
        if not note and not cleaned:
            raise ValueError('Enter a note or at least one tag')
        created_at = now()
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            record = self._require_completed_record(db, case_id, record_id)
            count = db.execute('SELECT COUNT(*) FROM artifact_annotations WHERE record_id=?', (record_id,)).fetchone()[0]
            if count >= 100:
                raise ValueError('This record has reached the 100-annotation limit')
            cursor = db.execute('INSERT INTO artifact_annotations(record_id,note,tags,created_at) VALUES (?,?,?,?)',
                                (record_id, note, canonical(cleaned), created_at))
            annotation_id = cursor.lastrowid
            self.store._audit(db, 'artifact.annotated', case_id, {
                'record_id': record_id, 'evidence_id': record['evidence_id'], 'annotation_id': annotation_id,
            })
        return {'id': annotation_id, 'note': note, 'tags': cleaned, 'created_at': created_at}

    def outputs(self, case_id: str, run_id: str) -> list[dict]:
        with self.store.connect() as db:
            run = db.execute("SELECT status FROM processing_runs WHERE id=? AND case_id=?", (run_id, case_id)).fetchone()
            if run is None:
                raise KeyError(run_id)
            if run['status'] != 'completed':
                raise ValueError('Outputs are available only for completed runs')
            return [dict(row) for row in db.execute('SELECT * FROM processing_outputs WHERE case_id=? AND run_id=? ORDER BY output_file', (case_id,run_id))]

    def verify_output(self, case_id: str, run_id: str, output_file: str) -> dict:
        if not re.fullmatch(r'(?:srum|ogre|cap|disk|lnk|mem)\.[a-z0-9_]+\.jsonl', output_file):
            raise ValueError('Invalid output filename')
        try:
            case_component, run_component = str(UUID(case_id)), str(UUID(run_id))
        except ValueError as exc:
            raise ValueError('Invalid case or run ID') from exc
        with self.store.connect() as db:
            expected = db.execute("SELECT o.* FROM processing_outputs o JOIN processing_runs r ON r.id=o.run_id WHERE o.case_id=? AND o.run_id=? AND o.output_file=? AND r.status='completed'", (case_id,run_id,output_file)).fetchone()
        if expected is None:
            raise KeyError(output_file)
        try:
            actual = hash_regular_file(self.root / 'derived' / case_component / run_component / output_file)
        except (OSError, RuntimeError, ValueError) as exc:
            with self.store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                self.store._audit(db,'artifact.output_verification_error',case_id,{'run_id':run_id,'output_file':output_file,'error_type':type(exc).__name__})
            raise
        matched = actual.sha256 == expected['sha256'] and actual.size == expected['size']
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            self.store._audit(db,'artifact.output_verified',case_id,{'run_id':run_id,'output_file':output_file,'expected_sha256':expected['sha256'],'actual_sha256':actual.sha256,'match':matched})
        return {'run_id':run_id,'output_file':output_file,'expected_sha256':expected['sha256'],'actual_sha256':actual.sha256,'match':matched,
                'note':'This checks the derived file against its indexing-time hash; a trusted audit checkpoint is needed to detect rewriting the stored commitment.'}

    def record(self, case_id: str, record_id: str) -> dict:
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            row = self._require_completed_record(db, case_id, record_id)
            self.store._audit(db, 'artifact.accessed', case_id, {'record_id': record_id, 'evidence_id': row['evidence_id'], 'run_id': row['run_id']})
        result = dict(row)
        result['record'] = json.loads(result['raw_json'])
        return result

    def export_records(self, case_id: str, record_ids: list[str], format: str) -> str:
        """Export explicit completed records, preserving their exact parser JSON text."""
        from .reports import csv_safe
        if format not in {'json', 'csv'} or not isinstance(record_ids, list) or not 1 <= len(record_ids) <= 100:
            raise ValueError('Select 1 to 100 records and a supported export format')
        if any(not isinstance(item, str) or len(item) > 64 or not item for item in record_ids) or len(set(record_ids)) != len(record_ids):
            raise ValueError('Record identifiers must be distinct and valid')
        self.store.get_case(case_id)
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            placeholders = ','.join('?' for _ in record_ids)
            rows = db.execute(f"""SELECT a.id,a.case_id,a.evidence_id,a.run_id,a.data_type,a.output_file,a.line,a.raw_json
                FROM artifact_records a JOIN processing_runs p ON p.id=a.run_id
                WHERE a.case_id=? AND p.status='completed' AND a.id IN ({placeholders})""", (case_id, *record_ids)).fetchall()
            by_id = {row['id']: dict(row) for row in rows}
            if len(by_id) != len(record_ids):
                raise KeyError('A selected record is unavailable in this case')
            records = [by_id[item] for item in record_ids]
            if sum(len(item['raw_json'].encode('utf-8')) for item in records) > 8 * 1024 * 1024:
                raise ValueError('Selected records exceed the export size limit')
            self.store._audit(db, 'artifact.records_exported', case_id, {'record_ids':record_ids, 'format':format, 'count':len(records)})
        if format == 'json':
            return json.dumps({'schema':'forensicbridge.artifact-export.v1', 'case_id':case_id, 'records':records}, ensure_ascii=False, indent=2)
        output = io.StringIO(newline='')
        fields = ['id', 'case_id', 'evidence_id', 'run_id', 'data_type', 'output_file', 'line', 'raw_json']
        writer = csv.DictWriter(output, fieldnames=fields, lineterminator='\r\n')
        writer.writeheader()
        for row in records:
            writer.writerow({key:csv_safe(row[key]) for key in fields})
        return output.getvalue()

    @staticmethod
    def _time_bounds(start: str, end: str) -> tuple[str, str]:
        start_utc, end_utc = normalize_timestamp(start) if start else '', normalize_timestamp(end) if end else ''
        if start_utc is None or end_utc is None or (start_utc and end_utc and start_utc > end_utc):
            raise ValueError('Timeline bounds must be ordered ISO timestamps with explicit timezone')
        return start_utc, end_utc

    @classmethod
    def _timeline_filters(cls, case_id: str, start: str, end: str, host: str, data_type: str, query: str) -> tuple:
        if len(host) > 256 or len(data_type) > 128 or len(query) > 256:
            raise ValueError('Invalid timeline filters')
        start_utc, end_utc = cls._time_bounds(start, end)
        return (case_id,start_utc,start_utc,end_utc,end_utc,host,host,data_type,data_type,query,query)

    def timeline(self, case_id: str, *, start: str = '', end: str = '', host: str = '', data_type: str = '', query: str = '', limit: int = 100, offset: int = 0) -> dict:
        self.store.get_case(case_id)
        if not 1 <= limit <= 500 or not 0 <= offset <= 1_000_000:
            raise ValueError('Invalid timeline filters')
        filters = self._timeline_filters(case_id, start, end, host, data_type, query)
        with self.store.connect() as db:
            rows = db.execute('SELECT t.* ' + TIMELINE_WHERE + ' ORDER BY t.timestamp_utc,t.id LIMIT ? OFFSET ?', (*filters,limit,offset)).fetchall()
        return {'events':[dict(row) for row in rows], 'limit':limit, 'offset':offset,
                'note':'Deterministic projections of explicitly offset timestamps; undated and unsupported records are omitted.'}

    def timeline_activity(self, case_id: str, *, start: str = '', end: str = '', host: str = '',
                          data_type: str = '', query: str = '') -> dict:
        """Count every filtered event in at most 32 consecutive UTC intervals."""
        self.store.get_case(case_id)
        filters = self._timeline_filters(case_id, start, end, host, data_type, query)
        with self.store.connect() as db:
            db.execute('BEGIN')
            bounds = db.execute("""SELECT
                CAST(strftime('%s',substr(MIN(t.timestamp_utc),1,19)) AS INTEGER) AS first_second,
                CAST(strftime('%s',substr(MAX(t.timestamp_utc),1,19)) AS INTEGER) AS last_second
                """ + TIMELINE_WHERE, filters).fetchone()
            first, last = bounds['first_second'], bounds['last_second']
            if first is None:
                return {'total':0, 'bucket_seconds':None, 'buckets':[]}
            span = last - first + 1
            minimum_width = (span + ACTIVITY_MAX_BUCKETS - 1) // ACTIVITY_MAX_BUCKETS
            width = next((value for value in ACTIVITY_WIDTHS if value >= minimum_width), minimum_width)
            # Drop fractional seconds before conversion. SQLite date routines may round
            # fractions, so retain the exact stored timestamps for selecting a bucket.
            groups = db.execute("""SELECT
                (CAST(strftime('%s',substr(t.timestamp_utc,1,19)) AS INTEGER)-?)/? AS bucket_index,
                COUNT(*) AS count, MIN(t.timestamp_utc) AS first_event_at, MAX(t.timestamp_utc) AS last_event_at
                """ + TIMELINE_WHERE + ' GROUP BY bucket_index ORDER BY bucket_index',
                (first, width, *filters)).fetchall()
        nonempty = {row['bucket_index']: row for row in groups}
        buckets = []
        for index in range((span + width - 1) // width):
            row = nonempty.get(index)
            buckets.append({
                'start_epoch_seconds': first + index * width,
                'count': row['count'] if row else 0,
                'first_event_at': row['first_event_at'] if row else None,
                'last_event_at': row['last_event_at'] if row else None,
            })
        return {'total':sum(row['count'] for row in groups), 'bucket_seconds':width, 'buckets':buckets}

    def logon_sequences(self, case_id: str, *, start: str = '', end: str = '', host: str = '',
                        limit: int = 10) -> dict:
        self.store.get_case(case_id)
        if not 1 <= limit <= 10:
            raise ValueError('Logon sequence result limit must be between 1 and 10')
        filters = self._timeline_filters(case_id, start, end, host, 'windows_events', '')
        with self.store.connect() as db:
            return self._logon_sequences_in_db(db, filters, limit)

    @staticmethod
    def _logon_sequences_in_db(db, filters: tuple, limit: int) -> dict:
        """Build sequence leads inside the caller's database snapshot."""
        text_fields = {
            'event_host':'$.system.computer',
            'username':'$.event_data.TargetUserName',
            'domain':'$.event_data.TargetDomainName',
            'source_address':'$.event_data.IpAddress',
        }
        # Project only the fields needed for matching. Oversized fields are dropped as a whole.
        columns = ', '.join(
            f"CASE WHEN length(json_extract(a.raw_json, '{path}'))<=256 "
            f"THEN json_extract(a.raw_json, '{path}') END AS {name}"
            for name, path in text_fields.items()
        )
        rows = db.execute('''SELECT t.record_id,t.evidence_id,t.run_id,a.output_file,a.line,t.timestamp_utc,
                    json_extract(a.raw_json,'$.system.event_id') AS event_id,
                    json_extract(a.raw_json,'$.system.event_record_id') AS event_record_number,
                    json_extract(a.raw_json,'$.event_data.LogonType') AS logon_type,
                    ''' + columns + ' ' + TIMELINE_WHERE + '''
                AND t.description IN ('Event ID 4624','Event ID 4625')
                AND json_extract(a.raw_json,'$.system.event_id') IN (4624,4625)
                AND json_extract(a.raw_json,'$.system.provider.provider_name')='Microsoft-Windows-Security-Auditing'
                AND json_extract(a.raw_json,'$.system.Channel')='Security'
                ORDER BY t.timestamp_utc,t.id LIMIT ?''', (*filters, MAX_SCAN + 1)).fetchall()
        sequences, truncated = find_logon_sequences([dict(row) for row in rows[:MAX_SCAN]], limit)
        return {
            'rule_id':RULE, 'minimum_failures':MIN_FAILURES, 'window_seconds':WINDOW_SECONDS,
            'records_scanned':min(len(rows), MAX_SCAN), 'scan_truncated':len(rows) > MAX_SCAN,
            'sequences':sequences, 'sequences_truncated':truncated,
            'host_basis':'source_system_computer',
            'host_filter_basis':'collection_metadata',
            'interpretation':'Review leads may reflect normal retries, shared addresses, or incomplete audit coverage.',
        }

    def export_timeline(self, case_id: str, *, format: str, start: str = '', end: str = '', host: str = '', data_type: str = '', query: str = '') -> tuple[str, int, bool]:
        from .reports import csv_safe
        if format not in {'json', 'csv'}:
            raise ValueError('Unsupported timeline export format')
        self.store.get_case(case_id)
        filters = self._timeline_filters(case_id, start, end, host, data_type, query)
        limit = 10000
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            total = db.execute('SELECT COUNT(*) ' + TIMELINE_WHERE, filters).fetchone()[0]
            rows = db.execute('SELECT t.*,a.output_file,a.line ' + TIMELINE_WHERE + ' ORDER BY t.timestamp_utc,t.id LIMIT ?', (*filters,limit)).fetchall()
            events = [dict(row) for row in rows]
            truncated = total > len(events)
            self.store._audit(db, 'timeline.exported', case_id, {'format':format, 'filters':{'start':start,'end':end,'host':host,'data_type':data_type,'query':query},'count':len(events),'total':total,'truncated':truncated})
        if format == 'json':
            return json.dumps({'schema':'forensicbridge.timeline-export.v1','case_id':case_id,'filters':{'start':start,'end':end,'host':host,'data_type':data_type,'query':query},'total':total,'truncated':truncated,'events':events,'note':'Derived projections; undated and unsupported records are omitted.'}, ensure_ascii=False, indent=2), total, truncated
        output = io.StringIO(newline='')
        fields = ['id','case_id','evidence_id','run_id','record_id','data_type','timestamp_utc','timestamp_original','timestamp_field','meaning','description','host','output_file','line','export_total','export_truncated']
        writer = csv.DictWriter(output, fieldnames=fields, lineterminator='\r\n')
        writer.writeheader()
        for event in events:
            writer.writerow({key:csv_safe(value) for key,value in {**event,'export_total':total,'export_truncated':truncated}.items()})
        return output.getvalue(), total, truncated

    def rebuild_timeline(self, case_id: str, run_id: str) -> dict:
        count = 0
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            run = db.execute("SELECT status FROM processing_runs WHERE id=? AND case_id=?", (run_id, case_id)).fetchone()
            if run is None:
                raise KeyError(run_id)
            if run['status'] != 'completed':
                raise ValueError('Only completed runs can be reindexed')
            db.execute('DELETE FROM timeline_events WHERE case_id=? AND run_id=?', (case_id, run_id))
            cursor = db.execute('SELECT id, evidence_id, data_type, raw_json FROM artifact_records WHERE case_id=? AND run_id=?', (case_id, run_id))
            while rows := cursor.fetchmany(500):
                for row in rows:
                    data = json.loads(row['raw_json'])
                    for event in project(row['id'], row['data_type'], data):
                        db.execute('INSERT INTO timeline_events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                                   (event['id'], case_id, row['evidence_id'], run_id, row['id'], row['data_type'], event['timestamp_utc'], event['timestamp_original'], event['timestamp_field'], event['meaning'], event['description'], event['host']))
                        count += 1
            self.store._audit(db, 'timeline.rebuilt', case_id, {'run_id':run_id, 'event_count':count})
        return {'run_id':run_id, 'event_count':count}

    def correlations(self, case_id: str, *, kind: str = '', query: str = '', limit: int = 50,
                     record_id: str = '') -> dict:
        self.store.get_case(case_id)
        if (kind not in {'', 'host', 'user_sid', 'file_name', 'path', 'url'}
                or len(query) > 256 or len(record_id) > 64 or not 1 <= limit <= 100):
            raise ValueError('Invalid correlation filters')
        with self.store.connect() as db:
            db.execute('BEGIN')
            anchor_family = ''
            if record_id:
                anchor = self._require_completed_record(db, case_id, record_id)
                anchor_family = 'srum' if anchor['data_type'].startswith('srum_') else anchor['data_type']
            anchor_join = '''JOIN (SELECT DISTINCT kind,normalized FROM artifact_entities WHERE record_id=?) selected
                ON selected.kind=e.kind AND selected.normalized=e.normalized''' if record_id else ''
            anchor_args = (record_id,) if record_id else ()
            groups = db.execute('''SELECT e.kind,e.normalized,COUNT(DISTINCT e.record_id) AS records,
                    COUNT(DISTINCT CASE WHEN substr(e.data_type,1,5)='srum_' THEN 'srum' ELSE e.data_type END) AS types,
                    MAX(CASE WHEN e.source_field='ogre_md.computer' THEN 1 ELSE 0 END) AS has_collection_host,
                    MAX(CASE WHEN e.source_field='system.computer' THEN 1 ELSE 0 END) AS has_source_host,
                    MAX(CASE WHEN e.kind='host' AND e.source_field NOT IN ('ogre_md.computer','system.computer') THEN 1 ELSE 0 END) AS has_unknown_host
              FROM artifact_entities e JOIN processing_runs r ON r.id=e.run_id ''' + anchor_join + '''
              WHERE e.case_id=? AND r.status='completed' AND (?='' OR e.kind=?) AND (?='' OR instr(e.normalized,CASE WHEN e.kind='url' THEN ? ELSE ? END)>0)
              GROUP BY e.kind,e.normalized HAVING types>1
              ORDER BY CASE WHEN ?<>'' AND e.kind='host' THEN 1 ELSE 0 END, records DESC,e.kind,e.normalized
              LIMIT ?''',
              (*anchor_args, case_id, kind, kind, query, query, query.casefold(), record_id, limit + 1)).fetchall()
            result = []
            ref_limit = 8 if record_id else 50
            for group in groups[:limit]:
                refs = db.execute('''WITH matches AS (
                  SELECT e.record_id,e.evidence_id,e.run_id,e.data_type,e.value,e.source_field,e.derivation,
                    ROW_NUMBER() OVER (PARTITION BY CASE WHEN substr(e.data_type,1,5)='srum_' THEN 'srum' ELSE e.data_type END
                    ORDER BY e.record_id,e.source_field) AS family_rank
                  FROM artifact_entities e JOIN processing_runs r ON r.id=e.run_id
                  WHERE e.case_id=? AND r.status='completed' AND e.kind=? AND e.normalized=?
                    AND (?='' OR CASE WHEN substr(e.data_type,1,5)='srum_' THEN 'srum' ELSE e.data_type END<>?)
                  ORDER BY family_rank,e.data_type,e.record_id,e.source_field LIMIT ?
                )
                SELECT m.record_id,m.evidence_id,m.run_id,m.data_type,m.value,m.source_field,m.derivation,a.output_file,a.line
                FROM matches m JOIN artifact_records a ON a.id=m.record_id
                ORDER BY m.family_rank,m.data_type,m.record_id,m.source_field''',
                (case_id, group['kind'], group['normalized'], anchor_family, anchor_family, ref_limit + 1)).fetchall()
                relationship = {'kind':group['kind'], 'normalized':group['normalized'], 'record_count':group['records'],
                                'artifact_type_count':group['types'], 'references':[dict(ref) for ref in refs[:ref_limit]],
                                'references_truncated':len(refs) > ref_limit}
                if group['kind'] == 'host':
                    relationship['host_match_basis'] = ('unclassified' if group['has_unknown_host'] else 'mixed' if group['has_collection_host'] and group['has_source_host']
                        else 'collection_metadata_only' if group['has_collection_host'] else 'source_fields_only')
                if record_id:
                    fields = db.execute('''SELECT source_field,value,derivation FROM artifact_entities
                        WHERE record_id=? AND kind=? AND normalized=? ORDER BY source_field''',
                        (record_id, group['kind'], group['normalized']))
                    relationship['selected_fields'] = [dict(field) for field in fields]
                result.append(relationship)
        return {'relationships':result, 'limit':limit,
                'truncated':len(groups) > limit,
                'interpretation':'Candidate relationships based on matching extracted values, not proof of identity, causation or malicious activity.',
                'limitations':['Host metadata may be supplied by an operator.', 'Names and paths can collide or be reused.', 'Only supported fields and completed runs are indexed.', 'References are capped per relationship.']}

    def rebuild_entities(self, case_id: str, run_id: str) -> dict:
        count = 0
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            run = db.execute('SELECT status FROM processing_runs WHERE id=? AND case_id=?', (run_id,case_id)).fetchone()
            if run is None:
                raise KeyError(run_id)
            if run['status'] != 'completed':
                raise ValueError('Only completed runs can be reindexed')
            db.execute('DELETE FROM artifact_entities WHERE case_id=? AND run_id=?', (case_id,run_id))
            cursor = db.execute('SELECT id,evidence_id,data_type,raw_json FROM artifact_records WHERE case_id=? AND run_id=?', (case_id,run_id))
            while rows := cursor.fetchmany(500):
                for row in rows:
                    for entity in extract_entities(row['data_type'],json.loads(row['raw_json'])):
                        db.execute('INSERT INTO artifact_entities VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                                   (case_id,row['evidence_id'],run_id,row['id'],row['data_type'],entity['kind'],entity['normalized'],entity['value'],entity['field'],entity['derivation']))
                        count += 1
            self.store._audit(db,'correlation.rebuilt',case_id,{'run_id':run_id,'entity_count':count})
        return {'run_id':run_id,'entity_count':count}

    @contextmanager
    def _worker_capacity(self, case_id: str, operation: str):
        self.store.get_case(case_id)
        try:
            with worker_slot(self.root):
                yield
        except WorkerCapacityError:
            with self.store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                self.store._audit(db, 'parser.capacity_rejected', case_id, {'operation':operation, 'reason':'worker_limit_reached'})
            raise

    def process_srum(self, case_id: str, evidence_id: str, host: str) -> dict:
        with self._worker_capacity(case_id, 'srum'):
            return self._process(case_id, evidence_id, host, 'Srum', self.image, 'srum', 'Srum', False)

    def process_ogre(self, case_id: str, evidence_id: str, host: str, parser: str) -> dict:
        if parser not in OGRE_PARSERS:
            raise ValueError('Unsupported DFIR-OGRE parser')
        with self._worker_capacity(case_id, parser):
            return self._process(case_id, evidence_id, host, parser, self.ogre_image, 'ogre', parser, True)

    def process_orc_evtx(self, case_id: str, evidence_id: str, host: str, orc_id: str, collection_start: str) -> dict:
        """Process mapped event logs in one unencrypted registered DFIR-ORC 7z archive."""
        try:
            normalized_id = str(UUID(orc_id))
        except (ValueError, TypeError, AttributeError):
            raise ValueError('Invalid DFIR-ORC identifier') from None
        timestamp = normalize_timestamp(collection_start)
        if timestamp is None:
            raise ValueError('Collection start must be an ISO timestamp with an explicit timezone')
        if timestamp[26:29] != '000':
            raise ValueError('DFIR-OGRE ORC accepts collection-start precision up to microseconds')
        context = {'mode':'orc_evtx', 'orc_id':normalized_id, 'collection_start_utc':timestamp, 'collection_start_supplied':collection_start,
                   'host':host, 'metadata_source':'operator_supplied'}
        with self._worker_capacity(case_id, 'orc_evtx'):
            return self._process(case_id, evidence_id, host, 'orc_evtx', self.ogre_image,
                                 'ogre', 'orc_evtx', True, orc_context=context)

    def process_folder(self, case_id: str, host: str, entries: list[dict]) -> dict:
        with self._worker_capacity(case_id, 'folder'):
            return self._process_folder(case_id, host, entries)

    def _process_folder(self, case_id: str, host: str, entries: list[dict]) -> dict:
        """Process registered EVTX/Prefetch items with native folder mode.

        A single container is used, but every result is indexed under its own
        evidence and run ID. Processing is deliberately not all-or-nothing:
        already completed runs survive a later per-item indexing failure.
        """
        if not self.ogre_image:
            raise RuntimeError('Requested parser container image is not configured')
        if not re.fullmatch(r'[A-Za-z0-9_.-]{1,64}', host):
            raise ValueError('Invalid host identifier')
        if not isinstance(entries, list) or not 1 <= len(entries) <= 20:
            raise ValueError('Select between 1 and 20 evidence items')
        selected = []
        for entry in entries:
            if not isinstance(entry, dict) or set(entry) != {'evidence_id', 'parser'} or entry['parser'] not in {'evtx', 'prefetch'}:
                raise ValueError('Invalid collection item')
            try:
                evidence_id = str(UUID(entry['evidence_id']))
            except (ValueError, TypeError, AttributeError):
                raise ValueError('Invalid evidence identifier') from None
            if any(item['evidence_id'] == evidence_id for item in selected):
                raise ValueError('An evidence item can be selected only once')
            item = self.evidence.get(case_id, evidence_id)
            source = self.evidence._path(case_id, evidence_id)
            if source.is_symlink() or not source.is_file():
                raise ValueError('Invalid stored evidence path')
            if not self.evidence.verify(case_id, evidence_id)['match']:
                raise ValueError('Evidence integrity mismatch before processing')
            selected.append({'evidence_id':evidence_id, 'parser':entry['parser'], 'source':source,
                             'run_id':str(uuid4()), 'name':evidence_id + ('.evtx' if entry['parser'] == 'evtx' else '.pf')})
        collection_id = str(uuid4())
        container = 'fb-folder-' + UUID(collection_id).hex
        identity = process_identity(os.getpid())
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            for item in selected:
                db.execute('INSERT INTO processing_runs VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, NULL)',
                           (item['run_id'], case_id, item['evidence_id'], item['parser'], 'running', now()))
                db.execute('INSERT INTO processing_owners VALUES (?, ?, ?)', (item['run_id'], canonical(identity) if identity else None, container))
                db.execute('INSERT INTO processing_run_context VALUES (?, ?)', (item['run_id'], canonical({
                    'mode':'folder', 'collection_id':collection_id, 'host':host, 'host_source':'operator_supplied'
                })))
                self.store._audit(db, 'parser.started', case_id, {'run_id':item['run_id'], 'evidence_id':item['evidence_id'],
                                  'parser':item['parser'], 'image':self.ogre_image, 'collection_id':collection_id, 'mode':'folder'})
        finished = set()
        try:
            self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(prefix='folder-', dir=self.root) as temp:
                base = Path(temp)
                input_dir, output_dir = base / 'input', base / 'output'
                input_dir.mkdir(mode=0o700)
                output_dir.mkdir(mode=0o700)
                cmd = ['docker', 'run', '--rm', '--pull=never', '--name', container, '--network', 'none', '--read-only',
                       '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--pids-limit', '128', '--memory', '1g',
                       '--cpus', '1', '--ulimit', 'fsize=268435456:268435456', '--user', f'{os.getuid()}:{os.getgid()}',
                       '--tmpfs', '/tmp:rw,noexec,nosuid,size=320m',
                       '--mount', f'type=bind,src={input_dir},dst=/input,readonly',
                       '--tmpfs', f'/output:rw,noexec,nosuid,nodev,size=545259520,uid={os.getuid()},gid={os.getgid()},mode=0700']
                for item in selected:
                    (input_dir / item['name']).touch(mode=0o400)
                    cmd.extend(['--mount', f"type=bind,src={item['source']},dst=/input/{item['name']},readonly"])
                if any(',' in str(path) or '\n' in str(path) for path in [input_dir, output_dir, *(item['source'] for item in selected)]):
                    raise ValueError('Unsupported storage path for container bind mounts')
                cmd.extend([self.ogre_image, 'folder', host])
                try:
                    receive_worker_output(cmd, output_dir, timeout=120)
                finally:
                    # Stop the daemon-side process before releasing its bind mounts.
                    try:
                        subprocess.run(['docker', 'rm', '--force', container], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10, check=False)
                    except (OSError, subprocess.TimeoutExpired):
                        pass
                for item in selected:
                    if not self.evidence.verify(case_id, item['evidence_id'])['match']:
                        raise ValueError('Evidence integrity mismatch after processing')
                manifest_path = output_dir / 'collection.json'
                if manifest_path.is_symlink() or not manifest_path.is_file() or manifest_path.stat().st_size > 10000:
                    raise ValueError('Invalid collection manifest')
                manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
                expected_files = {item['evidence_id'] + ('.windows_events.jsonl' if item['parser'] == 'evtx' else '.prefetch.jsonl') for item in selected}
                if not isinstance(manifest, dict) or not isinstance(manifest.get('files'), list) or sorted(manifest['files']) != sorted(expected_files):
                    raise ValueError('Invalid collection manifest')
                raw_dir = output_dir / 'raw'
                if raw_dir.is_symlink() or not raw_dir.is_dir() or {p.name for p in raw_dir.iterdir()} != expected_files:
                    raise ValueError('Invalid collection output directory')
                total_output, total_records = 0, 0
                for item in selected:
                    data_type = 'windows_events' if item['parser'] == 'evtx' else 'prefetch'
                    source = raw_dir / (item['evidence_id'] + '.' + data_type + '.jsonl')
                    if source.is_symlink() or not source.is_file() or source.stat().st_size > MAX_OUTPUT_BYTES:
                        raise ValueError('Invalid collection output')
                    total_output += source.stat().st_size
                    if total_output > MAX_OUTPUT_BYTES:
                        raise ValueError('Collection output exceeds limits')
                    destination = self.root / 'derived' / str(UUID(case_id)) / item['run_id']
                    destination.mkdir(mode=0o700, parents=True, exist_ok=False)
                    target = destination / ('ogre.' + data_type + '.jsonl')
                    shutil.move(str(source), str(target))
                    count, last = 0, b''
                    with target.open('rb') as stream:
                        while chunk := stream.read(1024 * 1024):
                            count += chunk.count(b'\n')
                            last = chunk[-1:]
                            if count > MAX_RECORDS:
                                raise ValueError('Collection output exceeds record limit')
                    count += bool(last and last != b'\n')
                    total_records += count
                    if total_records > MAX_RECORDS:
                        raise ValueError('Collection output exceeds record limit')
                    (destination / 'run.json').write_text(canonical({'parser':item['parser'], 'record_count':count, 'files':[target.name]}), encoding='utf-8')
                    count = self._ingest(case_id, item['evidence_id'], item['run_id'], destination, prefix='ogre',
                                         expected_parser=item['parser'], expected_source=item['name'], expected_host=host)
                    self._finish(case_id, item['run_id'], 'completed', count, None)
                    finished.add(item['run_id'])
        except Exception as exc:
            for item in selected:
                if item['run_id'] not in finished:
                    try:
                        self.evidence.verify(case_id, item['evidence_id'])
                    except (OSError, RuntimeError, ValueError):
                        pass
                    self._finish(case_id, item['run_id'], 'failed', None, 'Collection processing failed; inspect the audit record')
            message = 'Collection processing failed; completed runs remain available in processing history'
            if isinstance(exc, ValueError) and str(exc) in {'Invalid worker output archive', 'Invalid worker output archive; rebuild the worker image', 'Worker output transfer exceeded the limit'}:
                message = 'Worker output was invalid or exceeded limits; verify or rebuild the worker image. Completed runs remain available in processing history.'
            raise RuntimeError(message) from exc
        finally:
            try:
                subprocess.run(['docker', 'rm', '--force', container], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10, check=False)
            except (OSError, subprocess.TimeoutExpired):
                pass
        runs = {run['id']:run for run in self.list_runs(case_id)}
        return {'collection_id':collection_id, 'runs':[runs[item['run_id']] for item in selected]}

    def capabilities(self) -> dict:
        """Report the configured engines and built-in local parsers."""
        return {
            'parsers': [{'name': name, 'configured': bool(self.ogre_image), 'engine': 'dfir-ogre'} for name in sorted(OGRE_PARSERS)]
                     + [{'name': name, 'configured': True, 'engine': 'builtin', 'label': spec['label'],
                         'max_bytes': spec['max_bytes']} for name, spec in sorted(LOCAL_PARSERS.items())],
            'collection_modes': [{'name': 'folder_evtx_prefetch', 'configured': bool(self.ogre_image)},
                                 {'name': 'orc_evtx', 'configured': bool(self.ogre_image)}],
            'legacy_srum_configured': bool(self.image),
            'memory_deep_analysis': {'engine': 'volatility3',
                                     'available': importlib.util.find_spec('volatility3') is not None,
                                     'note': 'Overview triage always runs; process/network plugins also require OS-matched symbol tables.'},
        }

    def process_local(self, case_id: str, evidence_id: str, host: str, parser: str) -> dict:
        """Run a built-in bounded-subprocess parser for a non-OGRE evidence format."""
        if parser not in LOCAL_PARSERS:
            raise ValueError('Unsupported built-in parser')
        with self._worker_capacity(case_id, parser):
            return self._process_local(case_id, evidence_id, host, parser)

    @staticmethod
    def _sniff(parser: str, path: Path, size: int) -> None:
        """Reject obviously wrong inputs early with a clear message (worker re-validates)."""
        with open(path, 'rb') as handle:
            head = handle.read(512)
            boot = b''
            if parser == 'disk_image' and size >= 512:
                handle.seek(510)
                boot = handle.read(2)
        if parser == 'pcap':
            if head[0:4] not in (b'\xa1\xb2\xc3\xd4', b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\x3c\x4d',
                                 b'\x4d\x3c\xb2\xa1', b'\x0a\x0d\x0d\x0a'):
                raise ValueError('File is not a recognized pcap or pcapng capture')
        elif parser == 'lnk':
            if len(head) < 20 or head[0:4] != b'\x4c\x00\x00\x00' or head[4:20] != LNK_GUID:
                raise ValueError('File is not a Windows shortcut (LNK)')
        elif parser == 'disk_image':
            if head[0:3] == b'EVF' or head[0:4] in (b'QFI\xfb', b'KDMV'):
                raise ValueError('Container images (E01/qcow2/vmdk) are unsupported; convert to raw first')
            if boot != b'\x55\xaa':
                raise ValueError('File has no MBR/GPT partition signature')
        elif parser == 'memory':
            if head[0:4] == b'regf' or head[0:5] == b'REGF\x00':
                raise ValueError('Input is a registry hive, not a memory image')

    def _run_local_worker(self, worker: str, input_fd: int, destination: Path, host: str, timeout: int) -> None:
        env = {'PATH': os.defpath, 'LANG': 'C.UTF-8'}
        proc = subprocess.Popen(
            [sys.executable, '-I', str(WORKER_DIR / worker), str(input_fd), str(destination), host],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            close_fds=True, pass_fds=(input_fd,), cwd='/', env=env, start_new_session=True)
        try:
            status = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
            raise
        if status != 0:
            raise ValueError('Built-in parser rejected the input or exceeded resource limits')

    def _process_local(self, case_id: str, evidence_id: str, host: str, parser: str) -> dict:
        spec = LOCAL_PARSERS[parser]
        if not re.fullmatch(r'[A-Za-z0-9_.-]{1,64}', host):
            raise ValueError('Invalid host identifier')
        item = self.evidence.get(case_id, evidence_id)
        if item['size'] > spec['max_bytes']:
            raise ValueError('Evidence exceeds the size limit for this parser')
        before = self.evidence.verify(case_id, evidence_id)
        if not before['match']:
            raise ValueError('Evidence integrity mismatch before processing')
        source = self.evidence._path(case_id, evidence_id)
        self._sniff(parser, source, item['size'])
        run_id = str(uuid4())
        identity = process_identity(os.getpid())
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('INSERT INTO processing_runs VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, NULL)',
                       (run_id, case_id, evidence_id, parser, 'running', now()))
            db.execute('INSERT INTO processing_owners VALUES (?, ?, ?)', (run_id, canonical(identity) if identity else None, 'local'))
            self.store._audit(db, 'parser.started', case_id,
                              {'run_id': run_id, 'evidence_id': evidence_id, 'parser': parser, 'image': 'builtin', 'engine': 'builtin'})
        destination = self.root / 'derived' / str(UUID(case_id)) / run_id
        flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_CLOEXEC', 0) | getattr(os, 'O_NONBLOCK', 0)
        fd = os.open(source, flags)
        try:
            opened = os.fstat(fd)
            if not stat.S_ISREG(opened.st_mode) or opened.st_size != item['size']:
                raise ValueError('Invalid stored evidence path')
            destination.mkdir(mode=0o700, parents=True, exist_ok=False)
            self._run_local_worker(spec['worker'], fd, destination, host, spec['timeout'])
            after = self.evidence.verify(case_id, evidence_id)
            if not after['match']:
                raise RuntimeError('Evidence integrity mismatch after processing')
            count = self._ingest(case_id, item['id'], run_id, destination, prefix=spec['prefix'], expected_parser=spec['manifest'])
            self._finish(case_id, run_id, 'completed', count, None)
        except Exception as exc:
            try:
                self.evidence.verify(case_id, evidence_id)
            except (OSError, RuntimeError, ValueError):
                pass
            if isinstance(exc, subprocess.TimeoutExpired):
                message = 'Forensic processing timed out'
            elif str(exc) == 'Evidence integrity mismatch after processing':
                message = 'Evidence integrity mismatch after processing; derived output was not indexed'
            elif isinstance(exc, ValueError) and str(exc) in {
                'Built-in parser rejected the input or exceeded resource limits',
                'File is not a recognized pcap or pcapng capture', 'File is not a Windows shortcut (LNK)',
                'File has no MBR/GPT partition signature', 'Input is a registry hive, not a memory image',
                'Container images (E01/qcow2/vmdk) are unsupported; convert to raw first',
                'Evidence exceeds the size limit for this parser'}:
                message = str(exc)
            else:
                message = 'Forensic processing failed; inspect the audit record'
            self._finish(case_id, run_id, 'failed', None, message)
            raise RuntimeError(message) from exc
        finally:
            os.close(fd)
        return next(run for run in self.list_runs(case_id) if run['id'] == run_id)

    def _process(self, case_id: str, evidence_id: str, host: str, parser: str, image: str | None, prefix: str, manifest_parser: str, native: bool, *, orc_context: dict | None = None) -> dict:
        if not image:
            raise RuntimeError('Requested parser container image is not configured')
        if not re.fullmatch(r'[A-Za-z0-9_.-]{1,64}', host):
            raise ValueError('Invalid host identifier')
        item = self.evidence.get(case_id, evidence_id)
        before = self.evidence.verify(case_id, evidence_id)
        if not before['match']:
            raise ValueError('Evidence integrity mismatch before processing')
        run_id = str(uuid4())
        container = 'fb-ogre-' + UUID(run_id).hex
        identity = process_identity(os.getpid())
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('INSERT INTO processing_runs VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, NULL)',
                       (run_id, case_id, evidence_id, parser, 'running', now()))
            db.execute('INSERT INTO processing_owners VALUES (?, ?, ?)', (run_id, canonical(identity) if identity else None, container))
            if orc_context is not None:
                db.execute('INSERT INTO processing_run_context VALUES (?, ?)', (run_id,canonical(orc_context)))
            self.store._audit(db, 'parser.started', case_id, {'run_id': run_id, 'evidence_id': evidence_id, 'parser': parser, 'image': image, 'context':orc_context})
        destination = self.root / 'derived' / str(UUID(case_id)) / run_id
        source = self.evidence._path(case_id, evidence_id)
        input_name = '/input/evidence.7z' if orc_context is not None else '/input/evidence'
        worker_args = [parser, host, orc_context['orc_id'], orc_context['collection_start_utc']] if orc_context is not None else ([parser, host] if native else [host])
        cmd = ['docker', 'run', '--rm', '--pull=never', '--name', container, '--network', 'none', '--read-only',
               '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--pids-limit', '128', '--memory', '1g', '--cpus', '1', '--ulimit', 'fsize=268435456:268435456' if native else 'fsize=67108864:67108864',
               '--user', f'{os.getuid()}:{os.getgid()}', '--tmpfs', '/tmp:rw,noexec,nosuid,size=320m' if native else '/tmp:rw,noexec,nosuid,size=64m',
               '--mount', f'type=bind,src={source},dst={input_name},readonly',
               '--tmpfs', f'/output:rw,noexec,nosuid,nodev,size=545259520,uid={os.getuid()},gid={os.getgid()},mode=0700', image] + worker_args
        try:
            destination.mkdir(mode=0o700, parents=True, exist_ok=False)
            if source.is_symlink() or not source.is_file():
                raise ValueError('Invalid stored evidence path')
            if any(',' in str(path) or '\n' in str(path) for path in (source, destination)):
                raise ValueError('Unsupported storage path for container bind mounts')
            receive_worker_output(cmd, destination, timeout=120)
            after = self.evidence.verify(case_id, evidence_id)
            if not after['match']:
                raise RuntimeError('Evidence integrity mismatch after processing')
            count = self._ingest(case_id, item['id'], run_id, destination, prefix=prefix, expected_parser=manifest_parser, expected_orc=orc_context)
            self._finish(case_id, run_id, 'completed', count, None)
        except Exception as exc:
            # Contents from the parser and paths are untrusted and not exposed as errors.
            try:
                self.evidence.verify(case_id, evidence_id)
            except (OSError, RuntimeError, ValueError):
                pass
            if isinstance(exc, subprocess.TimeoutExpired):
                message = 'Forensic processing timed out'
            elif str(exc) == 'Evidence integrity mismatch after processing':
                message = 'Evidence integrity mismatch after processing; derived output was not indexed'
            elif re.fullmatch(r'Container parser exited with status [0-9]+', str(exc)):
                message = str(exc)
            elif isinstance(exc, ValueError) and str(exc) in {'Invalid worker output archive', 'Invalid worker output archive; rebuild the worker image', 'Worker output transfer exceeded the limit'}:
                message = 'Worker output was invalid or exceeded limits; verify or rebuild the worker image'
            else:
                message = 'Forensic processing failed; inspect the audit record'
            self._finish(case_id, run_id, 'failed', None, message)
            raise RuntimeError(message) from exc
        finally:
            # The daemon may keep a container alive if the client times out.
            try:
                subprocess.run(['docker', 'rm', '--force', container], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10, check=False)
            except (OSError, subprocess.TimeoutExpired):
                pass
        return next(run for run in self.list_runs(case_id) if run['id'] == run_id)

    def _ingest(self, case_id: str, evidence_id: str, run_id: str, folder: Path, *, prefix: str = 'srum', expected_parser: str = 'Srum', expected_source: str | None = None, expected_host: str | None = None, expected_orc: dict | None = None) -> int:
        manifest_path = folder / 'run.json'
        if manifest_path.is_symlink() or not manifest_path.is_file() or manifest_path.stat().st_size > 64_000:
            raise ValueError('Invalid parser manifest')
        manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
        names = manifest.get('files')
        if manifest.get('parser') != expected_parser or not isinstance(names, list) or len(names) > 64 or len(names) != len(set(names)):
            raise ValueError('Invalid parser manifest')
        count, total = 0, 0
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            for name in names:
                if not isinstance(name, str) or not re.fullmatch(re.escape(prefix) + r'\.[a-z0-9_]+\.jsonl', name):
                    raise ValueError('Invalid output name')
                path = folder / name
                if path.is_symlink() or not path.is_file():
                    raise ValueError('Invalid output file')
                output_hash = hashlib.sha256()
                output_size = 0
                with path.open('rb') as source:
                    number = 0
                    while line := source.readline(MAX_LINE_BYTES + 1):
                        number += 1
                        output_hash.update(line)
                        output_size += len(line)
                        total += len(line)
                        count += 1
                        if len(line) > MAX_LINE_BYTES or total > MAX_OUTPUT_BYTES or count > MAX_RECORDS:
                            raise ValueError('Parser output exceeds limits')
                        raw = line.decode('utf-8').rstrip('\r\n')
                        def reject_constant(value: str):
                            raise ValueError('Non-finite numeric value in parser record')
                        row = json.loads(raw, parse_constant=reject_constant)
                        if not isinstance(row, dict):
                            raise ValueError('Invalid parser record')
                        if expected_source is not None:
                            metadata = row.get('ogre_md')
                            if not isinstance(metadata, dict) or metadata.get('archive_filename') != expected_source or metadata.get('computer') != expected_host or metadata.get('data_type') != name[len(prefix)+1:-6]:
                                raise ValueError('Collection record source metadata mismatch')
                        if expected_orc is not None:
                            metadata = row.get('ogre_md')
                            if (not isinstance(metadata, dict) or metadata.get('computer') != expected_orc['host']
                                    or metadata.get('orc_id') != expected_orc['orc_id']
                                    or metadata.get('archive') != 'evidence.7z'
                                    or normalize_timestamp(metadata.get('orc_start_date')) != expected_orc['collection_start_utc']
                                    or metadata.get('data_type') != 'windows_events'
                                    or not isinstance(metadata.get('archive_filename'), str)
                                    or not metadata['archive_filename'] or len(metadata['archive_filename']) > 4096):
                                raise ValueError('ORC record source metadata mismatch')
                        record_id, data_type = str(uuid4()), name[len(prefix)+1:-6]
                        db.execute('INSERT INTO artifact_records VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
                                   (record_id, case_id, evidence_id, run_id, data_type, name, number, raw))
                        for entity in extract_entities(data_type, row):
                            db.execute('INSERT INTO artifact_entities VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                                       (case_id, evidence_id, run_id, record_id, data_type, entity['kind'], entity['normalized'], entity['value'], entity['field'], entity['derivation']))
                        for event in project(record_id, data_type, row):
                            db.execute('INSERT INTO timeline_events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                                       (event['id'], case_id, evidence_id, run_id, record_id, data_type, event['timestamp_utc'], event['timestamp_original'], event['timestamp_field'], event['meaning'], event['description'], event['host']))
                db.execute('INSERT INTO processing_outputs VALUES (?, ?, ?, ?, ?, ?, ?)',
                           (case_id, evidence_id, run_id, name, output_hash.hexdigest(), output_size, number))
            if count != manifest.get('record_count'):
                raise ValueError('Parser record count mismatch')
        return count

    def _finish(self, case_id: str, run_id: str, status: str, count: int | None, error: str | None) -> None:
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('UPDATE processing_runs SET status=?, finished_at=?, record_count=?, error=? WHERE id=? AND case_id=?', (status, now(), count, error, run_id, case_id))
            outputs = [dict(row) for row in db.execute('SELECT output_file, sha256, size, record_count FROM processing_outputs WHERE case_id=? AND run_id=? ORDER BY output_file', (case_id,run_id))] if status == 'completed' else []
            self.store._audit(db, 'parser.finished', case_id, {'run_id': run_id, 'status': status, 'record_count': count, 'error': error, 'outputs': outputs})
