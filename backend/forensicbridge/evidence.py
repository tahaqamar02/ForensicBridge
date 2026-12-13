"""Evidence ingestion primitives. Storage permissions are advisory, not WORM."""
from __future__ import annotations

import hashlib
import os
import re
import stat
from pathlib import Path
from uuid import UUID, uuid4

from .integrity import hash_regular_file
from .store import Store, now


class EvidenceStore:
    def __init__(self, store: Store, root: Path, max_bytes: int = 2 * 1024**3):
        self.store, self.root, self.max_bytes = store, root.resolve(), max_bytes
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        with self.store.connect() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS evidence (
                  id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id),
                  name TEXT NOT NULL, source TEXT NOT NULL, category TEXT NOT NULL,
                  host TEXT NOT NULL, acquisition TEXT NOT NULL, sha256 TEXT NOT NULL,
                  size INTEGER NOT NULL, registered_at TEXT NOT NULL,
                  last_verified_at TEXT, integrity TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS evidence_case_idx ON evidence(case_id);
                CREATE TABLE IF NOT EXISTS custody_events (
                  id TEXT PRIMARY KEY, evidence_id TEXT NOT NULL REFERENCES evidence(id),
                  case_id TEXT NOT NULL REFERENCES cases(id), action TEXT NOT NULL,
                  recorded_at TEXT NOT NULL, actor TEXT NOT NULL, from_party TEXT NOT NULL,
                  to_party TEXT NOT NULL, notes TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS custody_case_evidence_idx ON custody_events(case_id, evidence_id, recorded_at);
                CREATE TABLE IF NOT EXISTS evidence_acquisition_hashes (
                  id TEXT PRIMARY KEY, evidence_id TEXT NOT NULL REFERENCES evidence(id),
                  case_id TEXT NOT NULL REFERENCES cases(id), sha256 TEXT NOT NULL,
                  matches_registration INTEGER NOT NULL, note TEXT NOT NULL, recorded_at TEXT NOT NULL,
                  sequence INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS evidence_acquisition_hashes_idx ON evidence_acquisition_hashes(case_id,evidence_id,recorded_at,id);
                CREATE TABLE IF NOT EXISTS evidence_derivations (
                  evidence_id TEXT PRIMARY KEY REFERENCES evidence(id),
                  case_id TEXT NOT NULL REFERENCES cases(id), parent_evidence_id TEXT NOT NULL REFERENCES evidence(id),
                  method TEXT NOT NULL, member_name TEXT NOT NULL, member_index INTEGER NOT NULL
                );
            ''')
            # Upgrade early claim tables without changing their available append order.
            db.execute('BEGIN IMMEDIATE')
            columns = {row['name'] for row in db.execute('PRAGMA table_info(evidence_acquisition_hashes)')}
            if 'sequence' not in columns:
                db.execute('ALTER TABLE evidence_acquisition_hashes ADD COLUMN sequence INTEGER')
                counts = {}
                rows = db.execute('SELECT rowid,evidence_id FROM evidence_acquisition_hashes ORDER BY rowid').fetchall()
                for row in rows:
                    counts[row['evidence_id']] = counts.get(row['evidence_id'], 0) + 1
                    db.execute('UPDATE evidence_acquisition_hashes SET sequence=? WHERE rowid=?', (counts[row['evidence_id']],row['rowid']))
            db.execute('CREATE UNIQUE INDEX IF NOT EXISTS evidence_acquisition_hashes_sequence_idx ON evidence_acquisition_hashes(evidence_id,sequence)')

    def _path(self, case_id: str, evidence_id: str) -> Path:
        # IDs, never user filenames, determine storage paths.
        return self.root / str(UUID(case_id)) / str(UUID(evidence_id))

    def register_file(self, case_id: str, source_path: Path, *, source: str, category: str, host: str = '', acquisition: str = '', name: str | None = None, derivation: dict | None = None, acquisition_sha256: str = '') -> dict:
        self.store.get_case(case_id)
        claimed_hash = self._validate_acquisition_hash(acquisition_sha256) if acquisition_sha256 else None
        if name is not None and (not name.strip() or len(name) > 255 or '/' in name or '\\' in name):
            raise ValueError('Invalid evidence name')
        if any(len(x) > 2000 for x in (source, category, host, acquisition)) or not category.strip():
            raise ValueError('Invalid evidence metadata')
        if not getattr(os, 'O_NOFOLLOW', 0):
            raise RuntimeError('Platform does not provide no-follow file opening')
        fd = os.open(source_path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, 'O_CLOEXEC', 0) | getattr(os, 'O_NONBLOCK', 0))
        evidence_id = str(uuid4())
        target = self._path(case_id, evidence_id)
        temp = target.with_name('.' + evidence_id + '.partial')
        created = False
        temp_created = False
        committed = False
        try:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode):
                raise ValueError('Evidence must be a regular file')
            if before.st_size > self.max_bytes:
                raise ValueError('Evidence exceeds configured size limit')
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            output_fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_CLOEXEC', 0), 0o600)
            temp_created = True
            digest, count = hashlib.sha256(), 0
            with os.fdopen(fd, 'rb', closefd=False) as inp, os.fdopen(output_fd, 'wb') as out:
                while chunk := inp.read(1024 * 1024):
                    count += len(chunk)
                    if count > self.max_bytes:
                        raise ValueError('Evidence exceeds configured size limit')
                    digest.update(chunk)
                    out.write(chunk)
                out.flush()
                os.fsync(out.fileno())
            after = os.fstat(fd)
            identity = lambda x: (x.st_dev, x.st_ino, x.st_size, x.st_mtime_ns, x.st_ctime_ns)
            if identity(before) != identity(after) or count != before.st_size:
                raise RuntimeError('Source changed during registration')
            copied = hash_regular_file(temp)
            if copied.sha256 != digest.hexdigest() or copied.size != count:
                raise RuntimeError('Stored copy failed verification during registration')
            os.chmod(temp, 0o400)
            # Hard link refuses an existing target rather than overwriting it.
            os.link(temp, target)
            created = True
            temp.unlink()
            with self.store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                db.execute('INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)',
                           (evidence_id, case_id, name or source_path.name[:255], source, category, host, acquisition,
                            digest.hexdigest(), count, now(), 'unverified'))
                if derivation is not None:
                    if set(derivation) != {'parent_evidence_id','method','member_name','member_index'} or derivation['method'] != 'zip_member' or not isinstance(derivation['member_index'], int) or derivation['member_index'] < 0 or not isinstance(derivation['member_name'], str) or len(derivation['member_name']) > 1024:
                        raise ValueError('Invalid evidence derivation')
                    if db.execute('SELECT 1 FROM evidence WHERE id=? AND case_id=?', (derivation['parent_evidence_id'], case_id)).fetchone() is None:
                        raise ValueError('Parent evidence does not belong to this case')
                    db.execute('INSERT INTO evidence_derivations VALUES (?, ?, ?, ?, ?, ?)', (evidence_id,case_id,derivation['parent_evidence_id'],derivation['method'],derivation['member_name'],derivation['member_index']))
                db.execute('INSERT INTO custody_events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
                           (str(uuid4()), evidence_id, case_id, 'registered', now(), 'local operator', source, 'ForensicBridge storage', 'Copy registered; acquisition and transfer details are user supplied.'))
                self.store._audit(db, 'evidence.registered', case_id, {'evidence_id': evidence_id, 'sha256': digest.hexdigest(), 'size': count, 'source': source, 'acquisition': acquisition})
                if claimed_hash is not None:
                    self._insert_acquisition_hash(db, case_id, evidence_id, claimed_hash, digest.hexdigest(), '')
                if derivation is not None:
                    self.store._audit(db, 'evidence.derived', case_id, {'evidence_id':evidence_id, **derivation})
            committed = True
            return self.get(case_id, evidence_id)
        except BaseException:
            if temp_created:
                temp.unlink(missing_ok=True)
            if created and not committed:
                target.unlink(missing_ok=True)
            raise
        finally:
            os.close(fd)

    def get(self, case_id: str, evidence_id: str) -> dict:
        with self.store.connect() as db:
            row = db.execute('SELECT * FROM evidence WHERE case_id=? AND id=?', (case_id, evidence_id)).fetchone()
            derivation = db.execute('SELECT parent_evidence_id,method,member_name,member_index FROM evidence_derivations WHERE case_id=? AND evidence_id=?', (case_id,evidence_id)).fetchone()
            claim = db.execute('SELECT id,sha256,matches_registration,note,recorded_at,sequence FROM evidence_acquisition_hashes WHERE case_id=? AND evidence_id=? ORDER BY sequence DESC LIMIT 1', (case_id,evidence_id)).fetchone()
        if row is None:
            raise KeyError(evidence_id)
        result = dict(row)
        result['derivation'] = dict(derivation) if derivation else None
        result['acquisition_hash_claim'] = self._claim_dict(claim) if claim else None
        return result

    @staticmethod
    def _validate_acquisition_hash(value: str) -> str:
        if not isinstance(value, str) or not re.fullmatch(r'[0-9a-fA-F]{64}', value):
            raise ValueError('Acquisition SHA-256 must contain exactly 64 hexadecimal characters')
        return value.lower()

    @staticmethod
    def _claim_dict(row) -> dict:
        value = dict(row)
        value['matches_registration'] = bool(value['matches_registration'])
        return value

    def _insert_acquisition_hash(self, db, case_id: str, evidence_id: str, sha256: str, registration_hash: str, note: str) -> dict:
        stats = db.execute('SELECT COUNT(*) AS count,COALESCE(MAX(sequence),0) AS last_sequence FROM evidence_acquisition_hashes WHERE case_id=? AND evidence_id=?', (case_id,evidence_id)).fetchone()
        if stats['count'] >= 100:
            raise ValueError('This evidence item has reached the 100-claim limit')
        claim = {'id':str(uuid4()), 'evidence_id':evidence_id, 'case_id':case_id, 'sha256':sha256,
                 'matches_registration':sha256 == registration_hash, 'note':note, 'recorded_at':now(), 'sequence':stats['last_sequence']+1}
        db.execute('INSERT INTO evidence_acquisition_hashes (id,evidence_id,case_id,sha256,matches_registration,note,recorded_at,sequence) VALUES (:id,:evidence_id,:case_id,:sha256,:matches_registration,:note,:recorded_at,:sequence)', claim)
        self.store._audit(db, 'evidence.acquisition_hash_claimed', case_id,
                          {'evidence_id':evidence_id, 'claim_id':claim['id'], 'sha256':sha256,
                           'matches_registration':claim['matches_registration'], 'sequence':claim['sequence']})
        return claim

    def acquisition_hashes(self, case_id: str, evidence_id: str) -> list[dict]:
        self.get(case_id, evidence_id)
        with self.store.connect() as db:
            rows = db.execute('SELECT id,sha256,matches_registration,note,recorded_at,sequence FROM evidence_acquisition_hashes WHERE case_id=? AND evidence_id=? ORDER BY sequence DESC', (case_id,evidence_id))
            return [self._claim_dict(row) for row in rows]

    def record_acquisition_hash(self, case_id: str, evidence_id: str, sha256: str, note: str = '') -> dict:
        claimed_hash = self._validate_acquisition_hash(sha256)
        if not isinstance(note, str) or len(note) > 2000:
            raise ValueError('Invalid acquisition hash note')
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT sha256 FROM evidence WHERE id=? AND case_id=?', (evidence_id,case_id)).fetchone()
            if row is None:
                raise KeyError(evidence_id)
            return self._insert_acquisition_hash(db,case_id,evidence_id,claimed_hash,row['sha256'],note)

    def update_metadata(self, case_id: str, evidence_id: str, *, values: dict, expected: dict) -> dict:
        fields = ('name', 'category', 'source', 'host', 'acquisition')
        if set(values) != set(fields) or set(expected) != set(fields):
            raise ValueError('All evidence metadata fields are required')
        if any(not isinstance(values[field], str) or not isinstance(expected[field], str) for field in fields):
            raise ValueError('Invalid evidence metadata')
        if (not values['name'].strip() or len(values['name']) > 255 or '/' in values['name']
                or '\\' in values['name'] or not values['category'].strip()
                or any(len(values[field]) > 2000 for field in fields[1:])):
            raise ValueError('Invalid evidence metadata')
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT * FROM evidence WHERE case_id=? AND id=?', (case_id, evidence_id)).fetchone()
            if row is None:
                raise KeyError(evidence_id)
            if any(row[field] != expected[field] for field in fields):
                raise ValueError('Evidence metadata changed. Reload the evidence and review before saving.')
            changes = {field: {'before': row[field], 'after': values[field]}
                       for field in fields if row[field] != values[field]}
            if changes:
                db.execute('UPDATE evidence SET name=?,category=?,source=?,host=?,acquisition=? WHERE case_id=? AND id=?',
                           (*(values[field] for field in fields), case_id, evidence_id))
                self.store._audit(db, 'evidence.metadata_updated', case_id,
                                  {'evidence_id': evidence_id, 'changes': changes})
        return self.get(case_id, evidence_id)

    def list(self, case_id: str) -> list[dict]:
        self.store.get_case(case_id)
        with self.store.connect() as db:
            items = [dict(row) for row in db.execute('SELECT * FROM evidence WHERE case_id=? ORDER BY registered_at DESC', (case_id,))]
            derivations = {row['evidence_id']:dict(row) for row in db.execute('SELECT evidence_id,parent_evidence_id,method,member_name,member_index FROM evidence_derivations WHERE case_id=?', (case_id,))}
            claims = {}
            for row in db.execute('SELECT evidence_id,id,sha256,matches_registration,note,recorded_at,sequence FROM evidence_acquisition_hashes WHERE case_id=? ORDER BY sequence DESC', (case_id,)):
                if row['evidence_id'] not in claims:
                    claim = self._claim_dict(row)
                    del claim['evidence_id']
                    claims[row['evidence_id']] = claim
            for item in items:
                item['derivation'] = derivations.get(item['id'])
                item['acquisition_hash_claim'] = claims.get(item['id'])
            return items

    def preview(self, case_id: str, evidence_id: str, *, offset: int = 0, length: int = 256) -> dict:
        self.get(case_id, evidence_id)
        if offset < 0 or offset > 9223372036854775807 or length < 1 or length > 4096:
            raise ValueError('Preview offset or length is invalid')
        flags = os.O_RDONLY | getattr(os, 'O_CLOEXEC', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
        if not getattr(os, 'O_NOFOLLOW', 0):
            raise RuntimeError('Platform does not provide no-follow file opening')
        try:
            fd = os.open(self._path(case_id, evidence_id), flags)
            try:
                before = os.fstat(fd)
                if not stat.S_ISREG(before.st_mode):
                    raise ValueError('Stored evidence is not a regular file')
                content = os.pread(fd, length, offset)
                after = os.fstat(fd)
                identity = lambda x: (x.st_dev, x.st_ino, x.st_size, x.st_mtime_ns, x.st_ctime_ns)
                if identity(before) != identity(after):
                    raise RuntimeError('Evidence changed while previewing')
            finally:
                os.close(fd)
        except (OSError, ValueError, RuntimeError) as exc:
            with self.store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                self.store._audit(db, 'evidence.preview_error', case_id, {'evidence_id': evidence_id, 'error_type': type(exc).__name__})
            raise
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            self.store._audit(db, 'evidence.previewed', case_id, {'evidence_id': evidence_id, 'offset': offset, 'length': len(content)})
        return {'evidence_id': evidence_id, 'offset': offset, 'length': len(content), 'size': before.st_size,
                'hex': content.hex(), 'ascii': ''.join(chr(x) if 32 <= x <= 126 else '.' for x in content),
                'note': 'Preview is a bounded view of stored bytes and is not an integrity verification.'}

    def custody(self, case_id: str, evidence_id: str) -> list[dict]:
        self.get(case_id, evidence_id)
        with self.store.connect() as db:
            return [dict(row) for row in db.execute('SELECT * FROM custody_events WHERE case_id=? AND evidence_id=? ORDER BY recorded_at, id', (case_id, evidence_id))]

    def add_custody(self, case_id: str, evidence_id: str, *, action: str, actor: str, from_party: str = '', to_party: str = '', notes: str = '') -> dict:
        if action not in {'received', 'released', 'note'} or not actor.strip() or any(len(x) > 2000 for x in (actor, from_party, to_party, notes)):
            raise ValueError('Invalid custody record')
        entry = {'id': str(uuid4()), 'case_id': case_id, 'evidence_id': evidence_id, 'action': action,
                 'recorded_at': now(), 'actor': actor.strip(), 'from_party': from_party, 'to_party': to_party, 'notes': notes}
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('SELECT 1 FROM evidence WHERE case_id=? AND id=?', (case_id, evidence_id)).fetchone() is None:
                raise KeyError(evidence_id)
            db.execute('INSERT INTO custody_events VALUES (:id, :evidence_id, :case_id, :action, :recorded_at, :actor, :from_party, :to_party, :notes)', entry)
            self.store._audit(db, 'custody.recorded', case_id, {'evidence_id': evidence_id, 'custody_event_id': entry['id'], 'action': action, 'actor': entry['actor']})
        return entry

    def verify(self, case_id: str, evidence_id: str) -> dict:
        item = self.get(case_id, evidence_id)
        try:
            actual = hash_regular_file(self._path(case_id, evidence_id))
        except (OSError, ValueError, RuntimeError) as exc:
            with self.store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                db.execute('UPDATE evidence SET last_verified_at=?, integrity=? WHERE id=? AND case_id=?', (now(), 'error', evidence_id, case_id))
                self.store._audit(db, 'evidence.verification_error', case_id, {'evidence_id': evidence_id, 'error_type': type(exc).__name__})
            raise
        verified = actual.sha256 == item['sha256'] and actual.size == item['size']
        stamp = now()
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('UPDATE evidence SET last_verified_at=?, integrity=? WHERE id=? AND case_id=?', (stamp, 'match' if verified else 'mismatch', evidence_id, case_id))
            self.store._audit(db, 'evidence.verified', case_id, {'evidence_id': evidence_id, 'expected_sha256': item['sha256'], 'actual_sha256': actual.sha256, 'match': verified})
        return {'evidence_id': evidence_id, 'match': verified, 'expected_sha256': item['sha256'], 'actual_sha256': actual.sha256, 'checked_at': stamp}
