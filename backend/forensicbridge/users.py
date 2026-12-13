"""Local user accounts and session tokens.

Passwords are hashed with scrypt and a per-user random salt; only a SHA-256 hash
of each session token is stored. This is a local single-operator convenience, not
a hardened multi-tenant identity provider: it does not add per-user case
authorization, and every authenticated user can reach all cases in the data
directory, exactly as the shared operator token does.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from .store import Store, now

SESSION_TTL_HOURS = 12
USERNAME_RE = re.compile(r'[A-Za-z0-9_.-]{3,32}')


class Users:
    def __init__(self, store: Store):
        self.store = store
        with store.connect() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS users (
                  id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE,
                  password_hash TEXT NOT NULL, salt TEXT NOT NULL, created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS sessions (
                  token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id),
                  username TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions(user_id);
            ''')

    @staticmethod
    def _derive(password: str, salt_hex: str) -> str:
        return hashlib.scrypt(password.encode('utf-8'), salt=bytes.fromhex(salt_hex),
                              n=16384, r=8, p=1, dklen=32).hex()

    @staticmethod
    def _validate_credentials(username: str, password: str) -> str:
        username = username.strip()
        if not USERNAME_RE.fullmatch(username):
            raise ValueError('Username must be 3 to 32 characters: letters, digits, dot, underscore or hyphen')
        if not isinstance(password, str) or not 8 <= len(password) <= 200:
            raise ValueError('Password must be 8 to 200 characters')
        return username

    def has_users(self) -> bool:
        with self.store.connect() as db:
            return db.execute('SELECT 1 FROM users LIMIT 1').fetchone() is not None

    def register(self, username: str, password: str) -> dict:
        username = self._validate_credentials(username, password)
        salt = secrets.token_bytes(16).hex()
        password_hash = self._derive(password, salt)
        user_id = str(uuid4())
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('SELECT 1 FROM users WHERE username=? COLLATE NOCASE', (username,)).fetchone():
                raise ValueError('That username is already registered')
            db.execute('INSERT INTO users VALUES (?, ?, ?, ?, ?)', (user_id, username, password_hash, salt, now()))
            self.store._audit(db, 'user.registered', None, {'username': username})
        return self.login(username, password)

    def login(self, username: str, password: str) -> dict:
        username = username.strip()
        with self.store.connect() as db:
            row = db.execute('SELECT * FROM users WHERE username=? COLLATE NOCASE', (username,)).fetchone()
        # Derive a hash even when the user is absent so timing does not reveal existence.
        reference = row['password_hash'] if row else self._derive(password, '00' * 16)
        candidate = self._derive(password, row['salt']) if row else reference
        if row is None or not hmac.compare_digest(candidate, reference):
            raise ValueError('Invalid username or password')
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode('utf-8')).hexdigest()
        expires_at = (datetime.now(timezone.utc) + timedelta(hours=SESSION_TTL_HOURS)).isoformat()
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('INSERT INTO sessions VALUES (?, ?, ?, ?, ?)',
                       (token_hash, row['id'], row['username'], now(), expires_at))
            self.store._audit(db, 'user.login', None, {'username': row['username']})
        return {'token': token, 'username': row['username'], 'expires_at': expires_at}

    def validate_session(self, token: str) -> dict | None:
        if not token or len(token) > 512:
            return None
        token_hash = hashlib.sha256(token.encode('utf-8')).hexdigest()
        with self.store.connect() as db:
            row = db.execute('SELECT user_id, username, expires_at FROM sessions WHERE token_hash=?', (token_hash,)).fetchone()
        if row is None:
            return None
        try:
            if datetime.fromisoformat(row['expires_at']) <= datetime.now(timezone.utc):
                return None
        except ValueError:
            return None
        return {'user_id': row['user_id'], 'username': row['username']}

    def logout(self, token: str) -> None:
        if not token:
            return
        token_hash = hashlib.sha256(token.encode('utf-8')).hexdigest()
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT username FROM sessions WHERE token_hash=?', (token_hash,)).fetchone()
            db.execute('DELETE FROM sessions WHERE token_hash=?', (token_hash,))
            if row is not None:
                self.store._audit(db, 'user.logout', None, {'username': row['username']})
