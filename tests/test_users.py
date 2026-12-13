"""Tests for local user accounts, session tokens, and API authentication."""
import asyncio
import sys
import tempfile
import unittest
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend'))
from forensicbridge.store import Store
from forensicbridge.users import Users
from forensicbridge.api import create_app

TOKEN = 'operator-token-' + 'z' * 32


class UsersTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.users = Users(Store(Path(self.tmp.name) / 'db.sqlite3'))

    def test_register_login_session_logout(self):
        result = self.users.register('analyst_1', 'password12')
        self.assertEqual(result['username'], 'analyst_1')
        self.assertTrue(result['token'])
        self.assertEqual(self.users.validate_session(result['token'])['username'], 'analyst_1')
        again = self.users.login('ANALYST_1', 'password12')  # username is case-insensitive
        self.assertTrue(again['token'])
        self.users.logout(result['token'])
        self.assertIsNone(self.users.validate_session(result['token']))

    def test_wrong_password_and_duplicate_rejected(self):
        self.users.register('user.one', 'password12')
        with self.assertRaises(ValueError):
            self.users.login('user.one', 'wrongpassword')
        with self.assertRaises(ValueError):
            self.users.register('USER.ONE', 'password34')

    def test_credential_validation(self):
        for bad_user in ('ab', 'has space', 'x' * 33, 'bad/slash'):
            with self.assertRaises(ValueError):
                self.users.register(bad_user, 'password12')
        with self.assertRaises(ValueError):
            self.users.register('validname', 'short')

    def test_invalid_or_unknown_session_tokens(self):
        self.assertIsNone(self.users.validate_session(''))
        self.assertIsNone(self.users.validate_session('not-a-real-token'))
        self.assertIsNone(self.users.validate_session('x' * 600))

    def test_passwords_are_not_stored_in_plaintext(self):
        self.users.register('secretkeeper', 'plaintextpw9')
        with self.users.store.connect() as db:
            row = db.execute('SELECT password_hash, salt FROM users WHERE username=?', ('secretkeeper',)).fetchone()
        self.assertNotIn('plaintextpw9', row['password_hash'])
        self.assertEqual(len(row['password_hash']), 64)


class AuthApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.app = create_app(Path(self.tmp.name), TOKEN)

    def _run(self, coro):
        return asyncio.run(coro)

    def _client(self):
        return httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app), base_url='http://t')

    def test_full_auth_flow(self):
        async def flow():
            async with self._client() as c:
                self.assertEqual((await c.get('/api/cases')).status_code, 401)
                reg = await c.post('/api/auth/register', json={'username': 'inv1', 'password': 'password12'})
                self.assertEqual(reg.status_code, 201)
                session = reg.json()['token']
                self.assertEqual((await c.get('/api/cases', headers={'Authorization': f'Bearer {session}'})).status_code, 200)
                # The shared operator token still authenticates (MCP, agent, scripts).
                self.assertEqual((await c.get('/api/cases', headers={'Authorization': f'Bearer {TOKEN}'})).status_code, 200)
                self.assertEqual((await c.post('/api/auth/login', json={'username': 'inv1', 'password': 'nope'})).status_code, 401)
                login = await c.post('/api/auth/login', json={'username': 'inv1', 'password': 'password12'})
                self.assertEqual(login.status_code, 200)
                token2 = login.json()['token']
                me = await c.get('/api/auth/me', headers={'Authorization': f'Bearer {token2}'})
                self.assertEqual(me.json()['username'], 'inv1')
                await c.post('/api/auth/logout', headers={'Authorization': f'Bearer {token2}'})
                self.assertEqual((await c.get('/api/cases', headers={'Authorization': f'Bearer {token2}'})).status_code, 401)
        self._run(flow())

    def test_registration_rejects_bad_input(self):
        async def flow():
            async with self._client() as c:
                r = await c.post('/api/auth/register', json={'username': 'ab', 'password': 'password12'})
                self.assertEqual(r.status_code, 400)
                r = await c.post('/api/auth/register', json={'username': 'okname', 'password': 'short'})
                self.assertEqual(r.status_code, 400)
        self._run(flow())


if __name__ == '__main__':
    unittest.main()
