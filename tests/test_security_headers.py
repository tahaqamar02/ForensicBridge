"""Browser and API response headers for the local investigation UI."""
import asyncio
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend'))


class SecurityHeadersTests(unittest.TestCase):
    def test_api_and_ui_headers(self):
        from httpx import ASGITransport, AsyncClient
        from forensicbridge.api import create_app

        async def check(root: Path):
            ui = root / 'ui'
            (ui / 'assets').mkdir(parents=True)
            (ui / 'index.html').write_text('<html><body>ForensicBridge</body></html>')
            app = create_app(root / 'data', 'test-token-' * 4, ui_dir=ui)
            async with AsyncClient(transport=ASGITransport(app=app), base_url='http://localhost') as client:
                for headers, expected in (({}, 401), ({'Authorization':'Bearer ' + 'test-token-' * 4}, 200)):
                    response = await client.get('/api/health', headers=headers)
                    self.assertEqual(response.status_code, expected)
                    self.assertEqual(response.headers['cache-control'], 'no-store')
                    self.assertEqual(response.headers['x-content-type-options'], 'nosniff')
                    self.assertEqual(response.headers['referrer-policy'], 'no-referrer')
                    self.assertEqual(response.headers['x-frame-options'], 'DENY')
                shell = await client.get('/')
                self.assertEqual(shell.status_code, 200)
                self.assertEqual(shell.headers['cache-control'], 'no-store')
                self.assertIn("script-src 'self'", shell.headers['content-security-policy'])
                self.assertIn("frame-ancestors 'none'", shell.headers['content-security-policy'])

        with tempfile.TemporaryDirectory() as directory:
            asyncio.run(check(Path(directory)))
