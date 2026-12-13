# Case selection race regression check

This optional browser check uses a disposable local data directory. It delays real case evidence and custody responses and uses synthetic correlation responses to verify that changing the selection does not let old responses replace the current view. It does not contact a model provider.

Build the frontend and install the project dependencies. Install Playwright separately and provide `PLAYWRIGHT_MODULE` if it is not resolvable from this checkout; set `CHROMIUM_PATH` if Playwright's Chromium is not installed in its usual location. From the project root, using a shell with Python and Node available:

```sh
npm --prefix frontend run build
fb_test_root=$(mktemp -d)
export FB_TEST_DATA_DIR="$fb_test_root"
export FORENSICBRIDGE_API_TOKEN=testing-only-token-12345678901234567890
PYTHONPATH=backend python scripts/setup-case-switch-fixture.py "$fb_test_root"
FORENSICBRIDGE_DATA_DIR="$fb_test_root" FORENSICBRIDGE_PORT=18766 PYTHONPATH=backend python -m forensicbridge &
fb_test_server=$!
# Wait for the loopback server to be ready before running the browser check.
node scripts/check-case-switch.cjs
kill "$fb_test_server"
```

The setup script refuses a nonempty directory. The test defaults to `http://127.0.0.1:18766`; set `FB_TEST_BASE_URL` if using another port. Stop the test server and remove the disposable directory when finished. The test fixture contains no actual case data.

The separate `scripts/check-system-status.cjs` browser check can be run against a disposable local server to exercise its actual MCP status endpoint and simulate status failures in the browser. Start the server with a test token as above, using port 18767, then run:

```sh
node scripts/check-system-status.cjs
```

It uses the same optional `PLAYWRIGHT_MODULE`, `CHROMIUM_PATH`, `FORENSICBRIDGE_API_TOKEN`, and `FB_TEST_BASE_URL` environment variables. Its default URL is `http://127.0.0.1:18767`.
