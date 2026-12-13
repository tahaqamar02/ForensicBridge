# Processing-run navigation check

This optional Chromium check creates a disposable case, processes the upstream EVTX and Prefetch fixtures in native folder mode, and checks run-specific navigation, pagination and case switching. It requires the pinned Windows plugin checkout, a built folder-capable worker image, the Python dependencies, Node and Playwright. Build the frontend first. Set `PLAYWRIGHT_MODULE` or `CHROMIUM_PATH` if Playwright or its Chromium are not available in their usual locations.

From the project root, with a Python environment containing ForensicBridge dependencies:

```sh
npm --prefix frontend run build
fb_test_root=$(mktemp -d)
export FB_TEST_DATA_DIR="$fb_test_root"
export FORENSICBRIDGE_API_TOKEN=testing-only-token-12345678901234567890
PYTHONPATH=backend python scripts/setup-run-filter-fixture.py "$fb_test_root" \
  --windows-dir /path/to/dfir-ogre-plugin-windows \
  --image sha256:REPLACE_WITH_LOCAL_IMAGE_ID
FORENSICBRIDGE_DATA_DIR="$fb_test_root" FORENSICBRIDGE_PORT=18769 \
  FORENSICBRIDGE_OGRE_IMAGE=sha256:REPLACE_WITH_LOCAL_IMAGE_ID \
  PYTHONPATH=backend python -m forensicbridge &
fb_test_server=$!
# Wait for the loopback server to be ready before running the browser check.
node scripts/check-run-filter.cjs
kill "$fb_test_server"
```

The setup refuses a nonempty data directory. The browser test creates another case in the test directory, so do not point it at production data. It defaults to `http://127.0.0.1:18769`; set `FB_TEST_BASE_URL` to use another port. Stop the server and remove the disposable directory after testing.

The same disposable fixture can test the dashboard. Start its server on port 18770, then run `node scripts/check-dashboard.cjs` with the same environment variables. The check adds a synthetic finding to the disposable case, verifies the 123 EVTX and 5 Prefetch counts and navigates to the Prefetch records. Set `FB_SCREENSHOT` to a writable path to save a full-page screenshot.

The same disposable fixture can test report presentation. Start its server on port 18774, then run `node scripts/check-report-preview.cjs` with the same environment variables. The check adds a synthetic finding, generates and approves a report, verifies the readable and raw snapshot views, checks recent report activity, and downloads JSON. Set `FB_SCREENSHOT` to a writable path to save a full-page screenshot. Do not run the check against production data.
