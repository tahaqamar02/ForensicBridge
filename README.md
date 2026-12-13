# ForensicBridge (in development)

ForensicBridge is being developed as a DFIR-OGRE-based investigation platform. **It is not yet ready for operational evidence.** The MCP server, agent and frontend are incomplete. Fixture-validated DFIR-OGRE parser paths, deterministic timelines, and limited candidate correlations are available when the restricted native worker image is configured. See [progress](docs/PROGRESS.md), [capabilities](docs/CAPABILITIES.md) and [security notes](docs/SECURITY-NOTES.md).

## Current development API

Python 3.11 or later is required (3.12 is used and verified). On Linux, create a local environment with `python3 -m venv .venv` and install with `.venv/bin/python -m pip install '.[test]'` (omit `[test]` if the test dependencies are not needed). For a reproducible, fully pinned install that matches the verified test environment, instead run `.venv/bin/python -m pip install -r requirements.lock` followed by `.venv/bin/python -m pip install -e . --no-deps`; `requirements.lock` records the exact transitive versions under which the full suite passes. Configure a strong secret of at least 32 characters in the `FORENSICBRIDGE_API_TOKEN` environment variable, optionally set `FORENSICBRIDGE_DATA_DIR`, then run `.venv/bin/python -m forensicbridge`. The API binds only to `127.0.0.1:8765` and requires `Authorization: Bearer <token>`. Do not place the token in URLs, source files, or shared logs. This shared token is for a trusted local operator; it is not user identity or case authorization.

Run the unit and direct ASGI tests with `python -m unittest discover -s tests -v` in an environment with the package dependencies installed. Tests run on temporary synthetic files. The engine setup and fixture verification scripts are separate; see the capability inventory for the specific validated fixtures and integration limits.

## Local web application

Build the interface with `npm ci` and `npm run build` in `frontend/`, then run `scripts/run-local.sh` from the checkout after setting `FORENSICBRIDGE_API_TOKEN`. The launcher uses `FORENSICBRIDGE_PYTHON` if set, otherwise the checkout's `.venv/bin/python` if present, and otherwise `python3` on PATH. It serves the built interface and API at `http://127.0.0.1:8765/`. On first use, create a local investigator account from the sign-in page (Create an account), then sign in; the browser keeps the returned session token in session storage for that tab. User accounts are a local single-operator convenience and do not add per-user case authorization — every account, like the shared operator token, can reach all cases in the data directory. The `FORENSICBRIDGE_API_TOKEN` operator secret is still required to start the server and remains valid for the MCP server, the agent and scripts; it is no longer entered in the browser. The public interface shell and static assets contain no case data; API requests require the bearer token. Do not expose the loopback listener through an untrusted proxy. Configure the optional native image as described in [docs/OGRE.md](docs/OGRE.md).

When launching an installed package outside the checkout, set `FORENSICBRIDGE_UI_DIR` to the absolute path of a trusted frontend build containing `index.html` and `assets/`; the Python wheel does not bundle the frontend. Without a configured or discoverable checkout build, the process serves only the API. `FORENSICBRIDGE_PORT` changes the loopback port. For frontend development, `npm run dev` in `frontend/` still provides the Vite preview and proxies API calls to port 8765.

On Linux, `python3 scripts/run-private-local.py` is an alternative launcher that creates or reuses an owner-only application token at `~/.config/forensicbridge/local-api-token`, then starts the same loopback server. Open that file locally to enter the token in the browser; do not post it or the NVIDIA key in chat. Set `FORENSICBRIDGE_OGRE_IMAGE` to the trusted local worker image ID before launching to enable parser processing. The application token is separate from the NVIDIA model key. The launcher refuses an unsafe existing token file or directory and does not overwrite it.

The interface connects case and evidence management, fixture-validated parsing, artifact and timeline review, reporting, audit, MCP discovery and a bounded investigation agent. Some workflows and validation remain incomplete. The frontend is not yet a complete implementation of the supplied designs or workflows.

The authenticated `GET /api/reports/metrics` endpoint returns `total_exports`, `exports_last_7_days`, `last_exported_at`, and a scope note. Counts include recorded `report.exported` audit entries across cases in the configured local data directory. The seven-day window uses UTC; verify the audit chain separately through the audit verification endpoint. Interactive OpenAPI documentation is disabled on the local API.

The authenticated `GET /api/dashboard/activity` endpoint returns up to five recent case events from active cases, newest first. It selects substantive case, evidence, parser, investigation, finding and report actions from the audit log, excluding system and MCP tool-call noise. This is an activity overview, not a reconstructed evidence timeline.

The authenticated `GET /api/search?q=...` endpoint searches case titles/descriptions/IDs, evidence metadata, and indexed records from completed parser runs. Queries must contain 2–100 printable characters; it returns at most five matches for each category and does not return raw artifact JSON. Matching is ASCII case-insensitive substring matching. The header search opens the matching case, evidence item, or source record. Like the other local APIs, its shared bearer token grants access to all cases in the data directory.

The full route and request-schema inventory is in the [offline API reference](docs/API.md). The live interactive documentation routes are disabled.

The development MCP server and its current limitations are described in [docs/MCP.md](docs/MCP.md).

A preliminary, explicitly authorized MCP-client agent is described in [docs/AGENT.md](docs/AGENT.md). It can request specifically approved native parser operations, but cannot yet complete the full investigation workflow.

Experimental SRUM setup, scope, and limitations are documented in [docs/SRUM.md](docs/SRUM.md).

Native CLI worker setup and its validated scope are documented in [docs/OGRE.md](docs/OGRE.md).

For local container deployment, see [docs/DOCKER.md](docs/DOCKER.md). This runs the application in Docker and uses the host Docker socket for restricted worker containers; the socket gives the application broad host-daemon control and is suitable only for a trusted local operator.

A limited fixture evaluation, including live NVIDIA and two-artifact trials, is documented in [evaluation/README.md](evaluation/README.md). It does not replace broader human evaluation, representative incident datasets or independent security assessment.

Evidence registration accepts an optional investigator-supplied acquisition SHA-256. Evidence Explorer shows whether it matches the registration hash and preserves conflicting or corrected claims in an append-only history. Use **Verify** separately to hash the currently stored evidence. Hash claims and custody information are operator statements, not independently authenticated acquisition records.

Audit Logs supports case, system, action and text filters with sequence-based pagination. The authenticated `POST /api/audit/search` endpoint returns up to 200 entries per page and a `next_before` cursor. Its text and action matching are case-insensitive for ASCII characters. The legacy `GET /api/audit` returns at most the most recent 1,000 entries; use the search endpoint to reach older events. Search requests are read-only and are not appended to the audit chain.
