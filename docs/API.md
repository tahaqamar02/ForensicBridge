# Local API reference

ForensicBridge serves its local HTTP API on `http://127.0.0.1:8765` by default. The Docker launcher binds that port to loopback. Every API route requires `Authorization: Bearer <token>`, including health and search. The token is shared by a trusted local operator and grants access to every case in the configured data directory; it is not a per-user identity or authorization system. Keep the listener and token private.

The [offline OpenAPI schema](openapi.json) lists all current paths, methods, parameters, request bodies and response models. The live `/docs` and `/openapi.json` routes are disabled. Regenerate the snapshot after changing routes with `.venv/bin/python scripts/export-api-schema.py` from the project root. The export creates only a temporary empty database and uses a synthetic token; it makes no model request.

| Workflow | Main endpoints |
| --- | --- |
| Case management | `GET/POST /api/cases`, `GET/PUT /api/cases/{case_id}`, case assets and their status routes |
| Evidence and provenance | Case evidence list/upload, evidence metadata, preview, integrity verification, acquisition-hash history, custody, derived evidence and ZIP member routes |
| Parsing and artifacts | Processing capabilities, case processing runs, parser and folder/ORC operations, artifact search/detail/annotations/export, output integrity checks |
| Timeline and correlation | Case timeline, activity, logon sequences, timeline export/rebuild and correlation routes |
| Investigation agent | Case investigation start/list/detail/stop routes and recorded run events |
| Reporting and audit | Case report generation, review and export; report metrics; audit search, chain verification and checkpoint routes |
| Status and configuration | Health, MCP status/tools/metrics, model status/configuration/connectivity and recovery scan |
| Header search | `GET /api/search?q=...` for bounded case, evidence and completed-record results |

JSON endpoints return error details with HTTP status codes such as 400 for invalid input, 401 for missing or invalid authentication, 404 for missing records and 409 for storage conflicts. Evidence upload and report exports use their documented non-JSON request or response formats. The generated schema is the route inventory; endpoint limitations, forensic scope and security boundaries are described in [CAPABILITIES.md](CAPABILITIES.md), [MCP.md](MCP.md), [AGENT.md](AGENT.md), and [SECURITY-NOTES.md](SECURITY-NOTES.md).
