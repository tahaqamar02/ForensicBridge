# MCP server (development)

The independently launched stdio server exposes case and evidence inspection, integrity verification, fixture-validated parser operations, processing results, timelines and correlations. Use MCP tool discovery for the complete names, descriptions and input schemas. It uses `FORENSICBRIDGE_DATA_DIR` and optionally `FORENSICBRIDGE_OGRE_CONFIG_DIR` and `FORENSICBRIDGE_OGRE_EXECUTABLE`. The OS account launching the server can access all cases in that data directory; stdio is not a multi-user authorization boundary. Protect the directory and client configuration accordingly. No arbitrary shell execution is exposed. The configured native worker can process six fixture-validated individual artifact paths and selected registered EVTX/Prefetch items through native folder mode.

After installing this project into a virtual environment, launch with `python -m forensicbridge.mcp_server`. For MCP clients supporting stdio, configure the virtual environment's absolute Python path as the command, `-m`, `forensicbridge.mcp_server` as arguments, and the data/configuration paths as environment variables. Each client has its own configuration and trust workflow. The Python MCP SDK stdio client has been tested through actual tool calls. The configuration examples and their verification limits are described below.

Mapping inventory only reflects XML files present in the configured directory. It is not proof a parser supports a particular artifact. Health checks only establish whether the executable's `--help` returns success. Evidence verification checks the stored bytes against their registered hash and does not prove full forensic soundness.

The web management page launches an on-demand stdio session to inspect server metadata, enumerate tools and test engine status or mapping discovery. This demonstrates an actual MCP connection for those calls; it is not a network-hosted MCP service or proof that forensic processing works.

The management page also reads `GET /api/mcp/metrics`, which counts `mcp.invoked` audit entries in the local data directory by function and result and lists the latest recorded error types. The counters include calls from independent stdio clients using that directory; they do not measure parser accuracy or operations outside it. Refreshing server status invokes `engine_status` and adds one audited MCP call. The separate "Local CLI Available" indicator checks the application container's executable; the restricted worker image can be configured even when that indicator is false.

`list_zip_members` inspects a case-scoped registered ZIP; `import_zip_member` registers one eligible member as derived evidence with parent and member provenance. Those ZIP functions do not themselves run OGRE collection mode. The import changes case evidence and is intentionally not included in the agent's autonomous tool allowlist. ZIP bounds and limitations are documented in [OGRE.md](OGRE.md).

`process_folder` accepts a case ID, a host and 1–20 entries, each with an `evidence_id` and a parser of `evtx` or `prefetch`. All selected items must belong to that case. It invokes native folder mode once and returns one separately tracked run per item. It is not on the investigation agent's autonomous allowlist. Rebuild the worker image after upgrading; older images do not support this mode. See [OGRE.md](OGRE.md) for integrity checks, partial-failure behavior and limitations.

`process_orc_evtx` accepts a case-scoped registered unencrypted ORC 7z archive, host, ORC UUID and explicitly offset collection-start timestamp. It runs a fixed EVTX mapping through the updated restricted worker. The metadata values are investigator-supplied, and the tool does not consume user-supplied outcome paths or passwords. It is not on the agent's autonomous allowlist. Scope, fixture validation and limitations are documented in [OGRE.md](OGRE.md).

Parser calls share a two-worker advisory capacity limit per local data directory across API and MCP processes. A call made while both slots are held fails rather than queuing; retry after a worker completes. This is not a global Docker resource quota.

`get_evidence_acquisition_hashes` reads case-scoped investigator-supplied SHA-256 claims, while `record_evidence_acquisition_hash` explicitly appends a claim and its optional note. Each claim is compared with the original registration hash, not a current read of the stored file; use `verify_evidence` separately for current bytes. Claim history is retained and audited. The investigation agent may read claims after its existing external-data consent, but the write tool is not in its autonomous allowlist.

## External client configuration

Use a Python environment where ForensicBridge and its dependencies are installed; replace `/absolute/path/to/venv/bin/python` and `/absolute/path/to/forensicbridge-data` below. The data directory is the same directory used by the application. If running directly from an uninstalled checkout, add an absolute `PYTHONPATH` pointing to its `backend` directory to the environment. Use the configured `FORENSICBRIDGE_OGRE_IMAGE` for native container processing; configure the image and Docker separately as described in [OGRE.md](OGRE.md).

A client launching this server can read every case in its data directory and invoke its exposed tools, including tools that process evidence or add derived evidence or acquisition claims. Only connect clients and projects you trust. Each client may ask for project trust, server approval, or tool-call confirmation; retain those checks and review operations before authorizing them.

### Codex

Add a server entry to your Codex configuration using its supported MCP configuration mechanism. For example, the TOML entry has this shape:

```toml
[mcp_servers.forensicbridge]
command = "/absolute/path/to/venv/bin/python"
args = ["-m", "forensicbridge.mcp_server"]

[mcp_servers.forensicbridge.env]
FORENSICBRIDGE_DATA_DIR = "/absolute/path/to/forensicbridge-data"
FORENSICBRIDGE_OGRE_IMAGE = "sha256:REPLACE_WITH_CONFIGURED_IMAGE_ID"
```

Omit the image variable if parser processing is not configured. Restart the client as needed and inspect its discovered tools before attempting an investigation.

### Claude Code

From the trusted project directory, add a project-scoped server (the command writes that project's `.mcp.json`):

```sh
claude mcp add forensicbridge --scope project --transport stdio \
  -e FORENSICBRIDGE_DATA_DIR=/absolute/path/to/forensicbridge-data \
  -- /absolute/path/to/venv/bin/python -m forensicbridge.mcp_server
claude mcp get forensicbridge
```

If the CLI reports pending approval, approve the server in the client's normal project-trust flow before using it. Add `-e FORENSICBRIDGE_OGRE_IMAGE=sha256:YOUR_IMAGE_ID` before `--` when native processing is configured.

### Gemini CLI

From the trusted project directory, add a project-scoped server (the command writes `.gemini/settings.json` in that project):

```sh
gemini mcp add --scope project --transport stdio \
  -e FORENSICBRIDGE_DATA_DIR=/absolute/path/to/forensicbridge-data \
  forensicbridge /absolute/path/to/venv/bin/python -m forensicbridge.mcp_server
gemini mcp list
```

Gemini suppresses MCP servers in an untrusted folder. Use its normal folder-trust flow and then check the connection; do not treat a disabled entry as a successful connection. Add another `-e FORENSICBRIDGE_OGRE_IMAGE=sha256:YOUR_IMAGE_ID` when native processing is configured.

### Verification performed

On the installed Codex CLI 0.172.0, Claude Code 2.1.252 and Gemini CLI 0.58.0, isolated configuration checks accepted the respective command, arguments, environment and data directory. Codex app-server discovered 22 tools and directly invoked `list_cases` and `verify_evidence` against a synthetic case; the correct hash matched and a cross-case verification was rejected. Codex also invoked `process_ogre` on the public EVTX fixture and retrieved a source-linked record: the worker produced 123 records, the evidence hash remained unchanged, and the audit chain verified. This used an ephemeral thread, did not submit a model turn, and is not a model-driven investigation.

Claude Code connected using a local-scope entry in an isolated configuration directory. Gemini CLI connected after the isolated test workspace was trusted for that process. Those two checks establish connection, not tool invocation or model-driven investigation. The separate shared-project Claude entry remained pending its normal approval; an untrusted Gemini workspace initially disabled its project server. The independent Python MCP SDK integration tests exercise tool calls and parser operations. Client behavior and configuration syntax can change; consult the installed client's help if needed.

The web MCP Server page includes a read-only function runner for selected discovery, search and inspection tools. It displays each discovered input schema, accepts a JSON argument object and shows the tool-level `is_error` result. It uses a local stdio session and does not send results to the model. Verification updates the stored evidence verification status, and calls may append audit events. The current case ID is prefilled when applicable, but callers must supply and review the remaining parameters. Evidence-changing and processing functions remain in the dedicated case workflows. This runner is distinct from the investigation agent's model-controlled tool allowlist.

### Connecting to the running Docker application

For the local Docker deployment described in [DOCKER.md](DOCKER.md), a trusted stdio MCP client can launch the server inside the running application container. For example, a Codex TOML entry is:

```toml
[mcp_servers.forensicbridge]
command = "docker"
args = ["exec", "-i", "forensicbridge-app", "python", "-m", "forensicbridge.mcp_server"]
```

The container name must match the deployment, and the client account must have permission to use the local Docker daemon. Do not allocate a TTY: stdio carries the MCP protocol. The container must already be running. This connection does not use the web API token and can read all cases and invoke the server's exposed write and processing tools, subject to normal client approval; only configure trusted clients. Docker-daemon access itself is highly privileged.

A Python MCP SDK client was tested through `docker exec -i` against an isolated Docker instance without a model key. It discovered 22 tools, invoked `process_ogre` on the public EVTX fixture, retrieved the known event with source references, verified the evidence hash, and verified the audit chain. This validates the Docker stdio transport and that fixture; it does not establish that Claude or Gemini invoked the tool or that a model conducted the investigation.

The check can be repeated with `scripts/check-docker-no-model.py` using `--mcp-container` and the isolated container name, in addition to its loopback API URL, private test token file, pinned public EVTX fixture, output path and `--create-test-case` flag. It creates a test case and must be used against an isolated instance without a model key. The recorded result is in [docker-mcp-no-model-results.json](../evaluation/docker-mcp-no-model-results.json).
