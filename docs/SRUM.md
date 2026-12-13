# Experimental SRUM processing

ForensicBridge can run the pinned DFIR-OGRE Windows `Srum` plugin against a registered SRUM ESE database using a local Docker image. This is a narrow verified path: it invokes upstream plugin code and the DFIR-OGRE common runtime directly, not the complete OGRE CLI. Other artifact categories and collection processing are not yet supported by this worker.

## Build and configure

Build the upstream common runtime and install it and `libesedb-python` into a Python 3.12 environment, and obtain the pinned upstream Windows and common checkouts. `scripts/engine-overrides.txt` records the currently selected upstream commits. Once those components are available, build the worker image with:

```sh
scripts/build-srum-image.sh WINDOWS_CHECKOUT COMMON_CHECKOUT PYTHON_312_SITE_PACKAGES
```

The script checks the two checkout commit IDs and prints the local Docker image ID. It copies the supplied installed runtime and libesedb binary; the operator must ensure those binaries were built from the intended sources and validate the resulting image. A matching image ID makes a configured image immutable, but does not establish that it is trustworthy. The image includes the upstream license files. The upstream Python base image is digest-pinned. Transitive build dependencies are not fully locked.

Set `FORENSICBRIDGE_SRUM_IMAGE` to the printed `sha256:...` image ID in the API and MCP server environment. With no image configured, processing is disabled. Start the application normally. Register an appropriate SRUM database, select it under Artifact Explorer, provide a host identifier, and run the parser. The MCP server exposes `process_srum`, `list_processing_runs` and `search_artifact_records` independently of the web application. The agent may inspect completed records; its separately configured native OGRE worker can be invoked only for operations explicitly approved for the run.

For local validation using an authorized upstream fixture, set `FORENSICBRIDGE_TEST_IMAGE` to the image ID and `FORENSICBRIDGE_TEST_SRUM_FIXTURE` to the upstream `tests/data/srum/SRUDB.dat` path, then run `python -m unittest discover -s tests -v` in the application environment. The fixture's expected SHA-256 is `fb3b913c8a94fae7d73f6d5641af9dd1a0040133744e07927082214a436d5c00`.

## Boundaries and limitations

The worker runs with Docker networking disabled, a read-only container filesystem, a read-only evidence bind mount, dropped capabilities, `no-new-privileges`, a non-root user where the host process is non-root, CPU/memory/PID limits, a 64 MiB per-file limit, and a 120 second timeout. The original stored copy is hashed before and after processing. A mismatch or parser failure prevents indexing; failed derived output is retained for investigation. Output indexing is bounded by line, record and total-size limits. Records are linked to the case, evidence ID, run ID, output filename and line. Raw parsed fields are untrusted data.

Docker is a defense layer, not a guarantee against malicious evidence or a substitute for protected evidence storage. The worker output tmpfs and transfer have per-run size limits, but retained results and separate workspaces have no aggregate quota; a failed forced container cleanup requires operator attention. Rebuild the legacy SRUM image after the bounded-output protocol change. Evidence may be modified by privileged host processes; hash checks are not a full chain of custody. Existing controls do not provide multi-user authorization. Large valid outputs may exceed the configured limits and fail. Audit-chain integrity requires separately retained checkpoints. Do not use this development build for operational evidence without independent validation and appropriate infrastructure controls.
