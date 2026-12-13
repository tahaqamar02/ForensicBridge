# ForensicBridge — User Manual

A practical guide to running an investigation end-to-end. ForensicBridge is a **local, single-operator Windows digital-forensics tool**. You register evidence into a case, a restricted DFIR-OGRE worker parses it into structured records, and you review a timeline, correlations, logon sequences and (optionally) an AI-assisted investigation, then export a report with a verifiable audit trail.

---

## 1. What kind of cases this tool handles

ForensicBridge analyses **individual Windows forensic artifacts** — the kind collected from a Windows host during an incident. It does **not** analyse raw disk images, memory dumps, network captures, PDFs, Office documents, or arbitrary files. Give it the specific artifact files below.

### Supported file types and the parser each needs

| Parser name (`parser`) | What to upload | Typical filename | What you get |
| --- | --- | --- | --- |
| `evtx` | A Windows Event Log | `*.evtx` | Windows events (logons, log-clear, services…) |
| `prefetch` | A Prefetch file | `*.pf` | Program execution records |
| `srum` | The SRUM database | `SRUDB.dat` | Application/network resource-usage timeline |
| `firefox_history` | Firefox history DB | `places.sqlite` | Browser history |
| `registry_search` | NTUSER registry hive | `NTUSER.DAT` | WordWheelQuery (Explorer search terms) |
| `ntfs_info` | A DFIR-ORC NTFSInfo CSV | `NTFSInfo*.csv` | NTFS file-system metadata rows |

Two additional OGRE modes:

- **Folder collection** — process 1–20 registered **EVTX and/or Prefetch** items from one host together.
- **ORC (`orc-evtx`)** — one unencrypted DFIR-ORC `.7z` archive, event-log mapping only.

### Built-in parsers (no engine image required)

These formats are handled by ForensicBridge's own parsers (not DFIR-OGRE) and work
even when no worker image is configured. Choose them under **Built-in Evidence
Parsers** on the Artifacts page, or `POST /api/cases/{id}/processing/local`.

| Parser name (`parser`) | What to upload | Typical filename | What you get |
| --- | --- | --- | --- |
| `pcap` | A network packet capture | `*.pcap`, `*.pcapng` | Packet metadata: time, src/dst IP, ports, protocol, TCP flags |
| `disk_image` | A **raw** disk image | `*.dd`, `*.raw`, `*.img` | Partition table (MBR/GPT) with type, size and filesystem hint |
| `lnk` | A Windows shortcut | `*.lnk` | Target path, MAC timestamps, size, arguments |
| `memory` | A memory image | `*.raw`, `*.mem`, `*.dmp`, `SRUDB`-style dumps | Format triage: dump type, size, header fields |

Notes and limits for built-in parsers:

- **PCAP** reads packet/transport metadata only — payloads are never stored.
- **Disk images** must be **raw**. Container formats (E01/EWF, qcow2, VMDK) are
  rejected with guidance to convert to raw first. It reads the partition layout and
  detects filesystem types; it does **not** mount or extract files.
- **Memory** does **format triage** (identify the dump type and size). Deep analysis
  (process/network listing) additionally needs **Volatility 3** plus symbol tables
  matching the captured OS; the Settings/capabilities view reports availability.
- These run in a resource-limited subprocess, not an OS sandbox — use trusted or
  synthetic test material.

> Each file must be the **real artifact**, not a screenshot or export of it. An `.evtx` opened and "saved as" from Event Viewer is still fine; a `.txt` dump of it is not.

---

## 2. Sample files to test with (you already have these)

Real, public forensic samples are already cached on this machine at
`~/.cache/forensicbridge-fixtures/`. Use any of them to confirm the tool works:

| File on disk | Upload with parser | Expected result |
| --- | --- | --- |
| `kerberos_pwd_spray_4771.evtx` | `evtx` | 12 records (Kerberos pre-auth failures + log clear) |
| `security.evtx` | `evtx` | ~2,261 Windows Security events |
| `logontype2.evtx` | `evtx` | Interactive logon events |
| `windows/tests/data/srum/SRUDB.dat` | `srum` | 2,355 records (1,660 timeline rows) |
| `windows/tests/data/prefetch/W10-22H2/CMD.EXE-6D6290C5.pf` | `prefetch` | 5 records |
| `windows/tests/data/sqlite/firefox_places.sqlite` | `firefox_history` | 21 records |
| `windows/tests/data/hive/NTUSER_WORD_WHEEL_QUERY.dat` | `registry_search` | 2 records |
| `windows/tests/data/csv/NTFSInfo.csv` | `ntfs_info` | 3 records |
| `SampleOrc.7z` | ORC mode | 22 Windows events |

**Where to get more real samples (public, authorized):**
- **EVTX-ATTACK-SAMPLES** — https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES (hundreds of real `.evtx` attack logs). Download any `.evtx` and upload it with the `evtx` parser.
- **ANSSI DFIR-OGRE test data** — the upstream engine's own `tests/data` (SRUM, Prefetch, hive, CSV samples).

> Use only synthetic or **authorized** evidence. This tool is for lab, coursework and authorized testing — it is not hardened for real operational evidence or multi-user use.

---

## 3. Starting the tool

The application serves the web UI and API together on loopback only.

```bash
cd "<project root>"
export FORENSICBRIDGE_API_TOKEN="<a strong token of 32+ characters>"
export FORENSICBRIDGE_OGRE_IMAGE=sha256:f311734f09dad6a389d08ec97671d5d131b3ac6e1d795e99c442eb3300b0de7f
export FORENSICBRIDGE_SRUM_IMAGE=sha256:519c4d67d4a2f9e5f9c68724ba7f6611386da13679308b0dfe42fc71c4636d4f
scripts/run-local.sh
```

Then open **http://127.0.0.1:8765** and paste the token to connect (it is kept only in that browser tab).

- The two `sha256:` image IDs are the pre-built DFIR-OGRE and SRUM worker containers; **without them set, parsing is disabled** and you can only manage cases/evidence.
- The AI agent is optional and needs a model credential (NVIDIA key) — see §8. Everything except the AI step works without it.
- Docker must be running (the parser executes inside a restricted container).

---

## 4. The workflow, step by step

### Step 1 — Create a case
Go to **Cases → New Case**. Give it a title and description. Everything else is scoped to the selected case.

### Step 2 — Register evidence
Open **Evidence**, select your case, and upload one artifact file.
- Set **Category** to the parser you'll use (e.g. `evtx`), and optionally **Host**, **Source** and an **Acquisition SHA-256** claim.
- On upload the tool copies the file, computes its **SHA-256**, and records it. Use **Verify** any time to re-hash the stored bytes and confirm integrity.

### Step 3 — Process (parse) the evidence
In the **Artifacts / Evidence** view, choose the parser matching the file (table in §1) and run it. A restricted container (network-disabled, read-only input, resource-limited) parses the file and indexes the records. The run shows **completed** with a **record count**, or **failed** with an error.

### Step 4 — Review the parsed records
Open **Artifacts**. You can filter by data type, host, time, event ID or record number, inspect any record's exact source JSON, and add investigator notes/tags. Export selected records as JSON or CSV.

### Step 5 — Timeline
Open **Timeline**. It shows a chronological, UTC-normalized event chart and table built from supported timestamp fields, plus a **Windows logon-sequence review** (flags 3+ failed logons followed by a success for the same account/IP). Click any event to see its source record. Export the timeline as JSON/CSV.

### Step 6 — Correlations
In **Timeline / Related Artifacts**, pick a record to see other records sharing host, SID, filename, path or URL. These are **investigative leads**, not proof of identity or malice.

### Step 7 — AI investigation (optional)
Open the **Investigation** page. Requires an explicit consent checkbox (data goes to the external model) and, for new parsing, per-operation approvals. See §7 for how to write a good objective. The agent returns **candidate findings** citing specific records; they are always marked **pending human review**.

### Step 8 — Findings & review
Add or accept findings, cite supporting/contradictory records, and classify them. AI candidates must pass a source-review step before you confirm them.

### Step 9 — Report
Open **Reports → New Report**. It freezes an immutable snapshot (evidence, hashes, findings, timeline totals, custody, AI-run summary, limitations). Export as **JSON, CSV or PDF**.

### Step 10 — Audit
**Audit Logs** records every action in a SHA-256-linked chain. Use **Verify** to detect tampering, and export a checkpoint for independent retention.

---

## 5. Which parser for which file (quick reference)

- `.evtx` → **evtx**
- `.pf` → **prefetch**
- `SRUDB.dat` → **srum**
- `places.sqlite` (Firefox) → **firefox_history**
- `NTUSER.DAT` → **registry_search**
- `NTFSInfo*.csv` (from DFIR-ORC) → **ntfs_info**
- A `.7z` DFIR-ORC collection → **ORC mode**

Wrong parser for a file → the run fails. That is expected; re-run with the correct parser.

---

## 6. If something doesn't parse

- **"Parser image not configured"** → set `FORENSICBRIDGE_OGRE_IMAGE` / `FORENSICBRIDGE_SRUM_IMAGE` before launch (§3).
- **Run fails immediately** → wrong parser for the file, or the file is corrupt/not a real Windows artifact.
- **Docker errors** → confirm `docker ps` works and the daemon is running.
- **Unsupported file** (disk image, memory dump, PCAP, PDF, screenshot) → not handled by design; convert/collect the specific Windows artifact instead.

---

## 7. Writing a good AI-investigation objective

The agent has a limited number of **tool-use steps** (max 8). A vague objective like *"analyze it"* makes it wander and hit the limit with no findings (`limit_reached`). A focused objective finishes with cited findings (`awaiting_review`).

**Reusable objective — paste for any case:**

> Review the parsed records in this case and identify security-relevant activity. Prioritise authentication failures and successes (4625, 4624, 4771, 4768), account changes, privilege use, security-log clearing (1102), service/scheduled-task creation, and process execution. First search records by data type to see what exists, then query the specific event types present — do not fetch records one at a time unless confirming a finding. For each finding give the event ID, timestamp, account, source host/IP where available, and cite the exact record ID. State only what the records show and list anything you could not determine. Produce your structured findings before the step limit.

Keep the step limit at **8** in Settings. The more specific the target, the fewer steps wasted.

---

## 8. Model credential for the AI step (optional)

Provide an NVIDIA key as the `NVIDIA_API_KEY` environment variable or in an owner-only file at `~/.config/forensicbridge/nvidia-api-key` (mode `600`). Then use **Settings → Test Model Connection** (sends only a synthetic prompt) to confirm connectivity before running an investigation. The manual forensic workflow (steps 1–6, 9, 10) works fully **without** any model key.

---

## 9. Limits — what this tool is NOT

- Not for raw disk images, memory dumps, or packet captures.
- Not multi-user: the token is a shared local operator secret, not a per-user login or case authorization.
- Not independently security- or forensically-certified; hash matches show matching bytes, not acquisition provenance.
- AI findings are leads for human review, never conclusions.

Use synthetic or authorized test material only.
