# ForensicBridge — The Complete Guide (for a brand-new person)

This guide explains **everything** about ForensicBridge in simple words: what it is,
what it does, the forensic engine it uses, how the MCP server works, how the AI agent
works and how far it goes, what every page and every endpoint does, and a full
step-by-step manual to use it from scratch. No prior knowledge needed.

---

## Table of contents
1. [What is ForensicBridge? (the big picture)](#1-what-is-forensicbridge-the-big-picture)
2. [The forensic engine we use: DFIR-OGRE](#2-the-forensic-engine-we-use-dfir-ogre)
3. [The four parts of the system (architecture)](#3-the-four-parts-of-the-system-architecture)
4. [The MCP server — what it is and how it works](#4-the-mcp-server--what-it-is-and-how-it-works)
5. [The AI agent — how it works and how far it goes](#5-the-ai-agent--how-it-works-and-how-far-it-goes)
6. [Every page explained (and the endpoints behind it)](#6-every-page-explained-and-the-endpoints-behind-it)
7. [Which evidence types it understands](#7-which-evidence-types-it-understands)
8. [Step-by-step manual for a new user](#8-step-by-step-manual-for-a-new-user)
9. [How it keeps evidence trustworthy (security & integrity)](#9-how-it-keeps-evidence-trustworthy-security--integrity)
10. [Full list of every API endpoint](#10-full-list-of-every-api-endpoint)
11. [Honest limitations](#11-honest-limitations)
12. [Glossary of terms](#12-glossary-of-terms)

---

## 1. What is ForensicBridge? (the big picture)

Imagine a computer was hacked. Before and during the hack, Windows quietly wrote down
notes about what happened — which programs ran, who logged in, which websites were
visited, what files were touched. These notes are called **artifacts** (log files,
prefetch files, registry files, etc.).

A **digital forensic investigator** collects these artifacts and reads them to answer
questions like: *Who got in? When? What did they do? Did they try to hide their tracks?*

Doing this by hand is slow, and it is dangerously easy to accidentally change a file —
which would ruin it as evidence.

**ForensicBridge is a local tool that makes this whole job easier and safer.** In one
sentence:

> You give it a Windows evidence file. It safely reads it, tells you what happened on
> that computer, builds a timeline, finds connections, and keeps tamper-proof proof that
> nothing was changed — and an AI assistant can help, under strict human control.

**Key facts:**
- It runs **only on your own computer** (not the cloud). The web address is
  `http://127.0.0.1:8765`, which means "this machine only."
- It is for **learning / authorized testing**, using synthetic or authorized sample
  evidence. It is not certified for real court use yet.
- It was built as a **7th-semester Digital Forensics project**.

---

## 2. The forensic engine we use: DFIR-OGRE

ForensicBridge does **not** re-invent how to read Windows files. Instead it uses a
trusted, existing open-source forensic engine called **DFIR-OGRE**, made by **ANSSI**
(the French government's national cyber-security agency).

Think of it like this: **DFIR-OGRE is the "engine" (like a car engine) that actually
reads the raw Windows files and turns them into clean, structured data.** ForensicBridge
is the "car" built around that engine — it adds the steering wheel, dashboard, seatbelts
and everything an investigator needs: case management, a web interface, safety checks,
an audit trail, reports and an AI helper.

**Why wrap an engine instead of writing our own?** Because a trusted, community-tested
parser is far more reliable than a hand-written one, and forensic evidence must be
parsed correctly.

**Important safety detail:** the DFIR-OGRE engine runs **inside a locked-down Docker
container** — a sealed box with **no internet, read-only access to the evidence, and
limited memory/CPU/time**. This way, even if an evidence file is malicious, it cannot
harm your computer.

For a few evidence types that DFIR-OGRE does **not** handle (network captures, disk
images, shortcuts, memory images), ForensicBridge adds its **own small built-in
parsers** that run in a separate, resource-limited mini-process.

---

## 3. The four parts of the system (architecture)

ForensicBridge is made of four pieces that all run on your machine:

```
   ┌──────────────────────────────────────────────────────────┐
   │  1. WEB INTERFACE (what you see in the browser)           │
   │     Dashboard, Cases, Evidence, Artifacts, Timeline, etc. │
   └───────────────────────────┬──────────────────────────────┘
                               │  (asks questions over HTTP)
   ┌───────────────────────────▼──────────────────────────────┐
   │  2. APPLICATION SERVER (the "brain", Python/FastAPI)      │
   │     Handles cases, hashing, parsing, timelines, reports   │
   └──────────┬───────────────────────────┬───────────────────┘
              │                            │
   ┌──────────▼──────────┐      ┌──────────▼───────────────────┐
   │ 3. PARSER WORKERS    │      │ 4. STORAGE + AUDIT            │
   │   DFIR-OGRE in a      │      │   SQLite database +           │
   │   sealed Docker box   │      │   tamper-proof audit chain    │
   └──────────────────────┘      └───────────────────────────────┘

   PLUS two helpers that sit beside the brain:
     • MCP SERVER  — a safe "menu of tools" other programs/AI can use
     • AI AGENT    — an assistant that uses that menu to investigate
```

In plain words:
1. **Web interface** — the screens you click on. It never stores evidence itself; it
   just shows what the brain tells it.
2. **Application server (the brain)** — does the real work: creates cases, copies and
   hashes evidence, tells the engine to parse, builds timelines, writes reports, and
   records every action.
3. **Parser workers** — the sealed Docker boxes where DFIR-OGRE actually reads the files.
4. **Storage + audit** — a local database file that holds all your case data, plus a
   special "audit chain" that detects if anyone tampered with the history.

---

## 4. The MCP server — what it is and how it works

### What is MCP?
**MCP = Model Context Protocol.** It is a standard "language" that lets other programs
(and AI assistants) talk to a tool in a safe, structured way. Instead of giving a program
full control of your computer, you give it a **fixed menu of safe actions** it is allowed
to do. That menu is what the MCP server provides.

**Analogy:** Think of a restaurant. You (or an AI) can order only the dishes on the
**menu** — you cannot walk into the kitchen and do whatever you want. The MCP server is
that menu. There is **no "run any command" dish** on it.

### How our MCP server works (step by step)
1. A client (an AI agent, or an external tool like Claude Code / Codex) **starts the MCP
   server** as a small background program and talks to it over a simple pipe (called
   "stdio").
2. The client asks: *"What tools do you have?"* The server replies with its menu of
   **23 tools** (listed below).
3. The client **calls a tool** with some inputs (for example: "search records in case X
   for event 4625").
4. The server checks the request is valid and **case-scoped** (it can only touch the case
   you named), does the work, and returns a clean, structured answer.
5. Every call is **written into the audit log**, so there is a record of what was done.

### The 23 tools on the menu (grouped by purpose)

**Discovery / status (read-only):**
- `engine_status` — is the parser engine available?
- `list_mappings` — which Windows artifact mappings the engine knows about.
- `list_cases` — list the cases.

**Evidence (read-only + hash claims):**
- `list_case_evidence` — list evidence in a case.
- `search_case_evidence` — search evidence by text.
- `verify_evidence` — re-hash stored evidence to prove it is unchanged.
- `get_evidence_custody` — chain-of-custody history.
- `get_evidence_acquisition_hashes` — recorded acquisition-hash claims.
- `record_evidence_acquisition_hash` — add an investigator hash claim.
- `list_zip_members` / `import_zip_member` — look inside a ZIP and import one file.

**Processing (actually runs parsers):**
- `process_srum` — parse an SRUM database (legacy worker).
- `process_ogre` — run one DFIR-OGRE parser (evtx, prefetch, etc.).
- `process_folder` — parse several EVTX/Prefetch items together.
- `process_orc_evtx` — parse event logs from a DFIR-ORC `.7z` archive.
- `process_local` — run a built-in parser (pcap, disk image, lnk, memory).
- `list_processing_runs` — list past parser runs.

**Analysis (read-only):**
- `search_artifact_records` — search the parsed records.
- `get_artifact_record` — fetch one full record.
- `get_timeline` — the chronological event list.
- `get_logon_sequences` — the brute-force-logon detection.
- `get_correlations` — records that share a host/IP/file/etc.
- `list_case_findings` — the human/AI findings.

**Safety:** the menu has **no tool that runs arbitrary commands**. Dangerous details
(like internal file paths) are stripped from error messages before they leave the server.

### Who can use the MCP server?
- The **AI agent** inside ForensicBridge (its main user).
- **External trusted clients** you set up yourself (Claude Code, Codex, Gemini CLI). They
  launch the same server and get the same safe menu. Giving a client access means that
  client can read all cases in the data directory, so only connect trusted ones.

---

## 5. The AI agent — how it works and how far it goes

The AI agent is an **optional assistant** that can investigate a case for you using the
MCP menu. It is powered by a real large language model (by default **NVIDIA Nemotron**).

### How it works, step by step
1. **You write an objective** (a question), for example: *"Find failed Kerberos logons
   and any log clearing, and cite the records."*
2. **You give two separate permissions** (very important):
   - a checkbox to **allow sending data to the AI provider** (because the model runs on
     NVIDIA's servers, not your machine), and
   - optional **parser approvals** — each one lets the agent run exactly one parser on
     exactly one evidence item (single-use).
3. **The agent makes a plan.** It first asks the MCP server for a short case inventory,
   then asks the model for a short step-by-step plan.
4. **The agent works the case.** In a loop (bounded to a small number of "tool steps",
   1–8), the model chooses one safe MCP tool at a time — search records, read a record,
   check the timeline, run an approved parser — and the agent runs it and feeds the
   result back to the model.
5. **The agent proposes findings.** At the end it asks the model for a structured answer:
   a summary plus **candidate findings**, each citing specific record IDs.
6. **A human must review.** Candidate findings are **never** accepted automatically. They
   are marked "pending AI interpretation." You open each one, look at the real cited
   records yourself, and decide to accept, reject, or edit it.

### The safety rails (why it can be trusted more)
- **Two consent gates** (data egress + per-operation parser approval), both required.
- The agent can only use the **safe MCP menu**, and only on the **selected case**.
- **Citations must be real:** a finding can only cite a record the agent actually
  received from a tool. The model cannot "invent" a record ID.
- **Over-claiming is caught:** if the model writes a broad claim like *"no evidence of
  anything in the entire dataset"* or *"all records show X"* without scoping it to the
  records it actually saw, that claim is flagged for review or the candidate is dropped.
- **It can be stopped**, and if the program crashes mid-run, that run is marked
  "interrupted" (never silently replayed).

### How far does it go? (honest level)
- It **works**: in real tests it correctly found the known malicious events in a Kerberos
  password-spray sample and cited the exact records.
- It is **a helper, not a replacement** for an investigator. It can still make mistakes
  or over-generalize, which is exactly why **every output requires human review**.
- It handles **bounded, focused objectives** well. It is not a fully autonomous
  investigator that can run an entire complex case end-to-end on its own.

**If you do not configure an AI key, everything else in the tool still works** — the AI
agent is just one optional feature.

---

## 6. Every page explained (and the endpoints behind it)

The web app has these pages in the left sidebar. For each, here is what it is for, what
you can do, and the main API endpoints it uses behind the scenes.

### 🏠 Dashboard
**Purpose:** a quick overview of everything.
**You see:** counts (active cases, evidence items, integrity-verified, pending findings),
a list of active investigations, an evidence-integrity summary, a recent-activity
timeline, artifact categories, recent findings, and a system-status card.
**Endpoints:** `GET /api/cases`, `GET /api/dashboard/activity`, `GET /api/audit/search`,
`GET /api/model`, `GET /api/processing/capabilities`, `GET /api/mcp/status`,
`POST /api/recovery/scan` (the "Check Interrupted Work" button).

### 📁 Cases
**Purpose:** create and manage investigation cases (a "case" is one investigation).
**You can:** create a new case, pick a case to see its full details (summary, hosts/
devices, findings review counts, evidence table, notes, findings), edit a case, and add
evidence.
**Endpoints:** `GET/POST /api/cases`, `GET/PUT /api/cases/{id}`,
`GET/POST /api/cases/{id}/assets` (hosts/devices),
`GET/POST /api/cases/{id}/notes`, `GET/POST /api/cases/{id}/findings`,
`PUT /api/cases/{id}/findings/{id}/review` (Accept/Reject).

### 🗄️ Evidence (Evidence Explorer)
**Purpose:** register, inspect and verify evidence files.
**You can:** upload an evidence file, see its details (SHA-256 hash, source, host,
registration time), **Verify** it (re-hash to prove it is unchanged), record
chain-of-custody events, add acquisition-hash claims, look inside ZIP archives, and
preview raw bytes (hex view). It shows parsed-record previews and related evidence too.
**Endpoints:** `POST /api/cases/{id}/evidence` (upload),
`GET /api/cases/{id}/evidence` and `/{evidence_id}` (details),
`POST .../verify`, `PUT .../metadata` (edit),
`GET/POST .../custody`, `GET/POST .../acquisition-hashes`,
`GET .../preview` (hex), `GET/POST .../zip-members`,
`GET .../processing` (runs for that item).

### 🧩 Artifacts (Artifact Explorer)
**Purpose:** this is where you **run parsers** and **read the parsed records**.
**You can:** choose a parser + an evidence item + a host and run it (OGRE parsers, SRUM,
folder mode, ORC mode, and the built-in pcap/disk/lnk/memory parsers), see processing
history, open the records of a run, search/filter records (by type, host, time, event ID,
record number), inspect one record's exact JSON, add notes/tags to records, verify
derived outputs, export selected records (JSON/CSV), and rebuild timeline/correlations.
**Endpoints:** the processing endpoints
`POST /api/cases/{id}/processing/{srum|ogre|folder|orc-evtx|local}`,
`GET /api/cases/{id}/processing` (history),
`GET /api/cases/{id}/artifacts` (search), `/{record_id}` (one record),
`/summary` (category counts), `POST .../artifacts/export`,
`GET/POST .../artifacts/{record_id}/annotations`,
`GET .../processing/{run_id}/outputs`, `POST .../outputs/{file}/verify`,
`POST .../processing/{run_id}/timeline/rebuild`,
`POST .../processing/{run_id}/correlation/rebuild`,
`GET /api/processing/capabilities`.

### 🕒 Timeline (Timeline & Correlation)
**Purpose:** see events in time order and find connections.
**You can:** filter by case/date/host/type/search, view an **activity chart** (click a
bar to zoom), read the event table, inspect the source record of any event, see the
**Windows logon-sequence review** (flags possible brute-force: many failed logons then a
success), see an **entity correlation graph**, cross-artifact relationships, and export
the timeline (JSON/CSV).
**Endpoints:** `GET /api/cases/{id}/timeline`, `/timeline/activity`,
`/timeline/logon-sequences`, `/timeline/export`, `GET /api/cases/{id}/correlations`.

### 🔎 Investigation (Intelligent Investigation)
**Purpose:** run the optional AI agent (see Part 5).
**You can:** write an objective, give the two consent gates, add single-use parser
approvals, see a transfer preview of what would be sent, start the run, watch its live
progress, stop it, and review the AI's plan, candidate findings and execution history.
**Endpoints:** `POST /api/cases/{id}/investigations` (start),
`GET /api/cases/{id}/investigations` (history) and `/{run_id}` (one run),
`POST .../investigations/{run_id}/stop`, `GET /api/model`.

### 📄 Reports
**Purpose:** create and export case reports.
**You can:** generate an immutable **report snapshot** (a frozen record of the case:
evidence, hashes, findings, timeline totals, custody, AI-run summary, limitations),
preview it, approve/reject it, and export as **PDF, JSON or CSV**. It also shows an
export-count metric.
**Endpoints:** `GET/POST /api/cases/{id}/reports`, `GET .../reports/{id}`,
`PUT .../reports/{id}/review`, `GET .../reports/{id}/export?format=pdf|json|csv`,
`GET /api/reports/metrics`.

### 🛡️ Audit Logs
**Purpose:** the tamper-evident record of **every action** taken in the tool.
**You can:** search/filter the audit log (by case, system, action, text), page through
history, and **verify the audit chain** (confirm nothing was secretly changed or
deleted). You can also export an audit **checkpoint** and later verify against it.
**Endpoints:** `POST /api/audit/search`, `GET /api/audit` (recent),
`GET/POST /api/audit/verify`, `GET /api/audit/checkpoint`,
`POST /api/audit/verify-checkpoint`.

### 🔌 MCP Server
**Purpose:** inspect the MCP server and its tools.
**You can:** check connection status, see the list of tools, view call metrics
(success/error counts), run a few safe read-only tools directly, and see the command to
connect an external client.
**Endpoints:** `GET /api/mcp/status`, `GET /api/mcp/metrics`,
`POST /api/mcp/tools/{name}` (run a selected safe tool).

### ⚙️ Settings
**Purpose:** configure the AI provider and see system capabilities.
**You can:** choose the AI provider/model (NVIDIA or a custom one), save/rotate/remove the
AI key (stored safely, never shown back), **test the model connection** (sends only a fake
prompt, no case data), choose the number of AI tool-steps, and see processing capabilities
and audit status.
**Endpoints:** `GET/PUT /api/model/config`, `POST /api/model/test`, `GET /api/model`,
`GET /api/processing/capabilities`.

### 🔐 Login / Register (before you reach the app)
**Purpose:** your account.
**You can:** create a local account (username + password) or sign in. After signing in,
your session is kept for that browser tab.
**Endpoints:** `POST /api/auth/register`, `POST /api/auth/login`,
`POST /api/auth/logout`, `GET /api/auth/me`.

---

## 7. Which evidence types it understands

ForensicBridge analyzes **Windows forensic artifacts**. It does **not** accept random
files, PDFs, or screenshots — give it the real artifact file.

**Via the DFIR-OGRE engine** (needs the worker image configured):

| Artifact | Parser name | Example file |
| --- | --- | --- |
| Windows Event Log | `evtx` | `*.evtx` |
| Prefetch (program execution) | `prefetch` | `*.pf` |
| SRUM (resource usage) | `srum` | `SRUDB.dat` |
| Firefox history | `firefox_history` | `places.sqlite` |
| Registry search terms | `registry_search` | `NTUSER.DAT` |
| NTFS metadata (ORC CSV) | `ntfs_info` | `NTFSInfo*.csv` |
| EVTX+Prefetch collection | folder mode | 1–20 items from one host |
| DFIR-ORC archive | `orc-evtx` | one unencrypted `.7z` |

**Via the built-in parsers** (always available, no engine image needed):

| Artifact | Parser name | What you get |
| --- | --- | --- |
| Network capture | `pcap` | packet time, IPs, ports, protocol, flags |
| Raw disk image | `disk_image` | partition table (MBR/GPT) + filesystem hints |
| Windows shortcut | `lnk` | target path, MAC timestamps, size |
| Memory image | `memory` | format triage (type, size); deep analysis needs Volatility 3 |

---

## 8. Step-by-step manual for a new user

### Step 0 — What you need first
- A Linux machine (or Windows with WSL) with **Docker running** (`docker ps` should work).
- The project built (frontend built; Python environment ready). This is already done in
  this project.
- The DFIR-OGRE worker image available (already built here). Without it, parsing is off,
  but you can still manage cases/evidence and use the built-in parsers.

### Step 1 — Start the tool
Open a terminal in the project folder and run:
```bash
./start.sh          # runs in the foreground (press Ctrl+C to stop)
# or
./start.sh --bg     # runs in the background (stop later with ./stop.sh)
```
Then open **http://127.0.0.1:8765** in your browser.

### Step 2 — Create your account and sign in
- On the sign-in page, click **Create an account**.
- Pick a **username** (3–32 characters) and a **password** (at least 8 characters).
- Click **Create account**. You are now signed in and land on the **Dashboard**.
- (Next time, just **Sign in**.)

### Step 3 — Create a case
- Go to **Cases → New Case**.
- Give it a **title** (e.g. "Workstation WS-01 breach") and a short description.
- Click save. Your new case is selected.

### Step 4 — Add evidence
- Go to **Evidence** (or click **Add Evidence**).
- Upload a real Windows artifact file. If you just want to test, use one of the included
  sample files, for example `~/.cache/forensicbridge-fixtures/kerberos_pwd_spray_4771.evtx`.
- Set the **Category** to the matching parser name (e.g. `evtx`), optionally the host.
- On upload, the tool copies the file and computes its **SHA-256 hash** automatically.

### Step 5 — Process (parse) the evidence
- Go to **Artifacts**.
- In **Available Parser**, choose the parser that matches your file (e.g.
  `Windows Event Log (EVTX)`), pick the evidence item, type a host name, and click
  **Run Parser**.
- For network captures / disk images / shortcuts / memory, use the **Built-in Evidence
  Parsers** panel instead.
- Wait a few seconds. The **Processing History** shows the run as **completed** with a
  record count.

### Step 6 — Read the parsed records
- In **Processing History**, click **Show Records** for your run.
- Browse and filter the records (by type, event ID, host, time). Click **Inspect** on any
  record to see its exact data and provenance (which file and line it came from).

### Step 7 — See the timeline
- Go to **Timeline**. You'll see the events in time order and an activity chart.
- Click an event to see its source record. Check the **Windows Logon Sequences** panel for
  possible brute-force patterns.

### Step 8 — (Optional) Run the AI assistant
- First make sure an AI key is set (**Settings → Test Model Connection** should succeed).
- Go to **Investigation**, pick the case, and write a **focused objective**, e.g.:
  *"Identify failed Kerberos authentications (event 4771) and any security-log clearing
  (event 1102), and cite the specific records."*
- Tick the **consent checkbox** (data goes to the AI provider), add any parser approvals
  you want, then click **Start Investigation**.
- Watch the run. When it finishes, review each **candidate finding** — open it, check the
  cited records yourself, and accept or reject it.

### Step 9 — Record findings (by hand or from the AI)
- In **Cases**, use **+ Add Finding** to write a conclusion, cite supporting/contradictory
  records, and classify it. Use **Accept/Reject** to set its review state.

### Step 10 — Generate a report
- Go to **Reports → New Report**. This freezes a snapshot of the case.
- Preview it, then **Export** as **PDF**, **JSON**, or **CSV**.

### Step 11 — Verify integrity and audit
- In **Evidence**, click **Verify** to confirm a file is unchanged.
- In **Audit Logs**, click **Verify** to confirm the audit chain is intact. Export a
  **checkpoint** to keep a trusted external proof.

### Step 12 — Stop the tool when done
```bash
./stop.sh
```

---

## 9. How it keeps evidence trustworthy (security & integrity)

- **Hashing (SHA-256):** when you register evidence, the tool computes a unique
  "fingerprint" (hash). Any later change to the file would change the hash, so **Verify**
  can prove the file is exactly as it was.
- **Tamper-evident audit chain:** every action is written to an audit log where each entry
  is cryptographically linked to the one before it (like a chain). If someone edits or
  deletes history, the chain breaks and **Verify** detects it. For strong proof, you can
  export a **checkpoint** and store it somewhere safe.
- **Sealed parsing:** parsers run in a Docker box with no internet, read-only evidence,
  and limited resources — so a malicious file cannot harm your system.
- **Two consent gates for AI:** data only leaves your machine to the AI provider when you
  explicitly allow it, and each parser the AI runs needs a separate single-use approval.
- **Login + sessions:** access needs an account (password hashed with scrypt) or the
  operator token. (Note: all accounts currently see all cases — per-user case permissions
  are a future improvement.)
- **Loopback only:** the server listens only on `127.0.0.1`, i.e. your machine alone.

---

## 10. Full list of every API endpoint

Every endpoint needs a valid login/session token (or the operator token), **except**
`/api/auth/login` and `/api/auth/register`.

### Accounts & health
- `GET /api/health` — is the server up?
- `POST /api/auth/register` — create an account.
- `POST /api/auth/login` — sign in (get a session token).
- `POST /api/auth/logout` — sign out.
- `GET /api/auth/me` — who am I?

### Cases
- `GET /api/cases` — list cases.
- `POST /api/cases` — create a case.
- `GET /api/cases/{id}` — one case's details.
- `PUT /api/cases/{id}` — edit a case.
- `GET /api/cases/{id}/assets` — list hosts/devices.
- `POST /api/cases/{id}/assets` — add a host/device.
- `PUT /api/cases/{id}/assets/{asset_id}/status` — archive/reactivate a host/device.
- `GET /api/cases/{id}/notes` — list investigator notes.
- `POST /api/cases/{id}/notes` — add a note.
- `GET /api/cases/{id}/findings` — list findings.
- `POST /api/cases/{id}/findings` — add a finding.
- `PUT /api/cases/{id}/findings/{id}/review` — accept/reject a finding.

### Evidence
- `POST /api/cases/{id}/evidence` — upload/register evidence.
- `GET /api/cases/{id}/evidence` — list evidence.
- `GET /api/cases/{id}/evidence/{evidence_id}` — one evidence item.
- `PUT /api/cases/{id}/evidence/{evidence_id}/metadata` — edit metadata.
- `POST /api/cases/{id}/evidence/{evidence_id}/verify` — re-hash to verify.
- `GET /api/cases/{id}/evidence/{evidence_id}/preview` — hex byte preview.
- `GET /api/cases/{id}/evidence/{evidence_id}/custody` — custody history.
- `POST /api/cases/{id}/evidence/{evidence_id}/custody` — record a custody event.
- `GET /api/cases/{id}/evidence/{evidence_id}/acquisition-hashes` — list hash claims.
- `POST /api/cases/{id}/evidence/{evidence_id}/acquisition-hashes` — add a hash claim.
- `GET /api/cases/{id}/evidence/{evidence_id}/zip-members` — look inside a ZIP.
- `POST /api/cases/{id}/evidence/{evidence_id}/zip-members` — import a ZIP member.
- `GET /api/cases/{id}/evidence/{evidence_id}/processing` — runs for that item.

### Processing (parsing)
- `GET /api/processing/capabilities` — which parsers/engines are available.
- `POST /api/cases/{id}/processing/srum` — parse SRUM (legacy worker).
- `POST /api/cases/{id}/processing/ogre` — run one DFIR-OGRE parser.
- `POST /api/cases/{id}/processing/folder` — folder-mode collection.
- `POST /api/cases/{id}/processing/orc-evtx` — DFIR-ORC archive.
- `POST /api/cases/{id}/processing/local` — built-in parser (pcap/disk/lnk/memory).
- `GET /api/cases/{id}/processing` — processing history.
- `GET /api/cases/{id}/processing/{run_id}/outputs` — derived output files + hashes.
- `POST /api/cases/{id}/processing/{run_id}/outputs/{file}/verify` — verify an output.
- `POST /api/cases/{id}/processing/{run_id}/timeline/rebuild` — rebuild timeline.
- `POST /api/cases/{id}/processing/{run_id}/correlation/rebuild` — rebuild correlations.

### Artifacts (parsed records)
- `GET /api/cases/{id}/artifacts` — search/list records.
- `GET /api/cases/{id}/artifacts/summary` — record counts by type.
- `GET /api/cases/{id}/artifacts/{record_id}` — one full record.
- `GET /api/cases/{id}/artifacts/{record_id}/annotations` — record notes/tags.
- `POST /api/cases/{id}/artifacts/{record_id}/annotations` — add a note/tag.
- `POST /api/cases/{id}/artifacts/export` — export selected records (JSON/CSV).

### Timeline & correlation
- `GET /api/cases/{id}/timeline` — the event list.
- `GET /api/cases/{id}/timeline/activity` — activity chart buckets.
- `GET /api/cases/{id}/timeline/logon-sequences` — brute-force logon review.
- `GET /api/cases/{id}/timeline/export` — export timeline (JSON/CSV).
- `GET /api/cases/{id}/correlations` — records sharing host/IP/file/etc.

### Investigation (AI agent)
- `POST /api/cases/{id}/investigations` — start a run (needs consent).
- `GET /api/cases/{id}/investigations` — list runs.
- `GET /api/cases/{id}/investigations/{run_id}` — one run (status, plan, candidates).
- `POST /api/cases/{id}/investigations/{run_id}/stop` — stop a run.

### Reports
- `GET /api/cases/{id}/reports` — list reports.
- `POST /api/cases/{id}/reports` — create a report snapshot.
- `GET /api/cases/{id}/reports/{id}` — one report.
- `PUT /api/cases/{id}/reports/{id}/review` — approve/reject a report.
- `GET /api/cases/{id}/reports/{id}/export?format=pdf|json|csv` — export.
- `GET /api/reports/metrics` — export counts.

### Audit
- `GET /api/audit` — recent audit entries (up to 1,000).
- `POST /api/audit/search` — search/paginate the audit log.
- `GET /api/audit/verify` / `POST /api/audit/verify` — verify the chain.
- `GET /api/audit/checkpoint` — export a checkpoint.
- `POST /api/audit/verify-checkpoint` — verify against a checkpoint.

### Dashboard, search, model, MCP, recovery
- `GET /api/dashboard/activity` — recent case activity.
- `GET /api/search?q=...` — global search (cases/evidence/records).
- `GET /api/model` — current AI provider/model status.
- `GET /api/model/config` / `PUT /api/model/config` — read/change provider settings.
- `POST /api/model/test` — synthetic connection test (no case data sent).
- `GET /api/mcp/status` — MCP server status + tool list.
- `GET /api/mcp/metrics` — MCP call counts.
- `POST /api/mcp/tools/{name}` — run a selected safe MCP tool.
- `POST /api/recovery/scan` — mark interrupted work after a crash.

---

## 11. Honest limitations

ForensicBridge is a strong, working student project, but it is important to be honest:
- **Use synthetic or authorized test evidence only** — it is not certified for real
  court/operational use.
- **A hash match proves the bytes match**, not that the evidence was collected correctly
  (that is the investigator's responsibility).
- **The AI is a helper, not an investigator** — always review its outputs.
- **All accounts see all cases** — there is no per-user case permission yet.
- **Not independently security-reviewed**, and the parser box is process-isolated but not
  a full OS security sandbox — so only use trusted or synthetic material.
- The **ground-truth accuracy test** is small (one labeled attack + baselines), not a
  large multi-incident corpus.

---

## 12. Glossary of terms

- **Artifact** — a file Windows leaves behind that records activity (event log, prefetch,
  registry, etc.).
- **DFIR** — Digital Forensics and Incident Response.
- **DFIR-OGRE** — the open-source Windows artifact parser engine (by ANSSI) we use.
- **Parser** — the code that reads a raw artifact and turns it into structured records.
- **Record** — one structured row of parsed data (e.g. one Windows event).
- **Hash / SHA-256** — a unique fingerprint of a file; changes if the file changes.
- **Audit chain** — a linked, tamper-evident log of every action.
- **Chain of custody** — the recorded history of who handled the evidence and when.
- **MCP (Model Context Protocol)** — a safe, fixed menu of tools programs/AI can call.
- **AI agent** — the optional assistant that uses the MCP menu to investigate.
- **Timeline** — events arranged in time order.
- **Correlation** — records that share a value (host, IP, file) — an investigative lead,
  not proof.
- **Logon sequence** — a detected pattern of failed logons followed by a success (possible
  brute force).
- **Report snapshot** — a frozen, immutable record of a case at one moment.
- **Loopback (127.0.0.1)** — "this computer only"; not reachable from the network.

---

*For more technical detail, see the other docs: `MANUAL.md` (quick usage), `AGENT.md`
(AI agent), `MCP.md` (MCP server), `OGRE.md` (engine), `CAPABILITIES.md` (what's
validated), `SECURITY-NOTES.md` (security), `API.md` (full API reference), and
`PROGRESS.md` (development history).*
