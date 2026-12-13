# ForensicBridge

**A local digital-forensics (DFIR) investigation platform.** You give it a Windows
evidence file; it safely parses it with the trusted **DFIR-OGRE** engine, builds a
timeline, finds connections, keeps a tamper-evident audit trail, and lets an optional
AI assistant help — all running privately on your own machine (`127.0.0.1` only).

> ⚠️ **For authorized / educational use on synthetic or authorized test material only.**
> It is not certified for real operational or courtroom evidence.

![Dashboard](1.png)

---

## ✨ What it does

- **Case management** — organize investigations, evidence, hosts, notes and findings.
- **Real parsing** — DFIR-OGRE (by ANSSI) reads Windows artifacts (EVTX, Prefetch, SRUM,
  registry, browser history, NTFS/ORC) inside a **locked-down Docker sandbox**.
- **Built-in parsers** — network captures (pcap), raw disk images (MBR/GPT), Windows
  shortcuts (LNK) and memory images — no engine image required.
- **Integrity** — every file is SHA-256 hashed; a **tamper-evident audit chain** records
  every action.
- **Analysis** — chronological timelines, cross-artifact correlation, and a Windows
  logon brute-force review.
- **AI agent** — an optional, bounded assistant (NVIDIA Nemotron by default) that
  investigates under strict human control; every finding requires review.
- **Reporting** — immutable report snapshots exported as PDF / JSON / CSV.
- **MCP server** — a safe, fixed menu of 23 tools for automation and external clients.
- **Accounts** — local user registration & login.

A full, beginner-friendly explanation is in **[docs/PROJECT-GUIDE.md](docs/PROJECT-GUIDE.md)**
(and as a PDF: `docs/ForensicBridge-Guide.pdf`).

---

## 🧰 Prerequisites

- **Linux** (or **Windows + WSL2**)
- **Python 3.11+** (3.12 recommended)
- **Node.js 18+** (20 recommended) and npm
- **Docker** running (needed for the DFIR-OGRE parser sandbox; `docker ps` must work)
- **git**

---

## 🚀 Setup & run (step by step)

### 1. Clone the repository
```bash
git clone https://github.com/tahaqamar02/ForensicBridge.git
cd ForensicBridge
```

### 2. Set up the Python backend
```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.lock
.venv/bin/python -m pip install -e . --no-deps
```
(`requirements.lock` pins the exact versions the test suite passes with. Alternatively,
`.venv/bin/python -m pip install '.[test]'` installs from the range specs.)

### 3. Build the web interface
```bash
cd frontend
npm ci
npm run build
cd ..
```

### 4. (Optional) Build the DFIR-OGRE parser engine
The engine runs inside a restricted Docker image. See **[docs/OGRE.md](docs/OGRE.md)** for
the full build steps (it uses the pinned ANSSI checkouts and `docker/OGRE.Dockerfile`).
After building, note the image ID and set it before launch:
```bash
export FORENSICBRIDGE_OGRE_IMAGE=sha256:<your-ogre-worker-image-id>
export FORENSICBRIDGE_SRUM_IMAGE=sha256:<your-srum-worker-image-id>   # optional
```
> **You can skip this step to start.** Without the engine image, DFIR-OGRE parsing is
> disabled, but case/evidence management and the built-in parsers (pcap, disk image,
> lnk, memory) still work fully.

### 5. (Optional) Enable the AI assistant
Provide an NVIDIA API key either as an environment variable or an owner-only file:
```bash
export NVIDIA_API_KEY=<your-key>
# or save it to:  ~/.config/forensicbridge/nvidia-api-key   (chmod 600)
```
Everything except the AI agent works without a key.

### 6. Start the app
```bash
./start.sh          # runs in the foreground (press Ctrl+C to stop)
# or
./start.sh --bg     # runs in the background (stop later with ./stop.sh)
```
`start.sh` auto-generates and saves a local API token on first run
(`~/.config/forensicbridge/local-api-token`) — nothing to configure.

### 7. Open it in your browser
Go to **http://127.0.0.1:8765**, click **Create an account**, then sign in. You're ready.

### 8. Stop the app
```bash
./stop.sh
```

### Prefer to run it manually (without the script)?
```bash
export FORENSICBRIDGE_API_TOKEN="<a strong token of 32+ characters>"
export FORENSICBRIDGE_UI_DIR="$(pwd)/frontend/dist"
export FORENSICBRIDGE_OGRE_IMAGE=sha256:<your-ogre-image>   # optional
PYTHONPATH="$(pwd)/backend" .venv/bin/python -m forensicbridge
```

---

## 🧭 First investigation (quick tour)

1. **Cases → New Case** — create an investigation.
2. **Evidence** — upload a Windows artifact (e.g. a `.evtx` file); it's hashed on upload.
3. **Artifacts** — pick the matching parser and run it, then read the parsed records.
4. **Timeline** — see events in order and check the logon-sequence review.
5. **Investigation** *(optional)* — give an objective + consent, let the AI help, then
   review its findings.
6. **Reports** — generate and export a PDF/JSON/CSV report.
7. **Audit Logs** — verify the integrity chain.

A complete 12-step manual is in **[docs/MANUAL.md](docs/MANUAL.md)** and the full guide.

---

## 🧪 Running the tests
```bash
PYTHONPATH="$(pwd)/backend" .venv/bin/python -m unittest discover -s tests -v
```
Tests run on temporary synthetic files. The native-engine tests additionally need the
built worker images configured via the `FORENSICBRIDGE_TEST_*` environment variables
(see `docs/PROGRESS.md` and `evaluation/`). The full suite passes **189 tests** with the
engine images configured.

---

## 📁 Project structure
```
backend/forensicbridge/   Python/FastAPI server, parsers, MCP server, AI agent
frontend/                 React + TypeScript web interface
docker/                   Dockerfiles for the app and the restricted parser workers
scripts/                  Engine setup, evaluation and helper scripts
tests/                    Automated test suite
docs/                     Documentation (guide, manual, API, agent, MCP, security…)
evaluation/               Recorded evaluations incl. the ground-truth results
start.sh / stop.sh        One-command launch / stop
```

---

## 📚 Documentation
- **[docs/PROJECT-GUIDE.md](docs/PROJECT-GUIDE.md)** — complete beginner-friendly guide (what it is, how everything works, every page & endpoint, full manual).
- **[docs/MANUAL.md](docs/MANUAL.md)** — quick usage manual.
- **[docs/AGENT.md](docs/AGENT.md)** — the AI investigation agent.
- **[docs/MCP.md](docs/MCP.md)** — the MCP server.
- **[docs/OGRE.md](docs/OGRE.md)** — building & configuring the DFIR-OGRE engine.
- **[docs/CAPABILITIES.md](docs/CAPABILITIES.md)** — what's validated and supported.
- **[docs/API.md](docs/API.md)** — full API reference.
- **[docs/SECURITY-NOTES.md](docs/SECURITY-NOTES.md)** — security model & caveats.
- **[docs/PROGRESS.md](docs/PROGRESS.md)** — development history.

---

## 🔒 Security & limitations (please read)
- Runs **loopback-only** (`127.0.0.1`); do not expose it through an untrusted proxy.
- A hash match proves the **bytes** are unchanged, not that evidence was collected
  correctly — that remains the investigator's responsibility.
- **AI output always requires human review**; it is a helper, not an investigator.
- All accounts currently see all cases (no per-user case authorization yet).
- The parser sandbox is process/container-isolated but not a full OS security sandbox —
  use **trusted or synthetic** material only.
- Not independently security-reviewed; **not for real operational evidence.**

---

*Built as a 7th-semester Digital Forensics project.*
