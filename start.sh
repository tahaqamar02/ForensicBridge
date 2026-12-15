#!/usr/bin/env bash
# Start ForensicBridge on http://127.0.0.1:8765
# Usage:  ./start.sh            (foreground, logs in terminal)
#         ./start.sh --bg       (background; stop later with ./stop.sh)
set -euo pipefail
cd "$(dirname "$0")"

# --- Configuration (all values can be overridden via environment variables) ---
export FORENSICBRIDGE_DATA_DIR="${FORENSICBRIDGE_DATA_DIR:-$HOME/fb-live-data}"
export FORENSICBRIDGE_UI_DIR="$(pwd)/frontend/dist"
export PYTHONPATH="$(pwd)/backend"

# Operator API token: never hardcoded. Use the environment variable if set,
# otherwise reuse (or generate once and save) an owner-only local token file.
TOKEN_FILE="$HOME/.config/forensicbridge/local-api-token"
if [ -z "${FORENSICBRIDGE_API_TOKEN:-}" ]; then
  if [ -f "$TOKEN_FILE" ]; then
    export FORENSICBRIDGE_API_TOKEN="$(cat "$TOKEN_FILE")"
  else
    mkdir -p "$(dirname "$TOKEN_FILE")"; chmod 700 "$(dirname "$TOKEN_FILE")" 2>/dev/null || true
    export FORENSICBRIDGE_API_TOKEN="$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 40)"
    (umask 177; printf '%s' "$FORENSICBRIDGE_API_TOKEN" > "$TOKEN_FILE")
    echo "Generated a new local API token and saved it to $TOKEN_FILE"
  fi
fi

# Restricted DFIR-OGRE / SRUM worker image IDs (local to your Docker daemon).
# These are machine-specific, so they are kept in a local, untracked config file
# (~/.config/forensicbridge/engine.env) instead of in this repo. If that file exists
# it is loaded; you can also just export the two variables yourself before running.
# Parsing with the OGRE engine is disabled if the OGRE image is left empty (the
# built-in pcap/disk/lnk/memory parsers still work).
ENGINE_ENV="$HOME/.config/forensicbridge/engine.env"
[ -f "$ENGINE_ENV" ] && . "$ENGINE_ENV"
export FORENSICBRIDGE_OGRE_IMAGE="${FORENSICBRIDGE_OGRE_IMAGE:-}"
export FORENSICBRIDGE_SRUM_IMAGE="${FORENSICBRIDGE_SRUM_IMAGE:-}"

# --- Pre-flight checks ---
if ! docker ps >/dev/null 2>&1; then
  echo "ERROR: Docker is not running. Start Docker, then rerun ./start.sh" >&2
  exit 1
fi
if [ ! -f "frontend/dist/index.html" ]; then
  echo "ERROR: frontend not built. Run: (cd frontend && npm ci && npm run build)" >&2
  exit 1
fi
PY="./.venv/bin/python"; [ -x "$PY" ] || PY="python3"

mkdir -p "$FORENSICBRIDGE_DATA_DIR"; chmod 700 "$FORENSICBRIDGE_DATA_DIR" 2>/dev/null || true

if ss -ltn 2>/dev/null | grep -q 8765; then
  echo "Already running on http://127.0.0.1:8765"
  exit 0
fi

echo "Starting ForensicBridge -> http://127.0.0.1:8765"
echo "Token: $FORENSICBRIDGE_API_TOKEN"

if [ "${1:-}" = "--bg" ]; then
  setsid "$PY" -m forensicbridge > "$FORENSICBRIDGE_DATA_DIR/server.log" 2>&1 < /dev/null &
  disown || true
  for _ in $(seq 1 20); do ss -ltn 2>/dev/null | grep -q 8765 && break; sleep 1; done
  if ss -ltn 2>/dev/null | grep -q 8765; then
    echo "Running in background. Logs: $FORENSICBRIDGE_DATA_DIR/server.log"
    echo "Stop with: ./stop.sh"
  else
    echo "Did not start — check $FORENSICBRIDGE_DATA_DIR/server.log" >&2; exit 1
  fi
else
  echo "(foreground — press Ctrl+C to stop)"
  exec "$PY" -m forensicbridge
fi
