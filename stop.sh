#!/usr/bin/env bash
# Stop the running ForensicBridge server.
set -uo pipefail
pkill -f "forensicbridge" 2>/dev/null || true
sleep 2
if ss -ltn 2>/dev/null | grep -q 8765; then
  echo "WARNING: something is still listening on port 8765" >&2
  exit 1
fi
echo "Stopped: nothing listening on 127.0.0.1:8765"
