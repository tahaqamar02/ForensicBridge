#!/usr/bin/env bash
set -euo pipefail
project_root="$(cd "$(dirname "$0")/.." && pwd)"
if [ ! -f "$project_root/frontend/dist/index.html" ]; then
  echo 'Frontend build missing. Run npm ci and npm run build in frontend/ first.' >&2
  exit 1
fi
if [ -z "${FORENSICBRIDGE_API_TOKEN:-}" ]; then
  echo 'Set FORENSICBRIDGE_API_TOKEN to a strong local token of at least 32 characters.' >&2
  exit 1
fi
export FORENSICBRIDGE_UI_DIR="$project_root/frontend/dist"
export PYTHONPATH="$project_root/backend${PYTHONPATH:+:$PYTHONPATH}"
if [ -n "${FORENSICBRIDGE_PYTHON:-}" ]; then
  python_command="$FORENSICBRIDGE_PYTHON"
elif [ -x "$project_root/.venv/bin/python" ]; then
  python_command="$project_root/.venv/bin/python"
else
  python_command=python3
fi
exec "$python_command" -m forensicbridge
