#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
python_command="${FORENSICBRIDGE_PYTHON:-$root/.venv/bin/python}"
if ! "$python_command" -c 'import sys; raise SystemExit(sys.version_info[:2] != (3, 12))'; then
  echo 'The local-cache image requires a Linux Python 3.12 environment.' >&2
  exit 1
fi
site="$("$python_command" -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')"
if [ ! -d "$site/mcp" ] || [ ! -d "$site/fastapi" ] || [ ! -d "$root/frontend/dist" ]; then
  echo 'Install project dependencies and build the frontend before using the local cache.' >&2
  exit 1
fi
context="$(mktemp -d "${TMPDIR:-/tmp}/fb-app-build.XXXXXXXX")"
trap 'rm -rf "$context"' EXIT
cp -a "$site" "$context/site-packages"
rm -f "$context/site-packages/_editable_impl_forensicbridge.pth"
cp -a "$root/backend" "$context/backend"
cp -a "$root/frontend/dist" "$context/frontend-dist"
cp "$root/docker/App.local-cache.Dockerfile" "$context/Dockerfile"
docker build --network=none -t "${FORENSICBRIDGE_APP_IMAGE:-forensicbridge-app:local}" "$context"
