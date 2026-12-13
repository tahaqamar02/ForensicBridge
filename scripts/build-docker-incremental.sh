#!/usr/bin/env bash
set -euo pipefail

# Reuse the dependencies in a previously verified local app image while updating
# application source and compiled UI. Use the full build for a clean installation.
root="$(cd "$(dirname "$0")/.." && pwd)"
base="${FORENSICBRIDGE_BASE_IMAGE:?Set FORENSICBRIDGE_BASE_IMAGE to a trusted compatible local app image}"
image="${FORENSICBRIDGE_APP_IMAGE:-forensicbridge-app:incremental}"
if ! docker image inspect "$base" >/dev/null 2>&1; then
  echo 'The compatible base image is unavailable locally.' >&2
  exit 1
fi
if [ ! -d "$root/frontend/dist" ]; then
  echo 'Build the frontend before updating the app image.' >&2
  exit 1
fi
context="$(mktemp -d "${TMPDIR:-/tmp}/fb-app-update.XXXXXXXX")"
trap 'rm -rf "$context"' EXIT
cp -a "$root/backend" "$context/backend"
cp -a "$root/frontend/dist" "$context/frontend-dist"
cat > "$context/Dockerfile" <<'DOCKERFILE'
ARG BASE_IMAGE=forensicbridge-app:local
FROM ${BASE_IMAGE}
RUN rm -rf /opt/forensicbridge/backend /opt/forensicbridge/frontend/dist
COPY backend/ /opt/forensicbridge/backend/
COPY frontend-dist/ /opt/forensicbridge/frontend/dist/
DOCKERFILE
docker build --network=none --build-arg "BASE_IMAGE=$base" -t "$image" "$context"
