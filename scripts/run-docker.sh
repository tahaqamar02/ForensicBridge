#!/usr/bin/env bash
set -euo pipefail

# Local Docker daemon only: worker containers resolve bind paths on the daemon host.
root="${FORENSICBRIDGE_DATA_DIR:-$HOME/.local/share/forensicbridge}"
name="${FORENSICBRIDGE_CONTAINER_NAME:-forensicbridge-app}"
port="${FORENSICBRIDGE_PORT:-8765}"
image="${FORENSICBRIDGE_APP_IMAGE:-forensicbridge-app:local}"
worker="${FORENSICBRIDGE_OGRE_IMAGE:-}"
config="$HOME/.config/forensicbridge"
token="$config/local-api-token"
key="$config/nvidia-api-key"
socket="/var/run/docker.sock"
cli="$(command -v docker)"

if [[ ! "$port" =~ ^[0-9]+$ ]] || (( port < 1 || port > 65535 )); then
  echo 'FORENSICBRIDGE_PORT must be a TCP port from 1 to 65535.' >&2
  exit 1
fi
if [ -z "$worker" ]; then
  echo 'Set FORENSICBRIDGE_OGRE_IMAGE to the trusted local worker image ID.' >&2
  exit 1
fi
if [ ! -f "$token" ] || [ -L "$token" ]; then
  echo 'Create the private application token with scripts/run-private-local.py first.' >&2
  exit 1
fi
if [ ! -S "$socket" ]; then
  echo 'The local Docker socket is unavailable.' >&2
  exit 1
fi
mkdir -p -m 700 "$root"
root="$(realpath "$root")"
case "$root" in *','*|*$'\n'*) echo 'Data directory cannot contain a comma or newline.' >&2; exit 1;; esac
if ! python3 - "$root" <<'PY'
import os, stat, sys
info = os.stat(sys.argv[1])
safe = (stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
        and not (stat.S_IMODE(info.st_mode) & 0o077)
        and os.access(sys.argv[1], os.R_OK | os.W_OK | os.X_OK))
raise SystemExit(0 if safe else 1)
PY
then
  echo 'Data directory must be owned by the current user, accessible to them, and inaccessible to group and other users.' >&2
  exit 1
fi
if docker container inspect "$name" >/dev/null 2>&1; then
  echo "Container $name already exists; inspect or stop it before starting another." >&2
  exit 1
fi
group="$(stat -c '%g' "$socket")"
args=(--detach --name "$name" --restart unless-stopped --init --user "$(id -u):$(id -g)" --group-add "$group"
      --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 256
      --tmpfs /tmp:rw,nosuid,nodev,size=600m --publish "127.0.0.1:$port:8765"
      --mount "type=bind,src=$root,dst=$root" --mount "type=bind,src=$socket,dst=$socket"
      --mount "type=bind,src=$cli,dst=/usr/local/bin/docker,readonly"
      --mount "type=bind,src=$token,dst=/run/forensicbridge/api-token,readonly"
      --env "FORENSICBRIDGE_DATA_DIR=$root" --env FORENSICBRIDGE_API_TOKEN_FILE=/run/forensicbridge/api-token
      --env "FORENSICBRIDGE_OGRE_IMAGE=$worker" --env HOME=/tmp)
if [ -f "$key" ] && [ ! -L "$key" ]; then
  args+=(--mount "type=bind,src=$key,dst=/run/forensicbridge/nvidia-api-key,readonly"
         --env FORENSICBRIDGE_MODEL_KEY_FILE=/run/forensicbridge/nvidia-api-key)
fi
docker run "${args[@]}" "$image"
printf 'ForensicBridge container %s is starting on http://127.0.0.1:%s/\n' "$name" "$port"
