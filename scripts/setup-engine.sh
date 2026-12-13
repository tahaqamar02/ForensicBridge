#!/usr/bin/env bash
set -euo pipefail
# Keep upstream source, configuration, licenses and fixtures separate from case data.
root="$(cd "$(dirname "$0")/.." && pwd)"
engine_python="${FORENSICBRIDGE_ENGINE_PYTHON:-python3.12}"
engine_venv="${FORENSICBRIDGE_ENGINE_VENV:-$root/vendor/engine-venv}"
for executable in git uv cargo "$engine_python"; do
  if ! command -v "$executable" >/dev/null 2>&1; then
    printf 'Required executable not found: %s\n' "$executable" >&2
    exit 1
  fi
done
if ! "$engine_python" -c 'import sys; raise SystemExit(sys.version_info[:2] != (3, 12))'; then
  echo 'The native worker image requires Python 3.12. Set FORENSICBRIDGE_ENGINE_PYTHON to a Python 3.12 executable.' >&2
  exit 1
fi
cargo_version="$(cargo --version | awk '{print $2}')"
if ! "$engine_python" - "$cargo_version" <<'PY_VERSION'
import sys
try:
    parts = sys.argv[1].split('.')
    ok = (int(parts[0]), int(parts[1])) >= (1, 85)
except (ValueError, IndexError):
    ok = False
raise SystemExit(0 if ok else 1)
PY_VERSION
then
  echo "Cargo $cargo_version is too old; install or select Rust/Cargo 1.85 or newer." >&2
  exit 1
fi
if [ -e "$engine_venv" ] || [ -L "$engine_venv" ]; then
  printf 'Engine environment already exists: %s\nChoose a new FORENSICBRIDGE_ENGINE_VENV path; existing environments are not modified.\n' "$engine_venv" >&2
  exit 1
fi
mkdir -p "$root/vendor"
checkout_pinned() {
  local name="$1" url="$2" revision="$3" path="$root/vendor/$1"
  if [ -e "$path" ] || [ -L "$path" ]; then
    if [ ! -d "$path/.git" ] || [ "$(git -C "$path" rev-parse HEAD)" != "$revision" ] || [ -n "$(git -C "$path" status --porcelain --untracked-files=normal)" ]; then
      printf 'Existing checkout must be clean and at the pinned revision: %s\n' "$path" >&2
      exit 1
    fi
  else
    git clone --no-checkout "$url" "$path"
    git -C "$path" checkout --detach "$revision"
  fi
}
checkout_pinned dfir-ogre https://github.com/ANSSI-FR/dfir-ogre.git c48507b238e9a3e6b89af8863e46e0fc1a9b2faf
checkout_pinned dfir-ogre-plugin-windows https://github.com/ANSSI-FR/dfir-ogre-plugin-windows.git 1f9af43efc8d25a1195626adc83445c9b4d878bb
checkout_pinned dfir-ogre-common https://github.com/ANSSI-FR/dfir-ogre-common.git 0720c6a5473dfffd646e13f8cf05cae223e95a1e
uv venv --python "$engine_python" "$engine_venv"
uv pip install --overrides "$root/scripts/engine-overrides.txt" --python "$engine_venv/bin/python" "$root/vendor/dfir-ogre"
"$engine_venv/bin/dfir-ogre" --help >/dev/null
site_packages="$("$engine_venv/bin/python" -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')"
printf 'Native CLI help check passed. Build the image with:\n'
printf '%q ' "$root/scripts/build-ogre-image.sh" "$root/vendor/dfir-ogre" "$root/vendor/dfir-ogre-plugin-windows" "$root/vendor/dfir-ogre-common" "$site_packages"
printf '\n'
