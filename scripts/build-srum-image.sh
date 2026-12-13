#!/usr/bin/env bash
set -euo pipefail
# Build an image from explicitly supplied, already installed upstream components.
# This is experimental and currently supports SRUM only.
if [ "$#" -ne 3 ]; then
  echo "Usage: $0 WINDOWS_CHECKOUT COMMON_CHECKOUT PYTHON_SITE_PACKAGES" >&2
  exit 2
fi
project_root="$(cd "$(dirname "$0")/.." && pwd)"
windows_checkout="$(realpath "$1")"
common_checkout="$(realpath "$2")"
site_packages="$(realpath "$3")"
[ "$(git -C "$windows_checkout" rev-parse HEAD)" = 1f9af43efc8d25a1195626adc83445c9b4d878bb ] || { echo 'Unexpected Windows plugin revision' >&2; exit 1; }
[ "$(git -C "$common_checkout" rev-parse HEAD)" = 0720c6a5473dfffd646e13f8cf05cae223e95a1e ] || { echo 'Unexpected common runtime revision' >&2; exit 1; }
for checkout in "$windows_checkout" "$common_checkout"; do
  git -C "$checkout" diff --quiet && git -C "$checkout" diff --cached --quiet || { echo "Tracked upstream checkout changes are not permitted: $checkout" >&2; exit 1; }
done
context="$(mktemp -d)"
trap 'rm -rf "$context"' EXIT
mkdir -p "$context/runtime" "$context/windows"
cp -r "$site_packages/dfir_ogre_common" "$context/runtime/"
cp "$site_packages"/pyesedb*.so "$context/runtime/"
cp "$windows_checkout/src/dfir_ogre_plugin_windows/srum.py" "$windows_checkout/src/dfir_ogre_plugin_windows/_srum_compression.py" "$context/windows/"
cp "$windows_checkout/configuration/srum.xml" "$context/srum.xml"
cp "$windows_checkout/LICENCE" "$context/windows-LICENCE"
cp "$common_checkout/LICENCE" "$context/common-LICENCE"
cp "$project_root/backend/forensicbridge/sandbox/srum_worker.py" "$context/worker.py"
cp "$project_root/docker/SRUM.Dockerfile" "$context/Dockerfile"
docker build -t forensicbridge-srum:local "$context"
docker image inspect forensicbridge-srum:local --format '{{.Id}}'
