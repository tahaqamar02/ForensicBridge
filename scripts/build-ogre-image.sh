#!/usr/bin/env bash
set -euo pipefail
if [ "$#" -ne 4 ]; then
  echo "Usage: $0 OGRE_CHECKOUT WINDOWS_CHECKOUT COMMON_CHECKOUT PYTHON_312_SITE_PACKAGES" >&2
  exit 2
fi
project_root="$(cd "$(dirname "$0")/.." && pwd)"
ogre_checkout="$(realpath "$1")"
windows_checkout="$(realpath "$2")"
common_checkout="$(realpath "$3")"
site_packages="$(realpath "$4")"
[ "$(git -C "$ogre_checkout" rev-parse HEAD)" = c48507b238e9a3e6b89af8863e46e0fc1a9b2faf ] || { echo 'Unexpected OGRE revision' >&2; exit 1; }
[ "$(git -C "$windows_checkout" rev-parse HEAD)" = 1f9af43efc8d25a1195626adc83445c9b4d878bb ] || { echo 'Unexpected Windows plugin revision' >&2; exit 1; }
[ "$(git -C "$common_checkout" rev-parse HEAD)" = 0720c6a5473dfffd646e13f8cf05cae223e95a1e ] || { echo 'Unexpected common runtime revision' >&2; exit 1; }
for checkout in "$ogre_checkout" "$windows_checkout" "$common_checkout"; do
  git -C "$checkout" diff --quiet && git -C "$checkout" diff --cached --quiet || { echo "Tracked upstream checkout changes are not permitted: $checkout" >&2; exit 1; }
done
context="$(mktemp -d)"
trap 'rm -rf "$context"' EXIT
python3 - "$site_packages" "$context/site-packages" <<'PY'
import shutil,sys
shutil.copytree(sys.argv[1], sys.argv[2], ignore=shutil.ignore_patterns('__pycache__', '_virtualenv.py', '_virtualenv.pth'))
PY
cp -r "$windows_checkout/configuration" "$context/configuration"
mkdir "$context/licences"
cp "$windows_checkout/LICENCE" "$context/licences/windows-LICENCE"
cp "$common_checkout/LICENCE" "$context/licences/common-LICENCE"
cp "$ogre_checkout/LICENCE" "$context/licences/ogre-LICENCE"
cp "$project_root/backend/forensicbridge/sandbox/ogre_worker.py" "$context/worker.py"
cp "$project_root/docker/OGRE.Dockerfile" "$context/Dockerfile"
image_tag="${FORENSICBRIDGE_OGRE_BUILD_TAG:-forensicbridge-ogre:local}"
docker build -t "$image_tag" "$context"
docker image inspect "$image_tag" --format '{{.Id}}'
