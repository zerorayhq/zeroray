#!/usr/bin/env bash
# Starts or removes a ray, the sample web target and the sample
# remote-access targets for the end-to-end suite on the k3d installation
# (issues #38 and #115, test/e2e/README.md):
#
#   ZERORAY_E2E_RAY_CMD=deploy/ci/e2e-ray.sh        (start is the default)
#   ZERORAY_E2E_RAY_STOP_CMD=deploy/ci/e2e-ray-stop.sh
#   ZERORAY_E2E_TARGET_HOST=target-web ZERORAY_E2E_TARGET_PORT=8080
#
# The harness passes ZERORAY_E2E_ENROLLMENT_TOKEN, ZERORAY_E2E_RAY_NAME
# and ZERORAY_E2E_ENROLL_URL. ZERORAY_SERVER_CA_FILE names the data
# plane's self-signed CA certificate (k3d-install.sh writes it next to the
# E2E environment file). RAY_IMAGE overrides the ray image and
# must name a tag (repository:tag; digests are not supported).
#
# The remote-access targets (compose.targets.yaml: target-ssh:22,
# target-telnet:23, target-vnc:5900, target-rdp:3389, user "demo") take their
# password from ZERORAY_E2E_REMOTE_PASSWORD, which k3d-install.sh writes to
# the E2E environment file. TARGET_TAG selects the zeroray/target-* images
# (default ci). REMOTE_TARGETS=0 leaves the remote-access targets out.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
DIR="$ROOT/deploy/ray"
NAME=${ZERORAY_E2E_RAY_NAME:-e2e}
# Compose project names allow lowercase letters, digits, dashes and underscores.
PROJECT="zeroray-ray-$(printf '%s' "$NAME" | tr '[:upper:]' '[:lower:]' | tr -c 'a-z0-9_-' '-')"
FILES=(-f "$DIR/compose.yaml" -f "$DIR/compose.server-ca.yaml" -f "$DIR/compose.k3d.yaml")
if [[ "${REMOTE_TARGETS:-1}" == "1" ]]; then
  FILES+=(-f "$DIR/compose.targets.yaml")
fi
# ZERORAY_E2E_RAY_COMPOSE_FILES: further Compose files for the project,
# colon-separated, for example the feature tour kit's echo target
# (test/e2e/tour/kit/compose.echo.yaml, test/e2e/cmd/tourprepare).
IFS=: read -r -a extra_files <<<"${ZERORAY_E2E_RAY_COMPOSE_FILES:-}"
for f in "${extra_files[@]}"; do
  if [[ -n "$f" ]]; then FILES+=(-f "$f"); fi
done

image=${RAY_IMAGE:-zeroray/ray:ci}
# The tag follows the last colon after the last slash, so a registry port
# (localhost:5000/ray:ci) is not mistaken for a tag.
last=${image##*/}
if [[ "$image" == *@* || "$last" != *:* ]]; then
  echo "RAY_IMAGE must be repository:tag, got $image" >&2
  exit 2
fi
export ZERORAY_RAY_IMAGE=${image%:*}
export ZERORAY_RAY_TAG=${last##*:}
export ZERORAY_DATAPLANE_URL=${ZERORAY_E2E_ENROLL_URL:-https://tunnel.zeroray.localhost}
export ZERORAY_ENROLLMENT_TOKEN=${ZERORAY_E2E_ENROLLMENT_TOKEN:-}
export ZERORAY_SERVER_CA_FILE=${ZERORAY_SERVER_CA_FILE:?set ZERORAY_SERVER_CA_FILE}
export ZERORAY_TARGET_TAG=${TARGET_TAG:-ci}
# Without a password from the E2E environment file the targets get a random
# one that nobody knows (enough for "stop" and for tests that need no login).
if [[ -z "${ZERORAY_E2E_REMOTE_PASSWORD:-}" ]]; then
  ZERORAY_E2E_REMOTE_PASSWORD=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
fi
export ZERORAY_TARGET_PASSWORD=$ZERORAY_E2E_REMOTE_PASSWORD

case "${1:-start}" in
  # --no-build: k3d-install.sh builds the images; a missing image is an error.
  start) docker compose -p "$PROJECT" "${FILES[@]}" up -d --no-build ;;
  stop) docker compose -p "$PROJECT" "${FILES[@]}" down -v ;;
  *) echo "usage: $0 start|stop" >&2; exit 2 ;;
esac
