#!/usr/bin/env bash
# k3d with a time limit on "k3d image import" (ci/README.md). The "Helm
# install on k3d" job sets K3D to this script for deploy/ci/k3d-install.sh.
# An import that hangs (seen as "use of closed network connection" followed
# by nothing for 50 minutes) is stopped after K3D_IMPORT_TIMEOUT seconds and
# tried once more; every other k3d command runs unchanged.
#
#   K3D_BIN             the real k3d (default k3d)
#   K3D_IMPORT_TIMEOUT  seconds per import attempt (default 600)
set -uo pipefail

bin=${K3D_BIN:-k3d}
limit=${K3D_IMPORT_TIMEOUT:-600}

if [ "${1:-}" != image ] || [ "${2:-}" != import ]; then
  exec "$bin" "$@"
fi

# Forward TERM and INT (job cancel or timeout) to the running import and
# stop without a retry.
child=
stop() {
  [ -n "$child" ] && kill -TERM "$child" 2>/dev/null
  wait "$child" 2>/dev/null
  exit 143
}
trap stop TERM INT

rc=1
for attempt in 1 2; do
  timeout --kill-after=30 "$limit" "$bin" "$@" &
  child=$!
  wait "$child"
  rc=$?
  child=
  [ "$rc" -eq 0 ] && exit 0
  case "$rc" in
    124) echo "k3d-retry: image import attempt $attempt timed out after ${limit}s" >&2 ;;
    137) echo "k3d-retry: image import attempt $attempt was killed after ignoring the timeout" >&2 ;;
    *) echo "k3d-retry: image import attempt $attempt failed with exit code $rc" >&2 ;;
  esac
done
exit "$rc"
