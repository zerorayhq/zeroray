#!/usr/bin/env bash
# Kit hook of the k3d tour profile (kit_cmd in profiles/k3d.yaml,
# framework/kit.ts kitHook; ADR-0061, issue #158, NFR-QA-02): changes to the
# installation that no API offers, for the features that need them. The tour
# runs it from test/e2e/tour with the e2e settings of the install in its
# environment (E2E_ENV_FILE of deploy/ci/k3d-install.sh). Like the fault
# injection hooks of the Go suite it acts only on the cluster named in
# ZERORAY_E2E_KUBE_CONTEXT, and only on a k3d cluster (e2e-hook-lib.sh).
#
#   k3d-hook.sh recording-storage stop|start
#     Scales the bundled recording store (StatefulSet zeroray-minio) to zero
#     and returns once its pod is gone, or back to one replica and returns
#     once it is ready (recordings.required-mode).
#
# It prints nothing secret; the tour keeps its output for the evidence.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=../../../../deploy/ci/e2e-hook-lib.sh
. "$here/../../../../deploy/ci/e2e-hook-lib.sh"

CP_NS=${ZERORAY_E2E_CP_NAMESPACE:-zeroray-controlplane}

recording_storage() {
  case "${1:-}" in
    stop)
      kube -n "$CP_NS" scale statefulset/zeroray-minio --replicas=0 >/dev/null
      kube -n "$CP_NS" wait --for=delete pod -l app.kubernetes.io/component=minio --timeout=180s >/dev/null
      echo "recording storage stopped"
      ;;
    start)
      kube -n "$CP_NS" scale statefulset/zeroray-minio --replicas=1 >/dev/null
      kube -n "$CP_NS" rollout status statefulset/zeroray-minio --timeout=300s >/dev/null
      echo "recording storage started"
      ;;
    *) hook_die "usage: recording-storage stop|start" ;;
  esac
}

case "${1:-}" in
  recording-storage) shift; recording_storage "$@" ;;
  *) hook_die "unknown command ${1:-(none)}; known: recording-storage" ;;
esac
