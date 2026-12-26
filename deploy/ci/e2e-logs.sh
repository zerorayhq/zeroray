#!/usr/bin/env bash
# Log hook of the live end-to-end suite (ZERORAY_E2E_LOGS_CMD,
# test/e2e/requestid_test.go, FR-MON-01, issue #267): saves the recent
# stdout of every running control plane and data plane pod of the k3d
# installation and of one ray container, one file per instance:
#
#   ZERORAY_E2E_LOGS_DIR/<component>-<instance>.log
#
# Environment: ZERORAY_E2E_KUBE_CONTEXT (written by deploy/ci/k3d-install.sh),
# ZERORAY_E2E_LOGS_DIR, ZERORAY_E2E_LOGS_SINCE (seconds, default 600) and
# ZERORAY_E2E_RAY_NAME (the name passed to ZERORAY_E2E_RAY_CMD; the ray
# runs in Docker next to the cluster, deploy/ci/e2e-ray.sh). It reads only,
# so any context is accepted.
set -euo pipefail

die() { echo "$(basename "$0"): $*" >&2; exit 1; }

out=${ZERORAY_E2E_LOGS_DIR:?set ZERORAY_E2E_LOGS_DIR}
ctx=${ZERORAY_E2E_KUBE_CONTEXT:?set ZERORAY_E2E_KUBE_CONTEXT}
since=${ZERORAY_E2E_LOGS_SINCE:-600}
[[ "$since" =~ ^[0-9]+$ ]] || die "ZERORAY_E2E_LOGS_SINCE must be a number of seconds"
KUBECTL=${KUBECTL:-kubectl}
CP_NS=${CP_NS:-zeroray-controlplane}
DP_NS=${DP_NS:-zeroray-dataplane}
mkdir -p "$out"

kube() { timeout 60s "$KUBECTL" --context "$ctx" --request-timeout=30s "$@"; }

# pod_logs <namespace> <component>: the component's container in every
# running replica (the chart names the container after the component),
# with the log of the container's previous run first when it restarted
# within the window, so records from before a restart are not missed.
pod_logs() {
  local ns=$1 comp=$2 pod n=0
  for pod in $(kube -n "$ns" get pods -l "app.kubernetes.io/name=zeroray,app.kubernetes.io/component=$comp" \
    --field-selector=status.phase=Running -o jsonpath='{.items[*].metadata.name}'); do
    : >"$out/$comp-$pod.log"
    if [[ "$(kube -n "$ns" get "pod/$pod" -o jsonpath="{.status.containerStatuses[?(@.name==\"$comp\")].restartCount}")" != 0 ]]; then
      kube -n "$ns" logs "pod/$pod" -c "$comp" --previous --since="${since}s" >>"$out/$comp-$pod.log" \
        || echo "$(basename "$0"): the previous log of $ns/$pod is unavailable" >&2
      # A run that died mid-line must not merge into the first record.
      echo >>"$out/$comp-$pod.log"
    fi
    kube -n "$ns" logs "pod/$pod" -c "$comp" --since="${since}s" >>"$out/$comp-$pod.log" \
      || die "cannot read the logs of $ns/$pod"
    n=$((n + 1))
  done
  [[ $n -gt 0 ]] || die "no running $comp pod in $ns"
}

pod_logs "$CP_NS" controlplane
pod_logs "$DP_NS" dataplane

name=${ZERORAY_E2E_RAY_NAME:?set ZERORAY_E2E_RAY_NAME}
# The Compose project name of deploy/ci/e2e-ray.sh.
project="zeroray-ray-$(printf '%s' "$name" | tr '[:upper:]' '[:lower:]' | tr -c 'a-z0-9_-' '-')"
container=$(docker ps -q --filter "label=com.docker.compose.project=$project" --filter label=com.docker.compose.service=ray | head -n1)
[[ -n "$container" ]] || die "no running ray container in Compose project $project"
# The ray logs to stdout only; stderr is kept too so nothing is lost.
timeout 60s docker logs --since "${since}s" "$container" >"$out/ray-$name.log" 2>&1 \
  || die "cannot read the logs of ray container $container"
