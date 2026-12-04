#!/usr/bin/env bash
# Scrape hook of the live end-to-end suite (ZERORAY_E2E_SCRAPE_CMD,
# test/e2e/metrics_test.go, issue #159): saves the /metrics output of every
# control plane and data plane pod of the k3d installation and of one ray
# container, one file per instance:
#
#   ZERORAY_E2E_SCRAPE_DIR/<component>-<instance>.prom
#
# The observability listener stays on the pod's loopback in the k3d profile
# (api/spec/observability.md section 1), so the pods are reached through
# "kubectl port-forward", which connects inside the pod's network namespace.
# The ray runs in Docker next to the cluster (deploy/ci/e2e-ray.sh); its
# image has BusyBox, so the request runs inside the container.
#
# Environment: ZERORAY_E2E_KUBE_CONTEXT (written by deploy/ci/k3d-install.sh),
# ZERORAY_E2E_SCRAPE_DIR, ZERORAY_E2E_RAY_NAME (the name passed to
# ZERORAY_E2E_RAY_CMD). It reads only, so any context is accepted.
set -euo pipefail

die() { echo "$(basename "$0"): $*" >&2; exit 1; }

out=${ZERORAY_E2E_SCRAPE_DIR:?set ZERORAY_E2E_SCRAPE_DIR}
ctx=${ZERORAY_E2E_KUBE_CONTEXT:?set ZERORAY_E2E_KUBE_CONTEXT}
KUBECTL=${KUBECTL:-kubectl}
PORT=${METRICS_PORT:-9090}
CP_NS=${CP_NS:-zeroray-controlplane}
DP_NS=${DP_NS:-zeroray-dataplane}
mkdir -p "$out"
work=$(mktemp -d)
pids=()
cleanup() {
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
  rm -rf -- "$work"
}
trap cleanup EXIT

kube() { timeout 60s "$KUBECTL" --context "$ctx" --request-timeout=30s "$@"; }

# fetch <url> <file>: plain HTTP on loopback (the k3d profile); with
# metrics.enabled the listener speaks TLS only, so retry over HTTPS without
# verification (nothing secret is fetched, and the target is a local
# port-forward).
fetch() {
  curl -fsS --max-time 20 -o "$2" "http://$1/metrics" 2>/dev/null \
    || curl -fsSk --max-time 20 -o "$2" "https://$1/metrics"
}

# scrape_pods <namespace> <component>
scrape_pods() {
  local ns=$1 comp=$2 pod log port n=0
  for pod in $(kube -n "$ns" get pods -l "app.kubernetes.io/name=zeroray,app.kubernetes.io/component=$comp" \
    --field-selector=status.phase=Running -o jsonpath='{.items[*].metadata.name}'); do
    log="$work/$pod.log"
    "$KUBECTL" --context "$ctx" -n "$ns" port-forward "pod/$pod" ":$PORT" </dev/null >"$log" 2>&1 &
    pids+=($!)
    port=""
    for _ in $(seq 1 60); do
      port=$(sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9]*\) .*/\1/p' "$log" | head -n1)
      [[ -n "$port" ]] && break
      sleep 0.5
    done
    [[ -n "$port" ]] || die "no port-forward to $ns/$pod: $(cat "$log")"
    fetch "127.0.0.1:$port" "$out/$comp-$pod.prom" || die "cannot scrape $ns/$pod"
    n=$((n + 1))
  done
  [[ $n -gt 0 ]] || die "no running $comp pod in $ns"
}

scrape_pods "$CP_NS" controlplane
scrape_pods "$DP_NS" dataplane

name=${ZERORAY_E2E_RAY_NAME:?set ZERORAY_E2E_RAY_NAME}
# The Compose project name of deploy/ci/e2e-ray.sh.
project="zeroray-ray-$(printf '%s' "$name" | tr '[:upper:]' '[:lower:]' | tr -c 'a-z0-9_-' '-')"
container=$(docker ps -q --filter "label=com.docker.compose.project=$project" --filter label=com.docker.compose.service=ray | head -n1)
[[ -n "$container" ]] || die "no running ray container in Compose project $project"
# BusyBox wget, or a bare HTTP/1.0 request through BusyBox nc.
timeout 30s docker exec "$container" sh -c \
  "wget -qO- http://127.0.0.1:$PORT/metrics 2>/dev/null || printf 'GET /metrics HTTP/1.0\r\nHost: localhost\r\n\r\n' | nc -w 10 127.0.0.1 $PORT | sed '1,/^\r*\$/d'" \
  >"$out/ray-$name.prom" || die "cannot scrape ray container $container"
[[ -s "$out/ray-$name.prom" ]] || die "empty /metrics from ray container $container"
