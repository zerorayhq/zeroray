#!/usr/bin/env bash
# The Prometheus Operator and Grafana of the nightly workflow
# (.github/workflows/nightly.yml, FR-MON-04): kube-prometheus-stack as
# release "kps" in namespace monitoring, with the values in
# kube-prometheus-stack.yaml next to this script.
#
#   monitoring.sh fetch          download the pinned chart and verify its SHA-256
#   monitoring.sh install        install it on the current kubectl context and wait
#                                (PRE_INSTALL_HOOK of deploy/ci/k3d-install.sh: after
#                                the cluster exists, before ZeroRay, whose
#                                ServiceMonitor and PrometheusRule need the CRDs)
#   monitoring.sh port-forward   Prometheus on localhost:$PROMETHEUS_PORT and Grafana
#                                on localhost:$GRAFANA_PORT (the URLs of the tour
#                                profile k3d-monitoring), restarted when a pod restarts
#
# The chart is pinned by version and by the SHA-256 of its archive; the
# download is refused when the checksum differs. Override both together.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
KPS_VERSION=${KPS_VERSION:-79.1.0}
KPS_SHA256=${KPS_SHA256:-9f2f6cfb01abf86bcb260b69c0c646aee4c61409d748289060a79f5a583e9b77}
KPS_REPO=${KPS_REPO:-https://prometheus-community.github.io/helm-charts}
KPS_DIR=${KPS_DIR:-/tmp/e2e/kube-prometheus-stack}
KPS_NS=monitoring
KPS_RELEASE=kps
PROMETHEUS_PORT=${PROMETHEUS_PORT:-19090}
GRAFANA_PORT=${GRAFANA_PORT:-13000}
TIMEOUT=${TIMEOUT:-10m}
HELM=${HELM:-helm}
KUBECTL=${KUBECTL:-kubectl}
archive="$KPS_DIR/kube-prometheus-stack-$KPS_VERSION.tgz"

log() { printf '%s monitoring: %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
die() { log "FAIL: $*"; exit 1; }

fetch() {
  mkdir -p "$KPS_DIR"
  if [[ ! -f "$archive" ]]; then
    "$HELM" pull kube-prometheus-stack --repo "$KPS_REPO" --version "$KPS_VERSION" --destination "$KPS_DIR" \
      || { log "newest versions in $KPS_REPO:"
        curl -fsSL "$KPS_REPO/index.yaml" | sed -n '/^  kube-prometheus-stack:/,/^  [a-z]/p' \
          | sed -n 's/^    version: //p' | head -n 10 >&2 || true
        die "cannot download kube-prometheus-stack $KPS_VERSION"; }
  fi
  local sum; sum=$(sha256sum "$archive" | cut -d' ' -f1)
  if [[ "$sum" != "$KPS_SHA256" ]]; then
    rm -f -- "$archive"
    die "kube-prometheus-stack-$KPS_VERSION.tgz has SHA-256 $sum, expected $KPS_SHA256"
  fi
  log "kube-prometheus-stack $KPS_VERSION verified ($sum)"
}

install() {
  [[ -f "$archive" ]] || fetch
  log "installing kube-prometheus-stack $KPS_VERSION in $KPS_NS"
  "$HELM" upgrade --install "$KPS_RELEASE" "$archive" --namespace "$KPS_NS" --create-namespace \
    -f "$here/kube-prometheus-stack.yaml" --wait --timeout "$TIMEOUT" >/dev/null \
    || { "$KUBECTL" -n "$KPS_NS" get pods -o wide >&2 || true; "$KUBECTL" -n "$KPS_NS" describe pods >&2 || true; die "kube-prometheus-stack did not become ready"; }
  for crd in servicemonitors podmonitors prometheusrules; do
    "$KUBECTL" wait --for=condition=Established "crd/$crd.monitoring.coreos.com" --timeout 120s >/dev/null \
      || die "CRD $crd.monitoring.coreos.com is not established"
  done
  # The operator creates the Prometheus StatefulSet after the release.
  for _ in $(seq 1 60); do
    "$KUBECTL" -n "$KPS_NS" get statefulset "prometheus-$KPS_RELEASE-prometheus" >/dev/null 2>&1 && break
    sleep 5
  done
  "$KUBECTL" -n "$KPS_NS" rollout status "statefulset/prometheus-$KPS_RELEASE-prometheus" --timeout "$TIMEOUT" >/dev/null \
    || die "Prometheus did not start"
  log "kube-prometheus-stack ready"
}

port_forward() {
  local dir=${E2E_ENV_FILE:+$(dirname "$E2E_ENV_FILE")}
  dir=${dir:-$KPS_DIR}
  mkdir -p "$dir"
  # persistent_port_forward and stop_persistent_port_forward of the install
  # script (sourcing it runs nothing).
  # shellcheck source=../k3d-install.sh
  . "$here/../k3d-install.sh"
  local pf
  stop_persistent_port_forward "$dir/prometheus-port-forward.pid"
  pf=$(persistent_port_forward "$KPS_NS" "$KPS_RELEASE-prometheus" "$PROMETHEUS_PORT:9090" "$dir/prometheus-port-forward.log") \
    || die "no port-forward to Prometheus on $PROMETHEUS_PORT"
  echo "$pf" > "$dir/prometheus-port-forward.pid"
  stop_persistent_port_forward "$dir/grafana-port-forward.pid"
  pf=$(persistent_port_forward "$KPS_NS" "$KPS_RELEASE-grafana" "$GRAFANA_PORT:80" "$dir/grafana-port-forward.log") \
    || die "no port-forward to Grafana on $GRAFANA_PORT"
  echo "$pf" > "$dir/grafana-port-forward.pid"
  local ok=""
  for _ in $(seq 1 30); do
    if curl -fsS --max-time 5 "http://127.0.0.1:$PROMETHEUS_PORT/-/ready" >/dev/null 2>&1 \
      && curl -fsS --max-time 5 "http://127.0.0.1:$GRAFANA_PORT/api/health" >/dev/null 2>&1; then ok=1; break; fi
    sleep 2
  done
  [[ -n "$ok" ]] || die "Prometheus or Grafana does not answer through the port-forward"
  log "Prometheus on http://localhost:$PROMETHEUS_PORT, Grafana on http://localhost:$GRAFANA_PORT"
}

case "${1:-}" in
  fetch) fetch ;;
  install) install ;;
  port-forward) port_forward ;;
  *) echo "usage: $0 fetch|install|port-forward" >&2; exit 2 ;;
esac
