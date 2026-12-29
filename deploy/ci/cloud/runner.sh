#!/usr/bin/env bash
# The runner VM of the three-node cloud run (issues #262 and #264):
# deploy/ci/cloud/gcp-three-node.sh calls it over SSH on a VM next to three
# fresh K3s nodes. The runner is the cluster's external TCP load balancer
# (HAProxy on 443 and 8080 to the three nodes), the users' and rays' side of
# the test, and keeps the results.
#
#   runner.sh setup     packages (Docker, HAProxy), pinned Go, Helm, kubectl;
#                       HAProxy for NODE_IPS; needs sudo
#   runner.sh install   deploy/ci/k3d-install.sh on the existing cluster
#                       (CLUSTER_KIND=k3s) with values-ha.yaml: the fresh install
#                       of issue #262 and every check of the k3d job that does
#                       not need k3d (see that script)
#   runner.sh verify    live end-to-end flows A and C and the drills on the
#                       three nodes: a data plane replica lost under load
#                       (NFR-HA-01), the PostgreSQL primary lost (NFR-HA-03), the
#                       control plane unreachable (NFR-HA-02)
#   runner.sh load      the load test at the NFR-PERF-01 sizing
#                       (test/e2e/cmd/loadtest) with the data plane's and the
#                       control plane's histograms (NFR-PERF-02, NFR-PERF-03)
#   runner.sh collect   nodes, pods, resource use and the Helm values into RESULTS
#
# The nightly job existing-cluster runs install, verify and a small load on
# a three-server k3d cluster with k3d's load balancer in place of HAProxy,
# so the steps stay working between cloud runs.
#
# Environment: NODE_IPS (setup: the nodes' internal addresses), LB_IP (this
# VM's internal address, a source of connections to Keycloak's port 8080), IMAGE_REPO and IMAGE_TAG (default the published
# images of 1.0.0-rc.3), RESULTS (default ~/results), LOAD_USERS (users that
# log in, default 100), NAMED_USERS (further users that only exist, default
# 1900, so the realm holds the 2,000 named users of NFR-PERF-01),
# LOAD_DURATION (default 10m), LOAD_SESSIONS, LOAD_APPS, LOAD_RAYS (default the
# sizing: 500, 200, 50).
#
# Everything secret stays on this VM in mode 0600 files under ~/e2e and is
# never written to RESULTS.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)
RESULTS=${RESULTS:-$HOME/results}
E2E_DIR=${E2E_DIR:-$HOME/e2e}
E2E_ENV_FILE=$E2E_DIR/e2e.env
IMAGE_REPO=${IMAGE_REPO:-ghcr.io/zerorayhq/zeroray}
IMAGE_TAG=${IMAGE_TAG:-1.0.0-rc.3}
LOAD_USERS=${LOAD_USERS:-100}
NAMED_USERS=${NAMED_USERS:-1900}
LOAD_DURATION=${LOAD_DURATION:-10m}
LOAD_SESSIONS=${LOAD_SESSIONS:-500}
LOAD_APPS=${LOAD_APPS:-200}
LOAD_RAYS=${LOAD_RAYS:-50}
KUBECTL=${KUBECTL:-kubectl}
# Pinned tool versions; the downloads are checked against the publishers'
# SHA-256 files.
HELM_VERSION=${HELM_VERSION:-v3.19.0}
KUBECTL_VERSION=${KUBECTL_VERSION:-v1.31.5}

log() { printf '%s runner: %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
die() { log "FAIL: $*"; exit 1; }

# fetch_checked <url> <sha256 url> <file>: download and compare with the
# first field of the published checksum file.
fetch_checked() {
  curl -fsSL --retry 3 -o "$3" "$1"
  local want got
  want=$(curl -fsSL --retry 3 "$2" | awk '{print $1; exit}')
  got=$(sha256sum "$3" | awk '{print $1}')
  [[ -n "$want" && "$want" == "$got" ]] || die "checksum of $1: got $got, want $want"
}

setup() {
  [[ -n "${NODE_IPS:-}" ]] || die "setup needs NODE_IPS"
  log "packages"
  sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker.io docker-compose-v2 haproxy python3-yaml jq git curl >/dev/null
  sudo usermod -aG docker "$USER"
  local tmp; tmp=$(mktemp -d)
  local go_version
  go_version=$(sed -n 's/^toolchain go//p' "$ROOT/go.mod")
  [[ -n "$go_version" ]] || go_version=$(sed -n 's/^go //p' "$ROOT/go.mod")
  if [[ "$(/usr/local/go/bin/go version 2>/dev/null)" != *"go$go_version "* ]]; then
    log "Go $go_version"
    curl -fsSL --retry 3 -o "$tmp/go.json" "https://go.dev/dl/?mode=json&include=all"
    local sum
    sum=$(python3 -c 'import json,sys; v="go"+sys.argv[2]; print(next(f["sha256"] for r in json.load(open(sys.argv[1])) if r["version"]==v for f in r["files"] if f["os"]=="linux" and f["arch"]=="amd64" and f["kind"]=="archive"))' "$tmp/go.json" "$go_version")
    curl -fsSL --retry 3 -o "$tmp/go.tgz" "https://go.dev/dl/go$go_version.linux-amd64.tar.gz"
    [[ "$(sha256sum "$tmp/go.tgz" | awk '{print $1}')" == "$sum" ]] || die "checksum of Go $go_version"
    sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf "$tmp/go.tgz"
  fi
  log "Helm $HELM_VERSION, kubectl $KUBECTL_VERSION"
  fetch_checked "https://get.helm.sh/helm-$HELM_VERSION-linux-amd64.tar.gz" \
    "https://get.helm.sh/helm-$HELM_VERSION-linux-amd64.tar.gz.sha256sum" "$tmp/helm.tgz"
  tar -C "$tmp" -xzf "$tmp/helm.tgz" && sudo install -m 0755 "$tmp/linux-amd64/helm" /usr/local/bin/helm
  fetch_checked "https://dl.k8s.io/release/$KUBECTL_VERSION/bin/linux/amd64/kubectl" \
    "https://dl.k8s.io/release/$KUBECTL_VERSION/bin/linux/amd64/kubectl.sha256" "$tmp/kubectl"
  sudo install -m 0755 "$tmp/kubectl" /usr/local/bin/kubectl
  rm -rf -- "$tmp"
  log "HAProxy in front of $NODE_IPS (443 and 8080, TCP, health checked)"
  local ip servers443="" servers8080="" i=0
  for ip in $NODE_IPS; do
    i=$((i + 1))
    servers443+="    server node$i $ip:443 check inter 2s fall 2 rise 2"$'\n'
    servers8080+="    server node$i $ip:8080 check inter 2s fall 2 rise 2"$'\n'
  done
  sudo tee /etc/haproxy/haproxy.cfg >/dev/null <<CFG
global
    log /dev/log local0
    maxconn 20000
defaults
    mode tcp
    log global
    timeout connect 5s
    timeout client 1h
    timeout server 1h
frontend https
    bind :443
    default_backend nodes443
backend nodes443
    balance leastconn
$servers443
frontend keycloak
    bind :8080
    default_backend nodes8080
backend nodes8080
    balance leastconn
$servers8080
CFG
  sudo systemctl restart haproxy
  mkdir -p "$RESULTS" "$E2E_DIR"
  chmod 0700 "$E2E_DIR"
  log "setup done"
}

env_path() { export PATH="/usr/local/go/bin:$HOME/go/bin:$PATH"; }

install_zeroray() {
  env_path
  mkdir -p "$RESULTS" "$E2E_DIR"
  log "installing $IMAGE_REPO:$IMAGE_TAG with values-ha.yaml on $("$KUBECTL" config current-context)"
  # The bundled Keycloak and MinIO of values-k3d.yaml stay: test
  # dependencies. values-ha.yaml switches the data plane to three replicas
  # behind ServiceLB with externalTrafficPolicy Local and the database to
  # CloudNativePG (K3D_DATABASE installs the operator).
  CLUSTER_KIND=k3s IMAGE_REPO=$IMAGE_REPO IMAGE_TAG=$IMAGE_TAG TOUR_KIT=0 BACKUP_DRILL=0 \
    KEEP_CLUSTER=1 E2E_ENV_FILE=$E2E_ENV_FILE K3D_DATABASE=cloudnativepg \
    EXTRA_VALUES="$ROOT/deploy/helm/zeroray/values-ha.yaml" KEYCLOAK_EXTRA_SOURCES=${LB_IP:-} \
    "$ROOT/deploy/ci/k3d-install.sh" 2>&1 | tee "$RESULTS/install.log"
  [[ "${PIPESTATUS[0]}" == "0" ]] || die "install failed (install.log)"
}

e2e_env() {
  set -a
  # shellcheck source=/dev/null # written by k3d-install.sh
  . "$E2E_ENV_FILE"
  set +a
  # The rays of the tests run on this VM without the remote-access targets,
  # with one tunnel per data plane replica (docs/operations/rays.md).
  export REMOTE_TARGETS=0
  ZERORAY_RAY_TUNNELS=$("$KUBECTL" -n zeroray-dataplane get deployment/zeroray-dataplane -o jsonpath='{.spec.replicas}')
  export ZERORAY_RAY_TUNNELS
}

verify() {
  env_path
  log "live end-to-end flows A and C and the drills (NFR-HA-01, NFR-HA-02, NFR-HA-03)"
  ( e2e_env
    cd "$ROOT"
    ZERORAY_E2E_DRILLS=1 go test -count=1 -timeout 60m -v \
      -run 'TestFlowA_|TestFlowC_|TestDrill_DataPlaneReplicaLoss|TestDrill_DatabasePrimaryLoss|TestDrill_ControlPlaneUnreachable' \
      ./test/e2e/ ) 2>&1 | tee "$RESULTS/verify.log"
  [[ "${PIPESTATUS[0]}" == "0" ]] || die "end-to-end flows or drills failed (verify.log)"
}

# metrics_forwards <namespace> <component> <first port>: a port-forward to
# the observability listener (pod loopback, port 9090) of every pod of the
# component; prints the URLs comma-separated.
metrics_forwards() {
  local ns=$1 comp=$2 port=$3 pod urls=""
  for pod in $("$KUBECTL" -n "$ns" get pods -l "app.kubernetes.io/component=$comp" -o name); do
    "$KUBECTL" -n "$ns" port-forward "$pod" "$port:9090" >"$E2E_DIR/pf-$comp-$port.log" 2>&1 &
    PF_PIDS+=("$!")
    urls+="${urls:+,}http://127.0.0.1:$port/metrics"
    port=$((port + 1))
  done
  echo "$urls"
}

load() {
  env_path
  PF_PIDS=()
  trap 'kill "${PF_PIDS[@]}" 2>/dev/null || true' EXIT
  local kc_pw users="$E2E_DIR/load-users.txt"
  kc_pw=$("$KUBECTL" -n zeroray-controlplane get secret zeroray-generated -o jsonpath='{.data.keycloak-admin-password}' | base64 -d)
  [[ -n "$kc_pw" ]] || die "no Keycloak administrator password"
  log "load users: $LOAD_USERS that log in, $NAMED_USERS more that only exist"
  python3 "$ROOT/deploy/ci/cloud/load-users.py" --base-url http://keycloak.zeroray.localhost:8080 \
    --connect 127.0.0.1:8080 --realm zeroray-dev --count "$LOAD_USERS" --named "$NAMED_USERS" \
    --out "$users" <<<"$kc_pw" | tee "$RESULTS/load-users.log"
  local dp cp
  dp=$(metrics_forwards zeroray-dataplane dataplane 19100)
  cp=$(metrics_forwards zeroray-controlplane controlplane 19200)
  sleep 3
  log "load test: $LOAD_SESSIONS sessions, $LOAD_APPS applications, $LOAD_RAYS rays, $LOAD_DURATION"
  ( e2e_env
    cd "$ROOT"
    ZERORAY_LOAD_USERS_FILE=$users go run ./test/e2e/cmd/loadtest -disposable \
      -sessions "$LOAD_SESSIONS" -apps "$LOAD_APPS" -rays "$LOAD_RAYS" -duration "$LOAD_DURATION" \
      -dataplane-metrics "$dp" -controlplane-metrics "$cp" -out "$RESULTS/load-report.md" ) 2>&1 | tee "$RESULTS/load.log"
  local rc=${PIPESTATUS[0]}
  "$KUBECTL" top nodes > "$RESULTS/load-top-nodes.txt" 2>&1 || true
  "$KUBECTL" top pods -A > "$RESULTS/load-top-pods.txt" 2>&1 || true
  [[ "$rc" == "0" ]] || die "load test did not pass (exit $rc, load-report.md)"
}

collect() {
  mkdir -p "$RESULTS"
  {
    echo "# Three-node run, $(date -u +%Y-%m-%dT%H:%MZ)"
    echo "images: $IMAGE_REPO:$IMAGE_TAG, checkout $(git -C "$ROOT" rev-parse --short HEAD)"
    "$KUBECTL" get nodes -o wide
    "$KUBECTL" version 2>/dev/null | sed 's/^/kubectl version: /'
    "$KUBECTL" get pods -A -o wide
  } > "$RESULTS/cluster.txt" 2>&1 || true
  # The values, not the generated Secrets: the release's user-supplied values
  # hold no passwords in this setup (k3d-install.sh passes none on the command line).
  helm get values zeroray -n zeroray -o yaml > "$RESULTS/helm-values.yaml" 2>&1 || true
  "$KUBECTL" top nodes > "$RESULTS/top-nodes.txt" 2>&1 || true
  X
}

case "${1:-}" in
  setup) setup ;;
  install) install_zeroray ;;
  verify) verify ;;
  load) load ;;
  collect) collect ;;
  *) echo "usage: $0 setup|install|verify|load|collect" >&2; exit 2 ;;
esac
