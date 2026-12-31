#!/usr/bin/env bash
# The runner VM of the three-node cloud run (issues #262 and #264):
# deploy/ci/cloud/gcp-three-node.sh calls it over SSH on a VM next to three
# fresh K3s nodes. The runner is the cluster's external TCP load balancer
# (HAProxy on 443 and 8080 to the three nodes), the users' and rays' side of
# the test, and keeps the results.
#
#   runner.sh setup     packages (Docker, HAProxy), pinned Go, Node.js, Helm,
#                       kubectl; HAProxy for NODE_IPS; a local registry on port
#                       5000 (the nodes pull localhost:5000/... from it through
#                       their K3s registry mirror); needs sudo
#   runner.sh build     builds this checkout's images and pushes them to the
#                       local registry as localhost:5000/zeroray/*:<commit>
#                       (IMAGE_SOURCE=build, the default; IMAGE_SOURCE=published
#                       uses IMAGE_REPO and IMAGE_TAG as they are); with
#                       K3D_IMPORT_CLUSTER it imports them into that k3d cluster
#                       instead (the nightly job)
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
#                       control plane's histograms (NFR-PERF-02, NFR-PERF-03, NFR-PERF-04)
#   runner.sh rolling   rolling restarts of the data plane and a node losing
#                       its only replica gracefully, under load behind
#                       this VM's HAProxy (NFR-OPS-01, issue #408), once with
#                       the load balancer closing a marked-down node's
#                       connections (on-marked-down shutdown-sessions, the
#                       documented setting) and once draining them, then the
#                       replica-loss drill (NFR-HA-01) with the draining one;
#                       writes rolling-summary.txt and restores the setting
#   runner.sh collect   nodes, pods, resource use and the Helm values into RESULTS
#
# The nightly job existing-cluster runs install, verify and a small load on
# a three-server k3d cluster with k3d's load balancer in place of HAProxy,
# so the steps stay working between cloud runs.
#
# Environment: NODE_IPS (setup: the nodes' internal addresses), LB_IP (this
# VM's internal address, a source of connections to Keycloak's port 8080),
# IMAGE_SOURCE (build or published), IMAGE_REPO and IMAGE_TAG (published:
# a release's images, for example ghcr.io/zerorayhq/zeroray and 1.0.0; the
# checkout should then be that release's tag, so that the chart, the
# scripts and the images are one version), RESULTS (default ~/results), LOAD_USERS (users that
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
IMAGE_SOURCE=${IMAGE_SOURCE:-build}
case "$IMAGE_SOURCE" in
  build)
    IMAGE_REPO=${IMAGE_REPO:-localhost:5000/zeroray}
    IMAGE_TAG=${IMAGE_TAG:-$(git -C "$ROOT" rev-parse --short=12 HEAD)} ;;
  published)
    IMAGE_REPO=${IMAGE_REPO:-ghcr.io/zerorayhq/zeroray}
    IMAGE_TAG=${IMAGE_TAG:?IMAGE_SOURCE=published needs IMAGE_TAG} ;;
  *) echo "IMAGE_SOURCE must be build or published" >&2; exit 2 ;;
esac
# Local registry (setup), pinned like the nightly image scan's.
REGISTRY_IMAGE=docker.io/library/registry:3.1.1@sha256:325b4b29b041e82803abeb703e201655e4e23ab83264ec1a7c9ddb0a5b14a6e0
NODE_MAJOR=${NODE_MAJOR:-22}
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
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker.io docker-compose-v2 docker-buildx make haproxy python3-yaml jq git curl >/dev/null
  sudo usermod -aG docker "$USER"
  # Every ray of the load test is a Compose project with a network of its
  # own; Docker's default pools run out after about 30 (LOAD_RAYS is 50).
  # 10.200.0.0/14 in /24s leaves the run's subnet 10.240.0.0/24 alone.
  printf '%s\n' '{"default-address-pools":[{"base":"10.200.0.0/14","size":24}]}' | sudo tee /etc/docker/daemon.json >/dev/null
  sudo systemctl restart docker
  # The image Dockerfiles need BuildKit (RUN --mount).
  sudo docker buildx version >/dev/null || die "docker buildx is missing"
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
  log "Node.js $NODE_MAJOR (newest release, checked against SHASUMS256.txt)"
  local node_version
  node_version=$(curl -fsSL --retry 3 https://nodejs.org/dist/index.json | python3 -c 'import json,sys; m=sys.argv[1]; print(next(r["version"] for r in json.load(sys.stdin) if r["version"].startswith("v"+m+".")))' "$NODE_MAJOR")
  curl -fsSL --retry 3 -o "$tmp/node.tar.xz" "https://nodejs.org/dist/$node_version/node-$node_version-linux-x64.tar.xz"
  [[ "$(curl -fsSL --retry 3 "https://nodejs.org/dist/$node_version/SHASUMS256.txt" | awk -v f="node-$node_version-linux-x64.tar.xz" '$2==f {print $1}')" == "$(sha256sum "$tmp/node.tar.xz" | awk '{print $1}')" ]] \
    || die "checksum of Node.js $node_version"
  sudo rm -rf /usr/local/node && sudo mkdir -p /usr/local/node && sudo tar -C /usr/local/node --strip-components 1 -xJf "$tmp/node.tar.xz"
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
    # on-marked-down shutdown-sessions: connections opened in the seconds
    # before a node is marked down went through it to a replica elsewhere
    # with a node address as client address; closing them makes the
    # clients reconnect through a healthy node (haproxy_local_health).
    servers443+="    server node$i $ip:443 check inter 1s fall 2 rise 2 on-marked-down shutdown-sessions"$'\n'
    servers8080+="    server node$i $ip:8080 check inter 2s fall 2 rise 2"$'\n'
  done
  sudo tee /etc/haproxy/haproxy.cfg >/dev/null <<CFG
global
    log /dev/log local0
    maxconn 20000
defaults
    mode tcp
    log global
    timeout connect 3s
    timeout check 2s
    timeout client 1h
    timeout server 1h
    # A connection to a node that fails (a node or replica going away
    # between two checks) is tried on another node. The 443 backend checks
    # the healthCheckNodePort once it is installed (haproxy_local_health).
    retries 2
    option redispatch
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
  log "local registry on port 5000"
  sudo docker rm -f zeroray-registry >/dev/null 2>&1 || true
  sudo docker run -d --restart=always --name zeroray-registry -p 5000:5000 "$REGISTRY_IMAGE" >/dev/null
  mkdir -p "$RESULTS" "$E2E_DIR"
  chmod 0700 "$E2E_DIR"
  log "setup done"
}

env_path() { export PATH="/usr/local/go/bin:/usr/local/node/bin:$HOME/go/bin:$PATH"; }

build() {
  env_path
  [[ "$IMAGE_SOURCE" == "build" ]] || { log "IMAGE_SOURCE=$IMAGE_SOURCE: nothing to build"; return 0; }
  mkdir -p "$RESULTS"
  log "building the images of $IMAGE_TAG"
  # The build functions of k3d-install.sh, in a shell of their own.
  # shellcheck disable=SC2016 # expanded by that shell
  CLUSTER_KIND=k3s IMAGE_TAG=ci TARGET_TAG=ci TOUR_KIT=0 \
    bash -c '. "$1"; WORK=$(mktemp -d); build_images; rm -rf -- "$WORK"' build "$ROOT/deploy/ci/k3d-install.sh" 2>&1 | tee "$RESULTS/build.log" \
    || die "image build failed (build.log)"
  local c
  if [[ -n "${K3D_IMPORT_CLUSTER:-}" ]]; then
    # The nightly job: import into its k3d cluster (IMAGE_REPO=zeroray,
    # IMAGE_TAG=ci) instead of the registry.
    "${K3D:-k3d}" image import -c "$K3D_IMPORT_CLUSTER" zeroray/controlplane:ci zeroray/dataplane:ci zeroray/acme-ca:ci >/dev/null \
      || die "cannot import the images into k3d cluster $K3D_IMPORT_CLUSTER"
    log "imported zeroray/{controlplane,dataplane,acme-ca}:ci into $K3D_IMPORT_CLUSTER"
    return 0
  fi
  for c in controlplane dataplane acme-ca ray; do
    docker tag "zeroray/$c:ci" "$IMAGE_REPO/$c:$IMAGE_TAG"
    docker push -q "$IMAGE_REPO/$c:$IMAGE_TAG" >/dev/null || die "cannot push $IMAGE_REPO/$c:$IMAGE_TAG"
  done
  log "pushed $IMAGE_REPO/{controlplane,dataplane,acme-ca,ray}:$IMAGE_TAG"
}

install_zeroray() {
  env_path
  mkdir -p "$RESULTS" "$E2E_DIR"
  log "installing $IMAGE_REPO:$IMAGE_TAG with values-ha.yaml on $("$KUBECTL" config current-context)"
  # The bundled Keycloak and MinIO of values-k3d.yaml stay: test
  # dependencies. values-ha.yaml switches the data plane to three replicas
  # behind ServiceLB with externalTrafficPolicy Local (HA_EXTRA_VALUES: further
  # values files after it) and the database to
  # CloudNativePG (K3D_DATABASE installs the operator).
  CLUSTER_KIND=k3s IMAGE_REPO=$IMAGE_REPO IMAGE_TAG=$IMAGE_TAG TOUR_KIT=0 BACKUP_DRILL=0 \
    KEEP_CLUSTER=1 E2E_ENV_FILE=$E2E_ENV_FILE K3D_DATABASE=cloudnativepg \
    EXTRA_VALUES="$ROOT/deploy/helm/zeroray/values-ha.yaml $ROOT/deploy/ci/cloud/values-runner.yaml ${HA_EXTRA_VALUES:-}" KEYCLOAK_EXTRA_SOURCES=${LB_IP:-} \
    "$ROOT/deploy/ci/k3d-install.sh" 2>&1 | tee "$RESULTS/install.log" || die "install failed (install.log)"
  haproxy_local_health
}

# haproxy_local_health: with externalTrafficPolicy Local, a TCP check on 443
# cannot tell a node without a ready data plane replica: ServiceLB still
# accepts there and forwards to a replica on another node through a node
# address, so the data plane sees the session's client address change and
# re-authorizes it on every switch (seen in the existing-cluster job's
# replica-loss drill). kube-proxy answers GET /healthz on the Service's
# healthCheckNodePort with 200 only on a node with a ready local replica, so
# the 443 backend checks that. Nothing to do without this script's HAProxy.
haproxy_local_health() {
  grep -qs '^backend nodes443' /etc/haproxy/haproxy.cfg || return 0
  local port
  port=$("$KUBECTL" -n zeroray-dataplane get service zeroray-dataplane -o jsonpath='{.spec.healthCheckNodePort}')
  [[ "$port" =~ ^[0-9]+$ ]] || die "the data plane Service has no healthCheckNodePort (externalTrafficPolicy Local?)"
  log "HAProxy: 443 backend checks GET /healthz on port $port (healthCheckNodePort)"
  # Idempotent: a second install replaces the port instead of adding one.
  grep -q '^    option httpchk GET /healthz$' /etc/haproxy/haproxy.cfg ||
    sudo sed -i -E '/^backend nodes443$/a\    option httpchk GET /healthz' /etc/haproxy/haproxy.cfg
  sudo sed -i -E -e "/^    server node[0-9]+ [0-9.]+:443 /s/ check port [0-9]+ / check /" \
    -e "/^    server node[0-9]+ [0-9.]+:443 /s/ check / check port $port /" /etc/haproxy/haproxy.cfg
  sudo haproxy -c -q -f /etc/haproxy/haproxy.cfg || die "HAProxy rejects its configuration"
  sudo systemctl reload haproxy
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
  : > "$RESULTS/verify.log"
  # One go test per step, each drill from a steady installation: the drills
  # inject one fault each (NFR-HA-01 to NFR-HA-03), not a fault on top of the
  # recovery from the previous one. The control plane outage goes last: it
  # leaves the data plane unready ("no edge link for over 5 minutes") until
  # the control plane has linked again.
  local step
  for step in 'TestFlowA_|TestFlowC_' '^TestDrill_DataPlaneReplicaLoss$' \
    '^TestDrill_DatabasePrimaryLoss$' '^TestDrill_ControlPlaneUnreachable$'; do
    wait_steady || break
    ( e2e_env
      cd "$ROOT"
      ZERORAY_E2E_DRILLS=1 go test -count=1 -timeout 30m -v -run "$step" ./test/e2e/ ) 2>&1 \
      | tee -a "$RESULTS/verify.log" || break
    step=""
  done
  [[ -z "$step" ]] && return 0
  # The job log is all a reader of a failed CI run gets: the data plane pods,
  # endpoints and recent events, and the warnings and errors of the data
  # plane and ray logs (deploy/ci/e2e-logs.sh, all files in RESULTS/logs).
  "$KUBECTL" get pods -A -o wide -l app.kubernetes.io/component=dataplane || true
  "$KUBECTL" get endpointslices -A -l kubernetes.io/service-name=zeroray-dataplane -o wide || true
  "$KUBECTL" get events -A --sort-by=.lastTimestamp | tail -n 40 || true
  ( e2e_env
    ZERORAY_E2E_LOGS_DIR="$RESULTS/logs" ZERORAY_E2E_LOGS_SINCE=1200 ZERORAY_E2E_RAY_NAME=ci \
      "$ROOT/deploy/ci/e2e-logs.sh" ) || true
  local f c
  mkdir -p "$RESULTS/logs"
  # Every ray container, including those a drill started.
  for c in $(docker ps -aq --filter label=com.docker.compose.service=ray); do
    docker logs --since 20m "$c" >"$RESULTS/logs/ray-$c.log" 2>&1 || true
  done
  for f in "$RESULTS"/logs/controlplane-*.log "$RESULTS"/logs/dataplane-*.log "$RESULTS"/logs/ray-*.log; do
    [[ -f "$f" ]] || continue
    echo "== $(basename "$f"): warnings and errors (last 80)"
    grep -iE 'level=(warn|error)|"level":"(warn|error)"' "$f" | tail -n 80 || true
    echo "== $(basename "$f"): edge links, context changes, revocations, dropped grants (last 40)"
    grep -iE 'context|revok|dropp|closing|edge link' "$f" | grep -viE '"level":"(warn|error)"' | tail -n 40 || true
  done
  die "end-to-end flows or drills failed (verify.log)"
}

# wait_steady: every data plane and control plane pod is Ready (a data plane
# replica is Ready only with an edge link and configuration) and the
# CloudNativePG cluster has its instances, for at most 5 minutes.
wait_steady() {
  log "waiting for a steady installation"
  if ! { "$KUBECTL" -n zeroray-dataplane rollout status deployment/zeroray-dataplane --timeout=300s &&
    "$KUBECTL" -n zeroray-controlplane rollout status deployment/zeroray-controlplane --timeout=300s &&
    "$KUBECTL" -n zeroray-dataplane wait pod -l app.kubernetes.io/component=dataplane --for=condition=Ready --timeout=300s &&
    "$KUBECTL" -n zeroray-controlplane wait pod -l app.kubernetes.io/component=controlplane --for=condition=Ready --timeout=300s &&
    "$KUBECTL" wait clusters.postgresql.cnpg.io --all -A --for=condition=Ready --timeout=300s; }; then
    log "the installation did not become steady"
    return 1
  fi
}

# metrics_forwards <namespace> <component> <first port>: a port-forward to
# the observability listener (pod loopback, port 9090, plain HTTP) of every
# pod of the component, waited for until it forwards; sets METRICS_URLS
# (comma-separated) and adds the PIDs to PF_PIDS.
metrics_forwards() {
  local ns=$1 comp=$2 port=$3 pod log
  METRICS_URLS=""
  for pod in $("$KUBECTL" -n "$ns" get pods -l "app.kubernetes.io/component=$comp" -o name); do
    log="$E2E_DIR/pf-$comp-$port.log"
    "$KUBECTL" -n "$ns" port-forward "$pod" "$port:9090" >"$log" 2>&1 &
    PF_PIDS+=("$!")
    for _ in $(seq 1 20); do grep -q '^Forwarding from' "$log" && break; sleep 1; done
    grep -q '^Forwarding from' "$log" || die "no port-forward to $pod:9090 ($(cat "$log"))"
    METRICS_URLS+="${METRICS_URLS:+,}http://127.0.0.1:$port/metrics"
    port=$((port + 1))
  done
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
  metrics_forwards zeroray-dataplane dataplane 19100; dp=$METRICS_URLS
  metrics_forwards zeroray-controlplane controlplane 19200; cp=$METRICS_URLS
  log "load test: $LOAD_SESSIONS sessions, $LOAD_APPS applications, $LOAD_RAYS rays, $LOAD_DURATION"
  # go run exits 1 for any failure, also one before a report is written:
  # never judge an earlier run's report.
  rm -f -- "$RESULTS/load-report.md"
  # set -e would end the script at the failing pipeline before rc is read.
  set +e
  ( e2e_env
    cd "$ROOT"
    ZERORAY_LOAD_USERS_FILE=$users go run ./test/e2e/cmd/loadtest -disposable \
      -sessions "$LOAD_SESSIONS" -apps "$LOAD_APPS" -rays "$LOAD_RAYS" -duration "$LOAD_DURATION" \
      -dataplane-metrics "$dp" -controlplane-metrics "$cp" -out "$RESULTS/load-report.md" ) 2>&1 | tee "$RESULTS/load.log"
  local rc=${PIPESTATUS[0]}
  set -e
  "$KUBECTL" top nodes > "$RESULTS/load-top-nodes.txt" 2>&1 || true
  "$KUBECTL" top pods -A > "$RESULTS/load-top-pods.txt" 2>&1 || true
  [[ "$rc" == "0" ]] && return 0
  # A scaled-down run (the nightly job) never passes the NFR-PERF-01 sizing
  # check by design. LOAD_SCALED_DOWN=1 accepts exactly that: every other
  # check of the report must pass, and the sizing row is the only failure.
  if [[ "${LOAD_SCALED_DOWN:-0}" == "1" && "$rc" == "1" ]] && scaled_down_ok "$RESULTS/load-report.md"; then
    log "scaled-down load run: every check but the NFR-PERF-01 sizing passed"
    return 0
  fi
  die "load test did not pass (exit $rc, load-report.md)"
}

# scaled_down_ok REPORT: the check table (the table under the "| Check"
# header; later informational tables such as the decision phases do not
# count) has rows, every row but the sizing row ends in "pass", and the
# sizing row is present.
scaled_down_ok() {
  awk -F'|' '
    /^\| Check / { checks=1; next }
    !/^\| / { checks=0; next }
    !checks || /^\| ---/ { next }
    { n++; name=$2; res=$5; gsub(/^ +| +$/, "", name); gsub(/[ *]/, "", res)
      if (name == "NFR-PERF-01 sizing") { sizing=1; next }
      if (res != "pass") bad=1 }
    END { exit !(n > 1 && sizing && !bad) }' "$1"
}

# haproxy_close_on_down 1|0: whether the 443 backend closes a node's
# connections when its health check marks it down
# (on-marked-down shutdown-sessions) or leaves them to finish (0).
haproxy_close_on_down() {
  grep -qs '^backend nodes443' /etc/haproxy/haproxy.cfg || die "no HAProxy of this script"
  sudo sed -i -E '/^    server node[0-9]+ [0-9.]+:443 /s/ on-marked-down shutdown-sessions//' /etc/haproxy/haproxy.cfg
  if [[ "$1" == "1" ]]; then
    sudo sed -i -E '/^    server node[0-9]+ [0-9.]+:443 /s/$/ on-marked-down shutdown-sessions/' /etc/haproxy/haproxy.cfg
  fi
  sudo haproxy -c -q -f /etc/haproxy/haproxy.cfg || die "HAProxy rejects its configuration"
  sudo systemctl reload haproxy
  log "HAProxy 443 backend: $(grep -E '^    server node1 ' /etc/haproxy/haproxy.cfg | sed 's/^ *//')"
}

# rolling_test <label> <go test -run pattern> [env...]: one go test with the
# drills enabled, its output in RESULTS/rolling-<label>.log and its result
# as a line of RESULTS/rolling-summary.txt; never ends the script.
rolling_test() {
  local label=$1 pattern=$2 rc since
  shift 2
  wait_steady || { echo "$label: not run, the installation was not steady" >> "$RESULTS/rolling-summary.txt"; return 0; }
  since=$(date +%s)
  set +e
  ( e2e_env
    cd "$ROOT"
    env "$@" ZERORAY_E2E_DRILLS=1 go test -count=1 -timeout 40m -v -run "$pattern" ./test/e2e/ ) 2>&1 \
    | tee "$RESULTS/rolling-$label.log"
  rc=${PIPESTATUS[0]}
  set -e
  # A killed stop-node-replica.sh would leave its node cordoned, and every
  # later step would wait for a replica that cannot be scheduled.
  local n
  for n in $("$KUBECTL" get nodes -o jsonpath='{range .items[?(@.spec.unschedulable==true)]}{.metadata.name}{" "}{end}' 2>/dev/null); do
    log "uncordoning $n, left cordoned by $label"
    "$KUBECTL" uncordon "$n" || true
  done
  { printf '%s: %s\n' "$label" "$([[ "$rc" == "0" ]] && echo pass || echo "FAIL (exit $rc)")"
    grep -E 'requests over [0-9]+ connections, [0-9]+ failed|requests after the failover window failed|^\s+--- (PASS|FAIL)' "$RESULTS/rolling-$label.log" | sed 's/^/    /' || true
    # Whether the load balancer marked a node down during the step: only
    # then do the two settings differ.
    local journal downs=unknown
    # HAProxy logs each event twice (its own [WARNING] line and syslog's).
    if journal=$(sudo journalctl -u haproxy --since "@$since" --no-pager); then
      downs=$(grep -E 'Server nodes443/node[0-9]+ is DOWN' <<<"$journal" | grep -vc 'WARNING' || true)
    fi
    printf '    HAProxy marked a 443 server down %s times\n' "$downs"
  } >> "$RESULTS/rolling-summary.txt"
}

# rolling: issue #408. The documented load balancer setting closes a node's
# connections when the node is marked down, which the replica-loss drill
# needs (ADR-0059) but which may also cut the graceful drain of a replica
# that stops. Under the load of TestUpgradeUnderLoad (no request may fail),
# with each setting: three rolling restarts of the data plane, then a node
# that loses its only replica gracefully (stop-node-replica.sh), the case
# in which the load balancer marks the node down while the replica still
# drains.
# Then the replica-loss drill with the setting that drains.
rolling() {
  env_path
  mkdir -p "$RESULTS"
  : > "$RESULTS/rolling-summary.txt"
  local restart nodestop k
  printf -v k '%q' "$KUBECTL"
  restart="for i in 1 2 3; do $k -n zeroray-dataplane rollout restart deployment/zeroray-dataplane && $k -n zeroray-dataplane rollout status deployment/zeroray-dataplane --timeout 10m || exit 1; sleep 20; done"
  printf -v nodestop 'KUBECTL=%q %q' "$KUBECTL" "$ROOT/deploy/ci/cloud/stop-node-replica.sh"
  haproxy_close_on_down 1
  rolling_test restart-close '^TestUpgradeUnderLoad_NFR_OPS_01$' "ZERORAY_E2E_UPGRADE_CMD=$restart"
  rolling_test nodestop-close '^TestUpgradeUnderLoad_NFR_OPS_01$' "ZERORAY_E2E_UPGRADE_CMD=$nodestop"
  haproxy_close_on_down 0
  rolling_test restart-drain '^TestUpgradeUnderLoad_NFR_OPS_01$' "ZERORAY_E2E_UPGRADE_CMD=$restart"
  rolling_test nodestop-drain '^TestUpgradeUnderLoad_NFR_OPS_01$' "ZERORAY_E2E_UPGRADE_CMD=$nodestop"
  rolling_test drill-drain '^TestDrill_DataPlaneReplicaLoss$'
  haproxy_close_on_down 1
  cat "$RESULTS/rolling-summary.txt"
  ! grep -q ': FAIL\|: not run' "$RESULTS/rolling-summary.txt" || die "a rolling step failed (rolling-summary.txt)"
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
  log "results in $RESULTS: $(find "$RESULTS" -maxdepth 1 -type f -printf '%f ')"
}

case "${1:-}" in
  setup) setup ;;
  build) build ;;
  install) install_zeroray ;;
  verify) verify ;;
  load) load ;;
  rolling) rolling ;;
  collect) collect ;;
  *) echo "usage: $0 setup|build|install|verify|load|rolling|collect" >&2; exit 2 ;;
esac
