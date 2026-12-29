#!/usr/bin/env bash
# Installs ZeroRay with Helm on a fresh k3d cluster and checks the result
# (issue #38, specification sections 5.13 and 10 WS12, NFR-OPS-01,
# FR-CON-01). CI runs it on every pull request that touches deploy/ and on
# main; developers run it on the development VM.
#
#   deploy/ci/k3d-install.sh            build images, create the cluster, install, verify
#   KEEP_CLUSTER=1 deploy/ci/k3d-install.sh   leave the cluster running afterwards
#   SKIP_BUILD=1 deploy/ci/k3d-install.sh     reuse existing zeroray/*:ci images
#   K3D_AGENTS=2 deploy/ci/k3d-install.sh     agent nodes (default 1; the older AGENTS also works)
#   K3D_CREATE_TIMEOUT=600s deploy/ci/k3d-install.sh   cluster create timeout, with a unit (default 360s)
#   BACKUP_DRILL=0 deploy/ci/k3d-install.sh  skip the backup and restore drill (ADR-0055)
#   K3D_DATABASE=cloudnativepg deploy/ci/k3d-install.sh  CloudNativePG (operator + 3 instances) instead
#                                       of the single bundled PostgreSQL, with the primary-kill
#                                       drill (NFR-HA-03; FAILOVER_WINDOW, default 30 s)
#   TOUR_KIT=0 deploy/ci/k3d-install.sh  leave out the feature tour kit (see setup_tour_kit)
#   EXTRA_VALUES="a.yaml b.yaml" deploy/ci/k3d-install.sh  further values files after values-k3d.yaml
#                                       (word-split; the nightly workflow adds
#                                       deploy/ci/nightly/zeroray-monitoring.yaml)
#   PRE_INSTALL_HOOK="<command>" deploy/ci/k3d-install.sh  run a shell command once the cluster exists,
#                                       before the chart is installed (the nightly workflow installs
#                                       the Prometheus Operator with deploy/ci/nightly/monitoring.sh)
#   CLUSTER_KIND=k3s deploy/ci/k3d-install.sh  install on the existing K3s cluster of the current
#                                       kubectl context instead of creating a k3d cluster
#                                       (issues #262 and #264, see use_existing_cluster)
#   TARGETS_REGISTRY=<repo> deploy/ci/k3d-install.sh  pull the sample target images from
#                                       <repo>/target-<name>:<content tag of deploy/targets> and build and
#                                       push them only when missing (default when CI_REGISTRY_IMAGE is set:
#                                       $CI_REGISTRY_IMAGE/targets, pushing only from protected refs;
#                                       empty: always build; TARGETS_PUSH=0|1 overrides)
#
# Needs docker, k3d (not with CLUSTER_KIND=k3s), helm, kubectl, go, python3, curl and Node.js (20.19 or
# later, with npm) for the portal build. Before the cluster is
# created it runs helm lint and the chart tests in deploy/ (go test).
#
# Checks after the install:
#   1. The control plane, PostgreSQL, the SoftHSM2 token (init container)
#      and Keycloak are ready, and two data plane replicas run. A data plane
#      replica becomes ready only with configuration from the control plane
#      over the edge link: with ENABLE_EDGE=1 (default) the script creates a
#      data plane join token through the Admin API (break-glass token),
#      upgrades with dataplane.edge.enabled and requires both replicas to be
#      ready (REQUIRE_DATAPLANE_READY, default ENABLE_EDGE). Then a rolling
#      restart of the data plane must end with two ready replicas again.
#   2. Every ZeroRay container runs as non-root with a read-only root
#      filesystem and uses the healthcheck command for its probes.
#   3. NetworkPolicies: a pod in the data plane namespace cannot reach
#      PostgreSQL or the control plane.
#   4. The ray Compose file (with the k3d overlay, the sample web
#      target and the sample remote-access targets) starts a ray that
#      runs with only a data plane URL and a token and keeps trying to
#      enroll; guacd listens on the ray's loopback and the SSH, telnet,
#      VNC and RDP targets are healthy. Enrollment itself is part of the
#      end-to-end flow C (test/e2e), which needs a real enrollment token.
#   5. Browsers on the host reach Keycloak on port 8080, which k3d's load
#      balancer forwards to the server node (issue #102).
#
# E2E_ENV_FILE=<path> writes the ZERORAY_E2E_* settings this installation
# provides for test/e2e (Admin API URL and token, portal URL, CA bundle,
# users, the feature tour's secrets file (UXT_SECRETS_FILE, accounts per
# tour role), ray commands, sample target, the fault injection hooks of the
# drills: control plane stop/start, replica kill and, with
# K3D_DATABASE=cloudnativepg, the PostgreSQL primary kill), the CA certificates next to it,
# and leaves port-forwards to the Admin API (localhost:$ADMIN_PORT) and to
# Keycloak (localhost:$KEYCLOAK_LOCAL_PORT) running. With TOUR_KIT=1
# (default) it also sets up the feature tour kit (setup_tour_kit): the
# webhook stub and syslog sink in the cluster with a port-forward to their
# control API (localhost:$TOUR_KIT_PORT), and the kit's ray with the echo
# target and the applications of test/e2e/tour/profiles/k3d.yaml.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
CHART="$ROOT/deploy/helm/zeroray"
VALUES="$CHART/values-k3d.yaml"
REALM="$ROOT/test/fixtures/keycloak/realm-zeroray-dev.json.tmpl"

CLUSTER=${CLUSTER:-zeroray-ci}
# Pinned K3s release (stable channel at the time of writing).
K3S_IMAGE=${K3S_IMAGE:-docker.io/rancher/k3s:v1.31.5-k3s1}
# Agent nodes next to the server. One agent (two nodes) is enough for the
# checks: the data plane's anti-affinity only prefers spreading, so the two
# replicas usually but not necessarily land on different nodes, and no
# check depends on it. More agents only slow cluster creation on a loaded
# runner. K3D_AGENTS wins over the older AGENTS.
AGENTS=${K3D_AGENTS:-${AGENTS:-1}}
# How long "k3d cluster create --wait" (and the node Ready wait) may take
# until every node has registered; a loaded CI runner needed more than
# 180 s. A duration with a unit, for example 360s or 10m.
K3D_CREATE_TIMEOUT=${K3D_CREATE_TIMEOUT:-360s}
IMAGE_TAG=${IMAGE_TAG:-ci}
# CLUSTER_KIND=k3d (default) creates a k3d cluster, builds the images and
# imports them. CLUSTER_KIND=k3s uses the cluster of the current kubectl
# context as it is (use_existing_cluster): a K3s cluster with at least
# K3S_MIN_NODES ready nodes, Traefik disabled and ServiceLB on, whose
# ports 443 and 8080 reach this host as 127.0.0.1 (a TCP load balancer in
# front of the nodes, or k3d's), and images under IMAGE_REPO that the nodes
# can pull (or that are already on them). It changes the cluster's CoreDNS
# (configure_cluster_dns, kube-system/coredns-custom) like on k3d, so use it
# only on a cluster made for the test (deploy/ci/cloud/gcp-three-node.sh).
CLUSTER_KIND=${CLUSTER_KIND:-k3d}
case "$CLUSTER_KIND" in k3d|k3s) ;; *) echo "CLUSTER_KIND must be k3d or k3s" >&2; exit 2 ;; esac
K3S_MIN_NODES=${K3S_MIN_NODES:-3}
# Tag of the sample target images (zeroray/target-*) that sample_target_images
# builds and the ray Compose files start (deploy/ci/e2e-ray.sh).
TARGET_TAG=${TARGET_TAG:-$IMAGE_TAG}
# Repository prefix of the ZeroRay images (controlplane, dataplane,
# acme-ca, ray): zeroray (the local build) or, with CLUSTER_KIND=k3s, a
# registry such as ghcr.io/zerorayhq/zeroray with IMAGE_TAG a release
# version without "v".
IMAGE_REPO=${IMAGE_REPO:-zeroray}
# Further sources of connections to Keycloak's port 8080 (word-split IPv4
# addresses), for example the load balancer in front of the nodes; they
# join the node addresses in keycloak_lb_sources.
KEYCLOAK_EXTRA_SOURCES=${KEYCLOAK_EXTRA_SOURCES:-}
RELEASE=${RELEASE:-zeroray}
RELEASE_NS=${RELEASE_NS:-zeroray}
CP_NS=zeroray-controlplane
DP_NS=zeroray-dataplane
IDP_NS=zeroray-idp
TIMEOUT=${TIMEOUT:-10m}
# ENABLE_EDGE=1 (default): after the first install, create a data plane join
# token through the Admin API and upgrade with dataplane.edge.enabled, so the
# control plane dials both replicas and they become ready (issue #64).
ENABLE_EDGE=${ENABLE_EDGE:-1}
REQUIRE_DATAPLANE_READY=${REQUIRE_DATAPLANE_READY:-$ENABLE_EDGE}
# BACKUP_DRILL=1 (default): back up, delete and restore the installation
# (check_backup_restore, ADR-0055) before the ray and e2e steps.
BACKUP_DRILL=${BACKUP_DRILL:-1}
# Local port of the Admin API port-forward written to E2E_ENV_FILE.
ADMIN_PORT=${ADMIN_PORT:-18444}
# TOUR_KIT=1 (default): the feature tour kit (ADR-0061, issue #158) with
# E2E_ENV_FILE; its control API is port-forwarded to localhost:$TOUR_KIT_PORT
# (the webhook_stub and siem_sink URLs of the k3d tour profile).
TOUR_KIT=${TOUR_KIT:-1}
TOUR_KIT_PORT=${TOUR_KIT_PORT:-18091}
TOUR_KIT_NS=zeroray-tourkit
E2E_ENV_FILE=${E2E_ENV_FILE:-}
# Standard ACME client for check_acme_ca (FR-CRT-03): an unmodified upstream
# release, pinned by digest.
ACME_CLIENT_IMAGE=${ACME_CLIENT_IMAGE:-docker.io/goacme/lego:v4.26.0@sha256:39e65153badce8c67fa16caed2f89ebb15db5747ffbbd502603ce0bbaf2ed218}
PORT_FORWARD_PID=""
# The probe pod of check_network_policies runs the control plane image:
# imported on k3d (Never), pulled on an existing cluster.
PROBE_PULL_POLICY=Never
[[ "$CLUSTER_KIND" == "k3d" ]] || PROBE_PULL_POLICY=IfNotPresent
KUBECTL=${KUBECTL:-kubectl}
HELM=${HELM:-helm}
K3D=${K3D:-k3d}
# Browser-facing Keycloak of values-k3d.yaml (keycloak.bundled.hostname)
# and the issuer of the bundled realm.
KEYCLOAK_HOST=keycloak.zeroray.localhost
# Tunnel host of the data plane (tunnel.<baseDomain>), the rays' data plane URL.
TUNNEL_HOST=tunnel.zeroray.localhost
KEYCLOAK_PORT=8080
REALM_NAME=zeroray-dev
OIDC_ISSUER=http://$KEYCLOAK_HOST:$KEYCLOAK_PORT/realms/$REALM_NAME
IDP_ID=""
# Local port of the Keycloak port-forward for the e2e test process.
KEYCLOAK_LOCAL_PORT=${KEYCLOAK_LOCAL_PORT:-18080}
# Host ports, so that a browser on the host reaches
# https://portal.zeroray.localhost and Keycloak at
# http://keycloak.zeroray.localhost:8080 (*.localhost is 127.0.0.1). k3d's
# load balancer (a TCP proxy) forwards them to the server node only (the
# node filter). With externalTrafficPolicy Cluster, K3s replaces the client
# address with an address of the entry node (cni0 for a local pod, flannel.1
# for a pod on another node). Entering on every node made one client's
# address change from connection to connection on each data plane replica,
# which re-authorizes its grants and closes its streams (section 7.5, #197);
# entering on one node gives each replica one address for all host clients.
# The real client address is not available on k3d (ADR-0059 amendment).
LB_PORTS=${LB_PORTS:-443 8080}
# Extra arguments for "k3d cluster create" (word-split), for example --no-lb.
K3D_EXTRA_ARGS=${K3D_EXTRA_ARGS:-}
# "k3d image import" mode: auto, direct or tools-node.
K3D_IMPORT_MODE=${K3D_IMPORT_MODE:-auto}
# Database of the install: "bundled" (one PostgreSQL pod, default) or
# "cloudnativepg" (the operator below and a cluster of
# CNPG_INSTANCES instances, section 5.13).
K3D_DATABASE=${K3D_DATABASE:-bundled}
CNPG_INSTANCES=${CNPG_INSTANCES:-3}
# Pinned CloudNativePG operator release manifest and its SHA-256; the
# download is refused when the checksum differs. Override both together.
CNPG_VERSION=${CNPG_VERSION:-1.30.2}
CNPG_MANIFEST=${CNPG_MANIFEST:-https://github.com/cloudnative-pg/cloudnative-pg/releases/download/v$CNPG_VERSION/cnpg-$CNPG_VERSION.yaml}
CNPG_MANIFEST_SHA256=${CNPG_MANIFEST_SHA256:-ea4cc355b394e10661d30c6b409cefb19029dd973bccb76b1ed8c789985bc68c}
case "$K3D_DATABASE" in bundled|cloudnativepg) ;; *) echo "K3D_DATABASE must be bundled or cloudnativepg" >&2; exit 2 ;; esac
# Further images to import into the cluster before the install (word-split),
# for example K3s system images on hosts without registry access.
EXTRA_IMAGES=${EXTRA_IMAGES:-}
# Further values files for the chart after values-k3d.yaml (word-split) and
# a shell command run after the cluster is created and before the chart is
# installed, for example operators whose CRDs the values need.
EXTRA_VALUES=${EXTRA_VALUES:-}
PRE_INSTALL_HOOK=${PRE_INSTALL_HOOK:-}

log() { printf '%s k3d-install: %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
die() { log "FAIL: $*"; exit 1; }

diagnostics() {
  log "diagnostics"
  "$KUBECTL" get pods -A -o wide || true
  "$KUBECTL" get events -A --sort-by=.lastTimestamp | tail -n 60 || true
  local ns pod
  for ns in "$CP_NS" "$DP_NS" "$IDP_NS"; do
    for pod in $("$KUBECTL" -n "$ns" get pods -o name 2>/dev/null); do
      echo "===== $ns $pod"
      "$KUBECTL" -n "$ns" logs "$pod" --all-containers --tail=40 2>&1 || true
    done
  done
}

cleanup() {
  local rc=$?
  if (( rc != 0 )); then diagnostics; fi
  if [[ -n "${PORT_FORWARD_PID:-}" ]]; then kill "$PORT_FORWARD_PID" 2>/dev/null || true; fi
  if [[ -n "$E2E_ENV_FILE" ]]; then rm -f -- "$E2E_ENV_FILE.tmp.$$"; fi
  if [[ -n "${WORK:-}" ]]; then
    ZERORAY_SERVER_CA_FILE="$WORK/dataplane-ca.crt" ZERORAY_E2E_RAY_NAME=ci \
      "$ROOT/deploy/ci/e2e-ray.sh" stop >/dev/null 2>&1 || true
    rm -rf -- "$WORK"
  fi
  if [[ "${KEEP_CLUSTER:-0}" != "1" && "$CLUSTER_KIND" == "k3d" ]]; then
    "$K3D" cluster delete "$CLUSTER" >/dev/null 2>&1 || true
  fi
  exit "$rc"
}

tools=(docker "$HELM" "$KUBECTL" go python3 curl)
[[ "$CLUSTER_KIND" == "k3d" ]] && tools+=("$K3D")
for tool in "${tools[@]}"; do
  command -v "$tool" >/dev/null || die "$tool not found"
done
docker compose version >/dev/null 2>&1 || die "the docker compose plugin is required"

# build_portal: the data plane embeds the portal build (web/portal/dist/app,
# ADR-0011); without it the portal host and the denied and error pages on
# application hosts answer 503. SKIP_PORTAL_BUILD=1 keeps an existing build.
build_portal() {
  if [[ "${SKIP_PORTAL_BUILD:-0}" == "1" ]]; then
    log "SKIP_PORTAL_BUILD=1: using the existing portal build"
    return
  fi
  # "make web-build" (WS0) builds every embedded web application, including
  # the admin UI that the control plane serves under /ui/. Until that target
  # exists on main, only the portal is built here.
  if make -C "$ROOT" -n web-build >/dev/null 2>&1; then
    log "building the web applications (make web-build)"
    make -C "$ROOT" web-build >/dev/null || die "make web-build failed"
    [[ -s "$ROOT/web/portal/dist/app/index.html" ]] || die "make web-build produced no web/portal/dist/app/index.html"
    return
  fi
  command -v npm >/dev/null 2>&1 || die "npm is required for the portal build (or set SKIP_PORTAL_BUILD=1)"
  # Vite needs Node.js 20.19 or 22.12 and later.
  node -e 'const [a, b] = process.versions.node.split(".").map(Number); process.exit(a > 22 || (a === 22 && b >= 12) || (a === 20 && b >= 19) ? 0 : 1)' \
    || die "the portal build needs Node.js 20.19+ or 22.12+, found $(node --version 2>/dev/null || echo none)"
  log "building the portal (web/portal)"
  ( cd "$ROOT/web/portal" \
    && npm ci --prefix ../../api/gen/ts --no-audit --no-fund >/dev/null \
    && npm ci --no-audit --no-fund >/dev/null \
    && npm run build >/dev/null ) || die "portal build failed"
  [[ -s "$ROOT/web/portal/dist/app/index.html" ]] || die "portal build produced no dist/app/index.html"
}

build_images() {
  if [[ "${SKIP_BUILD:-0}" == "1" ]]; then
    log "SKIP_BUILD=1: using existing zeroray/*:$IMAGE_TAG images"
    return
  fi
  build_portal
  local b
  for b in controlplane dataplane; do
    log "building zeroray/$b:$IMAGE_TAG"
    docker build -q -f "$ROOT/cmd/$b/Dockerfile" -t "zeroray/$b:$IMAGE_TAG" "$ROOT" >/dev/null
  done
  # The ray image runs guacd next to the static ray binary
  # (deploy/ray/Dockerfile, ADR-0035).
  log "building zeroray/ray:$IMAGE_TAG (with guacd)"
  docker build -q -f "$ROOT/cmd/ray/Dockerfile" -t "zeroray/ray-static:$IMAGE_TAG" "$ROOT" >/dev/null
  # The guacd build compiles C against distribution packages; on failure show
  # the end of its output, which -q would hide.
  local ray_log="$WORK/ray-image-build.log"
  if ! docker build --progress=plain -f "$ROOT/deploy/ray/Dockerfile" --build-arg "RAY_BASE=zeroray/ray-static:$IMAGE_TAG" \
    -t "zeroray/ray:$IMAGE_TAG" "$ROOT/deploy/ray" >"$ray_log" 2>&1; then
    tail -n 150 "$ray_log" >&2
    die "building zeroray/ray:$IMAGE_TAG failed"
  fi
  # Private ACME CA: step-ca (HSM build) with SoftHSM2 (ADR-0056).
  log "building zeroray/acme-ca:$IMAGE_TAG"
  docker build -q -f "$ROOT/deploy/acme-ca/Dockerfile" -t "zeroray/acme-ca:$IMAGE_TAG" "$ROOT/deploy/acme-ca" >/dev/null
  sample_target_images
  tour_kit_image
}

# tour_kit_image: the feature tour kit's test services (test/e2e/cmd/tourkit,
# ADR-0061): a static binary built on the host in a distroless image,
# non-root. A test fixture, never released.
tour_kit_image() {
  [[ "$TOUR_KIT" == "1" ]] || return 0
  log "building zeroray/tourkit:$IMAGE_TAG (feature tour kit)"
  mkdir -p "$WORK/tourkit"
  (cd "$ROOT" && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "$WORK/tourkit/tourkit" ./test/e2e/cmd/tourkit) \
    || die "cannot build the tour kit (test/e2e/cmd/tourkit)"
  docker build -q -f "$ROOT/test/e2e/tour/kit/Dockerfile" -t "zeroray/tourkit:$IMAGE_TAG" "$WORK/tourkit" >/dev/null
}

# How the sample targets are built; part of their content tag, so a change
# here (other build arguments, other targets) also makes a new tag. Bump the
# trailing revision to refresh the apt packages without changing a file.
TARGETS_BUILD_RECIPE="docker build -f Dockerfile --target <name> . (ssh telnet vnc rdp) rev 1"

# targets_content_tag: a tag that changes whenever deploy/targets or the
# build recipe changes (every file name and content, hashed in a fixed order).
targets_content_tag() {
  { echo "$TARGETS_BUILD_RECIPE"
    ( cd "$ROOT/deploy/targets" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum )
  } | sha256sum | cut -c1-16
}

# sample_target_images: the sample remote-access targets for WS6
# (deploy/targets, issue #115). Building them from scratch takes most of a CI
# run, so with TARGETS_REGISTRY (default when CI_REGISTRY_IMAGE is set:
# $CI_REGISTRY_IMAGE/targets) they are pulled
# by a content tag of deploy/targets; when that tag is missing they are
# built and, with TARGETS_PUSH=1, pushed for the next run. In CI the
# default is to push only from protected refs (CI_COMMIT_REF_PROTECTED), so
# an unreviewed branch cannot plant an image under the tag main pulls; other
# refs pull when the tag exists and otherwise build without pushing. Without a registry, or when the pull fails, they
# are built locally as before. The images are test fixtures only.
sample_target_images() {
  local registry=${TARGETS_REGISTRY-${CI_REGISTRY_IMAGE:+$CI_REGISTRY_IMAGE/targets}}
  local push=${TARGETS_PUSH:-}
  if [[ -z "$push" ]]; then
    if [[ -n "${CI:-}" ]]; then
      push=$([[ "${CI_COMMIT_REF_PROTECTED:-}" == "true" ]] && echo 1 || echo 0)
    else
      push=${registry:+1}
    fi
  fi
  local tag b remote
  tag=$(targets_content_tag)
  if [[ -n "$registry" && -n "${CI_REGISTRY_PASSWORD:-}" && -n "${CI_REGISTRY:-}" ]]; then
    printf '%s' "$CI_REGISTRY_PASSWORD" | docker login -u "${CI_REGISTRY_USER:-}" --password-stdin "$CI_REGISTRY" >/dev/null 2>&1 \
      || log "registry login to $CI_REGISTRY failed; pulls of private images will fail and the sample targets are then built locally"
  fi
  for b in ssh telnet vnc rdp; do
    remote="$registry/target-$b:$tag"
    if [[ -n "$registry" ]] && docker pull -q "$remote" >/dev/null 2>&1; then
      log "sample target $b: pulled $remote"
      docker tag "$remote" "zeroray/target-$b:$TARGET_TAG"
      continue
    fi
    log "building zeroray/target-$b:$TARGET_TAG${registry:+ ($remote not in the registry)}"
    docker build -q -f "$ROOT/deploy/targets/Dockerfile" --target "$b" -t "zeroray/target-$b:$TARGET_TAG" "$ROOT/deploy/targets" >/dev/null
    if [[ -n "$registry" && "$push" == "1" ]]; then
      docker tag "zeroray/target-$b:$TARGET_TAG" "$remote"
      if docker push -q "$remote" >/dev/null 2>&1; then
        log "sample target $b: pushed $remote"
      else
        log "sample target $b: could not push $remote (next run builds it again)"
      fi
    fi
  done
}

# import_images <cluster> <rendered manifests> [image...]: pulls every
# image of the rendered manifests (and the extra images) on the host and
# imports it into the k3d cluster; zeroray/* images are built locally.
import_images() {
  local cluster=$1 rendered=$2; shift 2
  local images=() img pins more=()
  for img in "$@"; do
    if [[ "$img" == zeroray/* ]]; then images+=("$img"); else more+=("$img"); fi
  done
  # Digests pinned in values.yaml, by repository:tag (ADR-0048): such an
  # image is pulled by digest and tagged, so a wrong pin fails here.
  pins=$(image_pins "$CHART/values.yaml")
  for img in $(sed -n 's/^ *\(image\|imageName\): *"\{0,1\}\([^"]*\)"\{0,1\}$/\2/p' "$rendered" | sort -u) "${more[@]}"; do
    [[ "$img" == zeroray/* ]] && continue
    local digest
    digest=$(awk -v i="$img" '$1 == i {print $2}' <<<"$pins")
    if [[ -n "$digest" ]]; then
      docker image inspect "$img@$digest" >/dev/null 2>&1 || docker pull -q "$img@$digest" >/dev/null \
        || die "cannot pull $img@$digest (pinned in values.yaml)"
      docker tag "$img@$digest" "$img"
    else
      docker image inspect "$img" >/dev/null 2>&1 || docker pull -q "$img" >/dev/null
    fi
    images+=("$img")
  done
  log "importing ${#images[@]} images into $cluster"
  "$K3D" image import -c "$cluster" --mode "$K3D_IMPORT_MODE" "${images[@]}" >/dev/null
}

# lb_port_args sets LB_PORT_ARGS to the k3d -p arguments of the load balancer ports
# (LB_PORTS). A port is published on all addresses, unless something on the
# host already listens on it on one address: some GitHub-hosted runners
# have a proxy ("outbound-proxy") on 127.0.0.2:443, and Docker then cannot
# bind 0.0.0.0:443. Such a port is published on 127.0.0.1, which the tests
# and browsers use, and on the Docker bridge gateway, which containers
# reach as host-gateway (the Compose rays, deploy/ray/compose.k3d.yaml).
lb_port_args() {
  local p gw=""
  LB_PORT_ARGS=()
  for p in $LB_PORTS; do
    if ss -Htln "sport = :$p" 2>/dev/null | grep -q .; then
      [[ -n "$gw" ]] || gw=$(docker network inspect bridge -f '{{range .IPAM.Config}}{{.Gateway}} {{end}}' | awk '{print $1}')
      [[ "$gw" =~ ^[0-9.]+$ ]] || die "port $p is in use on the host and the Docker bridge gateway is unknown"
      log "port $p is in use on the host ($(ss -Htln "sport = :$p" | awk '{print $4}' | paste -sd ' ')); publishing it on 127.0.0.1 and $gw"
      LB_PORT_ARGS+=(-p "127.0.0.1:$p:$p@server:0" -p "$gw:$p:$p@server:0")
    else
      LB_PORT_ARGS+=(-p "$p:$p@server:0")
    fi
  done
}

create_cluster() {
  "$K3D" cluster delete "$CLUSTER" >/dev/null 2>&1 || true
  log "creating k3d cluster $CLUSTER (1 server, agents: $AGENTS, $K3S_IMAGE)"
  # Traefik is disabled as on the reference clusters (section 11.1). K3s
  # enforces NetworkPolicies with its embedded controller.
  local p
  lb_port_args
  # Show who holds a port if the load balancer still cannot bind, and try
  # once more.
  local attempt
  for attempt in 1 2; do
    # shellcheck disable=SC2086
    if "$K3D" cluster create "$CLUSTER" --image "$K3S_IMAGE" --agents "$AGENTS" \
      --k3s-arg "--disable=traefik@server:*" "${LB_PORT_ARGS[@]}" --wait --timeout "$K3D_CREATE_TIMEOUT" $K3D_EXTRA_ARGS >/dev/null; then
      break
    fi
    log "k3d cluster create failed (attempt $attempt); listeners on the load balancer ports:"
    for p in $LB_PORTS; do
      { sudo -n ss -Htlnp "sport = :$p" 2>/dev/null || ss -Htln "sport = :$p"; } >&2 || true
    done
    docker ps -a --format '{{.Names}} {{.Ports}}' >&2 || true
    [[ "$attempt" == "2" ]] && die "k3d cluster create failed twice"
    "$K3D" cluster delete "$CLUSTER" >/dev/null 2>&1 || true
    sleep 15
  done
  # The images of the ZeroRay chart and its test dependencies are pulled
  # once on the host and imported, so the nodes pull nothing from Docker Hub.
  render > "$WORK/rendered.yaml" || die "helm template failed"
  # "imageName" is the CloudNativePG operand; the operator image comes from
  # its manifest (fetch_cnpg_manifest).
  local extra=$EXTRA_IMAGES
  [[ "$K3D_DATABASE" == "cloudnativepg" ]] && extra="$extra $(sed -n 's/^ *image: *\(ghcr.io\/cloudnative-pg\/[^ ]*\)$/\1/p' "$WORK/cnpg.yaml" | sort -u)"
  [[ "$TOUR_KIT" == "1" ]] && extra="$extra zeroray/tourkit:$IMAGE_TAG"
  # shellcheck disable=SC2086 # word-split image list
  import_images "$CLUSTER" "$WORK/rendered.yaml" "zeroray/controlplane:$IMAGE_TAG" "zeroray/dataplane:$IMAGE_TAG" "zeroray/acme-ca:$IMAGE_TAG" "$ACME_CLIENT_IMAGE" $extra
  "$KUBECTL" wait --for=condition=Ready nodes --all --timeout="$K3D_CREATE_TIMEOUT" >/dev/null
  configure_cluster_dns
  keycloak_lb_sources
}

# use_existing_cluster: CLUSTER_KIND=k3s, the cluster of the current kubectl
# context instead of a new k3d cluster (issue #262: a fresh three-node K3s
# cluster; issue #264: the load test on it). Nothing is imported: the nodes
# pull the images (IMAGE_REPO) themselves.
use_existing_cluster() {
  local ctx nodes
  ctx=$("$KUBECTL" config current-context) || die "no current kubectl context"
  log "existing cluster: context $ctx"
  "$KUBECTL" wait --for=condition=Ready nodes --all --timeout="$K3D_CREATE_TIMEOUT" >/dev/null \
    || die "not every node of $ctx is ready"
  nodes=$("$KUBECTL" get nodes --no-headers | wc -l)
  (( nodes >= K3S_MIN_NODES )) || die "$ctx has $nodes ready nodes, want at least $K3S_MIN_NODES"
  log "existing cluster: $nodes nodes ($("$KUBECTL" get nodes -o jsonpath='{range .items[*]}{.status.nodeInfo.osImage}, {.status.nodeInfo.kubeletVersion}{"\n"}{end}' | sort | uniq -c | sed 's/^ *//' | paste -sd ';'))"
  if "$KUBECTL" -n kube-system get deployment/traefik >/dev/null 2>&1; then
    die "Traefik runs in $ctx; install K3s with --disable=traefik (section 11.1)"
  fi
  configure_cluster_dns
  keycloak_lb_sources
}

# kube_context: the kubectl context of the installation, for the e2e hooks.
kube_context() {
  if [[ "$CLUSTER_KIND" == "k3s" ]]; then
    "$KUBECTL" config current-context
  else
    echo "k3d-$CLUSTER"
  fi
}

# keycloak_lb_sources: k3d's load balancer reaches Keycloak through K3s
# ServiceLB and the node port, which replace the browser's address with an
# svclb pod address (admitted by loadBalancerSources.k3sServiceLB in
# values-k3d.yaml) or a node address. The node addresses are known only now:
# each node's InternalIP and the flannel.1 (x.y.z.0) and cni0 (x.y.z.1)
# addresses of its pod CIDR. They become /32 entries of the Keycloak
# NetworkPolicy for port 8080 only (issue #102).
#
# k3d's load balancer container is one more source. All host connections
# enter on the server node (LB_PORTS, #197). When Keycloak runs on that node
# too, the NetworkPolicy sees the connection before the node port's
# masquerade, with the load balancer's own address. Before #197, the load
# balancer silently retried such a refused connection on the other node,
# which is why the allow-list never needed this address.
keycloak_lb_sources() {
  local ips lb
  # Empty without a load balancer (K3D_EXTRA_ARGS=--no-lb).
  lb=$(docker inspect -f "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}" "k3d-$CLUSTER-serverlb" 2>/dev/null || true)
  lb="$lb $KEYCLOAK_EXTRA_SOURCES"
  ips=$("$KUBECTL" get nodes -o json | LB_ADDRESSES="$lb" python3 -c '
import ipaddress, json, os, sys
out = [a for a in os.environ["LB_ADDRESSES"].split() if ipaddress.ip_address(a).version == 4]
for n in json.load(sys.stdin)["items"]:
    for a in n["status"].get("addresses", []):
        if a["type"] == "InternalIP" and ipaddress.ip_address(a["address"]).version == 4:
            out.append(a["address"])
    cidr = n["spec"].get("podCIDR")
    if cidr:
        net = ipaddress.ip_network(cidr)
        out += [str(net.network_address), str(net.network_address + 1)]
print(json.dumps(sorted(set(out))))') || die "cannot read the node addresses"
  [[ "$ips" != "[]" ]] || die "no node addresses for the Keycloak load balancer path"
  log "Keycloak load balancer sources: $ips"
  HELM_ARGS+=(--set-json "keycloak.bundled.loadBalancerSources.ips=$ips")
}

# configure_cluster_dns: the control plane fetches discovery, keys and
# tokens from the realm's issuer, which is the browser-facing
# http://keycloak.zeroray.localhost:8080 (*.localhost is 127.0.0.1 on the
# host only). Inside the cluster that name is rewritten to the Keycloak
# Service, which listens on the same port. K3s's CoreDNS imports *.override
# files from the coredns-custom ConfigMap.
# The run-scoped ACME host names of the tour (certificates.acme-issue) are
# the data plane Service, so the private ACME CA's TLS-ALPN-01 validation
# reaches the data plane replicas (ADR-0053, ADR-0076). So is the tunnel
# host, which the operator's in-cluster rays dial (deploy/ci/k3d-operator.sh,
# ADR-0085 decision 3.4).
configure_cluster_dns() {
  log "cluster DNS: $KEYCLOAK_HOST is the Keycloak service, tour ACME host names and $TUNNEL_HOST the data plane"
  "$KUBECTL" apply -f - >/dev/null <<YAML
apiVersion: v1
kind: ConfigMap
metadata:
  name: coredns-custom
  namespace: kube-system
data:
  zeroray-keycloak.override: |
    rewrite name exact $KEYCLOAK_HOST zeroray-keycloak.$IDP_NS.svc.cluster.local answer auto
  zeroray-acme.override: |
    rewrite name regex ^uxt-[0-9]{12}-[0-9a-f]{4}-acme[a-z0-9-]*\.zeroray\.localhost\.$ zeroray-dataplane.$DP_NS.svc.cluster.local. answer auto
  zeroray-tunnel.override: |
    rewrite name exact $TUNNEL_HOST zeroray-dataplane.$DP_NS.svc.cluster.local answer auto
YAML
  "$KUBECTL" -n kube-system rollout restart deployment/coredns >/dev/null
  "$KUBECTL" -n kube-system rollout status deployment/coredns --timeout "$TIMEOUT" >/dev/null
}

HELM_ARGS=()

# third_party_digests: "images.<name>.digest=<digest>" for every image of
# values.yaml whose digest values-k3d.yaml empties.
third_party_digests() {
  python3 - "$CHART/values.yaml" "$VALUES" <<'PY'
import sys, yaml
base = yaml.safe_load(open(sys.argv[1]))["images"]
k3d = yaml.safe_load(open(sys.argv[2])).get("images", {})
for name, v in sorted(k3d.items()):
    if isinstance(v, dict) and v.get("digest") == "" and base.get(name, {}).get("digest"):
        print(f"images.{name}.digest={base[name]['digest']}")
PY
}

# fetch_cnpg_manifest: download the pinned operator manifest, check its
# checksum, and use the imported operator image instead of pulling it on
# every start (the release manifest says imagePullPolicy: Always).
fetch_cnpg_manifest() {
  curl -fsSL --retry 3 -o "$WORK/cnpg.yaml" "$CNPG_MANIFEST" || die "cannot download $CNPG_MANIFEST"
  echo "$CNPG_MANIFEST_SHA256  $WORK/cnpg.yaml" | sha256sum -c --quiet - \
    || die "CloudNativePG manifest checksum mismatch ($CNPG_MANIFEST)"
  sed -i 's/^\( *\)imagePullPolicy: Always$/\1imagePullPolicy: IfNotPresent/' "$WORK/cnpg.yaml"
}

# image_pins: "repository:tag digest" for every image in the top-level
# images block of a values file that has a digest (four-space entries with
# repository, tag and digest keys, as in values.yaml).
image_pins() {
  awk '
    /^images:/ { inimg = 1; next }
    inimg && /^[^ #]/ { inimg = 0 }
    !inimg { next }
    /^  [A-Za-z0-9]+:/ { repo = ""; tag = ""; dig = "" }
    /^    repository:/ { repo = $2 }
    /^    tag:/ { tag = $2 }
    /^    digest:/ { dig = $2; if (repo != "" && tag != "" && dig != "") print repo ":" tag " " dig }
  ' "$1"
}

# install_cnpg_operator: the CloudNativePG operator (CRDs and controller in
# cnpg-system) must run before the chart creates its Cluster.
install_cnpg_operator() {
  log "installing the CloudNativePG operator $CNPG_VERSION"
  "$KUBECTL" apply --server-side -f "$WORK/cnpg.yaml" >/dev/null
  "$KUBECTL" -n cnpg-system rollout status deployment/cnpg-controller-manager --timeout "$TIMEOUT"
}

# wait_database: the chart's database accepts connections.
wait_database() {
  if [[ "$K3D_DATABASE" == "cloudnativepg" ]]; then
    "$KUBECTL" -n "$CP_NS" wait cluster.postgresql.cnpg.io/zeroray-pg --for=condition=Ready --timeout "$TIMEOUT"
  else
    "$KUBECTL" -n "$CP_NS" rollout status statefulset/zeroray-postgresql --timeout "$TIMEOUT"
  fi
}

# check_database: the database is ready; with CloudNativePG every instance
# is ready and exactly one is the primary.
check_database() {
  if [[ "$K3D_DATABASE" != "cloudnativepg" ]]; then
    [[ "$(ready_replicas "$CP_NS" statefulset/zeroray-postgresql)" == "1" ]] || die "PostgreSQL not ready"
    return
  fi
  local ready primaries
  ready=$("$KUBECTL" -n "$CP_NS" get cluster.postgresql.cnpg.io/zeroray-pg -o jsonpath='{.status.readyInstances}')
  [[ "$ready" == "$CNPG_INSTANCES" ]] || die "CloudNativePG: $ready of $CNPG_INSTANCES instances ready"
  primaries=$("$KUBECTL" -n "$CP_NS" get pods -l cnpg.io/cluster=zeroray-pg,cnpg.io/instanceRole=primary -o name | wc -l)
  [[ "$primaries" -eq 1 ]] || die "CloudNativePG: $primaries primaries"
  log "CloudNativePG: $ready instances ready, one primary"
}

# check_database_failover: the NFR-HA-03 drill with CloudNativePG. The
# primary pod is deleted; the operator promotes a replica and the control
# plane must serve Admin API reads (which query the database) again within
# FAILOVER_WINDOW seconds and keep serving them until FAILOVER_OBSERVE
# seconds have passed. Failures inside the window are expected (the old
# primary's connections break); any failure after it fails the drill.
FAILOVER_WINDOW=${FAILOVER_WINDOW:-30}
FAILOVER_OBSERVE=${FAILOVER_OBSERVE:-60}
check_database_failover() {
  [[ "$K3D_DATABASE" == "cloudnativepg" ]] || return 0
  local sel="cnpg.io/cluster=zeroray-pg,cnpg.io/instanceRole=primary"
  local old new t start recovered="" failures=0
  start_admin_api
  ADMIN_API_MAX_TIME=5 admin_api GET /identity-providers >/dev/null || { stop_admin_api; die "Admin API does not answer before the failover drill"; }
  old=$("$KUBECTL" -n "$CP_NS" get pods -l "$sel" -o jsonpath='{.items[0].metadata.name}')
  [[ -n "$old" ]] || { stop_admin_api; die "no CloudNativePG primary"; }
  log "drill: deleting the PostgreSQL primary $old (NFR-HA-03, window ${FAILOVER_WINDOW}s)"
  start=$(date +%s)
  "$KUBECTL" -n "$CP_NS" delete pod "$old" --grace-period=0 --force --wait=false >/dev/null 2>&1
  while :; do
    t=$(( $(date +%s) - start ))
    if ADMIN_API_MAX_TIME=5 admin_api GET /identity-providers >/dev/null 2>&1; then
      [[ -n "$recovered" ]] || recovered=$t
    else
      failures=$((failures + 1))
      recovered=""
      if (( t > FAILOVER_WINDOW )); then
        stop_admin_api
        "$KUBECTL" -n "$CP_NS" get pods -l cnpg.io/cluster=zeroray-pg -o wide >&2 || true
        die "Admin API failed ${t}s after the primary was deleted (allowed: ${FAILOVER_WINDOW}s)"
      fi
    fi
    (( t >= FAILOVER_OBSERVE )) && break
    sleep 1
  done
  stop_admin_api
  new=$("$KUBECTL" -n "$CP_NS" get pods -l "$sel" -o jsonpath='{.items[0].metadata.name}')
  [[ -n "$new" && "$new" != "$old" ]] || die "no new PostgreSQL primary after the drill (old $old, now ${new:-none})"
  log "drill: new primary $new; Admin API answered again after ${recovered}s ($failures failed requests inside the window)"
  "$KUBECTL" -n "$CP_NS" wait cluster.postgresql.cnpg.io/zeroray-pg --for=condition=Ready --timeout "$TIMEOUT" >/dev/null \
    || die "CloudNativePG did not return to Ready after the drill"
}

render() {
  local kv
  kv=$("$KUBECTL" version -o json | python3 -c 'import json,sys; print(json.load(sys.stdin)["serverVersion"]["gitVersion"])')
  "$HELM" template "$RELEASE" "$CHART" --namespace "$RELEASE_NS" --kube-version "$kv" "${HELM_ARGS[@]}"
}

install_chart() {
  log "helm install ($VALUES)"
  # No --wait: data plane readiness depends on the control plane's edge link,
  # which enable_edge turns on in a second step; the waits are explicit.
  "$HELM" upgrade --install "$RELEASE" "$CHART" \
    --namespace "$RELEASE_NS" --create-namespace "${HELM_ARGS[@]}" --timeout "$TIMEOUT"
  apply_tour_break_glass_secret
  log "waiting for the components"
  wait_database
  "$KUBECTL" -n "$CP_NS" rollout status statefulset/zeroray-minio --timeout "$TIMEOUT"
  "$KUBECTL" -n "$IDP_NS" rollout status deployment/zeroray-keycloak --timeout "$TIMEOUT"
  "$KUBECTL" -n "$CP_NS" rollout status deployment/zeroray-acme-ca --timeout "$TIMEOUT"
  "$KUBECTL" -n "$CP_NS" rollout status deployment/zeroray-controlplane --timeout "$TIMEOUT"
  "$KUBECTL" -n "$DP_NS" wait pod -l app.kubernetes.io/component=dataplane \
    --for=jsonpath='{.status.containerStatuses[0].started}'=true --timeout "$TIMEOUT"
}

# admin_port_forward <log>: forwards a free local port to the Admin API
# service and waits until it accepts connections (port-forward bypasses
# NetworkPolicy, so the script does not need an admin ipBlock). Prints
# "<pid> <local port>".
admin_port_forward() {
  "$KUBECTL" -n "$CP_NS" port-forward svc/zeroray-controlplane :443 </dev/null >"$1" 2>&1 &
  local pid=$! port
  for _ in $(seq 1 30); do
    port=$(sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9]*\) .*/\1/p' "$1" | head -n 1)
    if [[ -n "$port" ]]; then echo "$pid $port"; return 0; fi
    kill -0 "$pid" 2>/dev/null || break
    sleep 1
  done
  kill "$pid" 2>/dev/null || true
  cat "$1" >&2
  return 1
}

# Marker in the command line of the persistent port-forward, so that a stale
# PID file never makes the script kill an unrelated process.
PF_MARKER=zeroray-port-forward
# (zeroray-admin-port-forward: the marker of older runs, still stopped.)

# persistent_port_forward <namespace> <service> <local port>:<service port> <log>:
# <service> is a Service name, or a resource with its kind such as
# deploy/tour-kit for a port that no Service exposes. Like admin_port_forward on a fixed port, but outlives the script and starts
# kubectl again when it exits. kubectl binds one pod, so a single
# port-forward would die with every restart of that pod (the control plane
# Deployment uses Recreate; Keycloak restarts on a chart upgrade). Prints the PID of the loop; killing it also stops
# kubectl.
persistent_port_forward() {
  : > "$4"
  # shellcheck disable=SC2016 # expanded by the inner shell
  # It gives up after about five minutes of kubectl failing right away (the
  # cluster was deleted, or another process holds the port), so an orphaned
  # loop does not outlive its cluster.
  "$BASH" -c 'trap "kill \$child 2>/dev/null; exit 0" TERM INT
    fails=0
    while [ "$fails" -lt 150 ]; do
      start=$SECONDS
      case "$3" in */*) res=$3 ;; *) res=svc/$3 ;; esac
      "$1" -n "$2" port-forward "$res" "$4" & child=$!; wait "$child"
      if [ $((SECONDS - start)) -lt 10 ]; then fails=$((fails + 1)); else fails=0; fi
      sleep 1
    done
    echo "port-forward failed $fails times in a row, giving up"' \
    "$PF_MARKER" "$KUBECTL" "$1" "$2" "$3" </dev/null >>"$4" 2>&1 &
  local pid=$!
  for _ in $(seq 1 30); do
    if grep -q '^Forwarding from' "$4"; then echo "$pid"; return 0; fi
    sleep 1
  done
  kill "$pid" 2>/dev/null || true
  cat "$4" >&2
  return 1
}

# stop_persistent_port_forward <pid file>: stops the loop from an earlier run
# when the PID still belongs to it.
stop_persistent_port_forward() {
  [[ -f "$1" ]] || return 0
  local pid; pid=$(cat "$1")
  if [[ "$pid" =~ ^[0-9]+$ ]] && ps -p "$pid" -o args= 2>/dev/null | grep -Eq "$PF_MARKER|zeroray-admin-port-forward"; then
    kill "$pid" 2>/dev/null || true
    for _ in $(seq 1 10); do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
  fi
  rm -f "$1"
}

# admin_api <method> <path> [body [content type [If-Match]]]: calls the
# Admin API through the temporary port-forward with the break-glass token
# (identity.break_glass_token). The content type defaults to
# application/json.
admin_api() {
  # The header comes from a file, so the token is not in the process list.
  if [[ ! -s "$WORK/admin-auth.header" ]]; then
    local token; token=$(secret_value break-glass-token)
    [[ ${#token} -ge 32 ]] || die "break-glass token not found in zeroray-generated (controlplane.breakGlassToken.generate)"
    ( umask 077; printf 'Authorization: Bearer %s\n' "$token" > "$WORK/admin-auth.header" )
  fi
  local args=(-sS --fail-with-body --max-time "${ADMIN_API_MAX_TIME:-30}" --cacert "$WORK/controlplane-ca.crt"
    -H "@$WORK/admin-auth.header" -X "$1")
  [[ $# -ge 3 ]] && args+=(-H "Content-Type: ${4:-application/json}" --data-binary "$3")
  [[ $# -ge 5 ]] && args+=(-H "If-Match: $5")
  curl "${args[@]}" "https://localhost:$ADMIN_LOCAL_PORT/api/admin/v1$2"
}

# start_admin_api / stop_admin_api: a temporary port-forward for admin_api.
start_admin_api() {
  "$KUBECTL" -n "$CP_NS" get secret zeroray-controlplane-api-tls -o jsonpath='{.data.tls\.crt}' | base64 -d > "$WORK/controlplane-ca.crt"
  local pf
  pf=$(admin_port_forward "$WORK/admin-port-forward.log") || die "no port-forward to the Admin API"
  read -r PORT_FORWARD_PID ADMIN_LOCAL_PORT <<<"$pf"
}
stop_admin_api() {
  kill "$PORT_FORWARD_PID" 2>/dev/null || true
  PORT_FORWARD_PID=""
}

# register_idp: the bundled Keycloak realm becomes the control plane's
# identity provider (WS2, Admin API createIdentityProvider) for flow A. It
# first checks that the control plane pod reaches the issuer's discovery
# document under the browser-facing name (configure_cluster_dns and the
# control plane's NetworkPolicy). A provider with the same issuer (first
# page of the list) is reused instead of created again. The realm's admin
# client (keycloak.bundled.adminClient in values-k3d.yaml) becomes the
# provider's admin_client (section 5.2), so that a person can log in to the
# admin UI: the approver of the access request scenario (ADR-0069). A reused
# provider gets it by PATCH on every run (set_idp_admin_client).
register_idp() {
  log "identity provider: bundled Keycloak realm ($OIDC_ISSUER)"
  local probe
  # The image is distroless (ADR-0086): zeroray-tools sends the request.
  probe=$("$KUBECTL" -n "$CP_NS" exec deploy/zeroray-controlplane -c controlplane -- /usr/local/bin/zeroray-tools \
    http-get "http://$KEYCLOAK_HOST:$KEYCLOAK_PORT/realms/$REALM_NAME/.well-known/openid-configuration" 2>&1) \
    || die "the control plane cannot reach $KEYCLOAK_HOST:$KEYCLOAK_PORT: $probe"
  grep -q "\"issuer\":\"$OIDC_ISSUER\"" <<<"$probe" \
    || die "no discovery document with issuer $OIDC_ISSUER: $(head -c 300 <<<"$probe")"
  require_admin_client
  start_admin_api
  admin_api GET /identity-providers > "$WORK/idps.json" \
    || { cat "$WORK/idps.json" >&2; die "Admin API refused to list identity providers"; }
  IDP_ID=$(python3 -c 'import json,sys; print(next((p["id"] for p in json.load(open(sys.argv[1]))["items"] if p["issuer"] == sys.argv[2]), ""))' \
    "$WORK/idps.json" "$OIDC_ISSUER")
  if [[ -z "$IDP_ID" ]]; then
    # The body holds the client secret: it is built from the Secret on stdin
    # into a 0600 file and never appears in a command line.
    ( umask 077
      "$KUBECTL" -n "$CP_NS" get secret zeroray-controlplane-oidc -o json | python3 -c '
import base64, json, sys
d = {k: base64.b64decode(v).decode() for k, v in json.load(sys.stdin)["data"].items()}
json.dump({"display_name": "Keycloak (k3d)", "type": "keycloak", "issuer": sys.argv[1],
           "client_id": d["client-id"], "client_secret": d["client-secret"],
           "admin_client": {"client_id": d["admin-client-id"], "client_secret": d["admin-client-secret"]}}, sys.stdout)' "$OIDC_ISSUER" > "$WORK/idp.json" ) \
      || { rm -f "$WORK/idp.json"; die "cannot build the identity provider request from the Secret zeroray-controlplane-oidc (client-id, client-secret, and admin-client-id and admin-client-secret of keycloak.bundled.adminClient.enabled)"; }
    admin_api POST /identity-providers "@$WORK/idp.json" > "$WORK/idp-created.json" \
      || { rm -f "$WORK/idp.json"; cat "$WORK/idp-created.json" >&2; die "Admin API refused the identity provider"; }
    rm -f "$WORK/idp.json"
    IDP_ID=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["id"])' "$WORK/idp-created.json")
  else
    set_idp_admin_client
  fi
  stop_admin_api
  [[ "$IDP_ID" =~ ^[0-9a-f-]{36}$ ]] || die "no identity provider ID: $IDP_ID"
}

# require_admin_client: the Secret zeroray-controlplane-oidc must carry the
# realm's admin client (keycloak.bundled.adminClient.enabled in
# values-k3d.yaml), which register_idp sends as admin_client.
require_admin_client() {
  local id
  id=$("$KUBECTL" -n "$CP_NS" get secret zeroray-controlplane-oidc -o jsonpath='{.data.admin-client-id}' | base64 -d)
  [[ -n "$id" ]] || die "the Secret zeroray-controlplane-oidc has no admin-client-id (keycloak.bundled.adminClient.enabled)"
}

# set_idp_admin_client: sets admin_client of the reused provider $IDP_ID to
# the realm's admin client ID and secret (merge patch with the ETag of the
# read). It always patches: that is idempotent, and a regenerated Secret
# (secrets.allowRegenerate) cannot leave a stale client secret behind.
# Needs start_admin_api.
set_idp_admin_client() {
  local etag
  admin_api GET "/identity-providers/$IDP_ID" > "$WORK/idp.json" \
    || { cat "$WORK/idp.json" >&2; die "Admin API refused to read identity provider $IDP_ID"; }
  etag=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["etag"])' "$WORK/idp.json")
  rm -f "$WORK/idp.json"
  [[ -n "$etag" ]] || die "identity provider $IDP_ID has no etag"
  log "identity provider: admin client from zeroray-controlplane-oidc"
  ( umask 077
    "$KUBECTL" -n "$CP_NS" get secret zeroray-controlplane-oidc -o json | python3 -c '
import base64, json, sys
d = {k: base64.b64decode(v).decode() for k, v in json.load(sys.stdin)["data"].items()}
json.dump({"admin_client": {"client_id": d["admin-client-id"], "client_secret": d["admin-client-secret"]}}, sys.stdout)' > "$WORK/idp-patch.json" ) \
    || { rm -f "$WORK/idp-patch.json"; die "cannot build the admin client patch from the Secret zeroray-controlplane-oidc (keycloak.bundled.adminClient.enabled)"; }
  admin_api PATCH "/identity-providers/$IDP_ID" "@$WORK/idp-patch.json" application/merge-patch+json "$etag" > "$WORK/idp-patched.json" \
    || { rm -f "$WORK/idp-patch.json"; cat "$WORK/idp-patched.json" >&2; die "Admin API refused the admin client of identity provider $IDP_ID"; }
  rm -f "$WORK/idp-patch.json"
}

# create_policy_admin_token: section 5.9 gives policy writes and policy
# assignment to Policy Administrators only, which the break-glass token
# (System Administrator) is not. Flow A creates policies, so the e2e
# settings carry an API token with that role (Admin API createApiToken,
# expiry one day). The token stays in 0600 files, never in a command line.
create_policy_admin_token() {
  local expires; expires=$(date -u -d '+1 day' +%Y-%m-%dT%H:%M:%SZ)
  start_admin_api
  ( umask 077
    admin_api POST /api-tokens "{\"name\":\"e2e-policy-administrator\",\"role\":\"Policy Administrator\",\"expires_at\":\"$expires\"}" \
      > "$WORK/policy-token.json" ) \
    || { stop_admin_api; die "Admin API refused the Policy Administrator token: $(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("detail", ""))' "$WORK/policy-token.json" 2>/dev/null)"; }
  stop_admin_api
  ( umask 077
    python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["token"], end="")' "$WORK/policy-token.json" > "$WORK/policy-token" )
  rm -f "$WORK/policy-token.json"
  [[ -s "$WORK/policy-token" ]] || die "no Policy Administrator token in the Admin API response"
}

# enable_edge: reads the internal CA fingerprint from the control plane,
# creates a reusable data plane join token through the Admin API, stores it
# in a Secret and upgrades the release with dataplane.edge.enabled. The
# control plane then dials every replica through the headless service, the
# replicas join under their pod names and receive configuration.
enable_edge() {
  log "edge: data plane join token and edge link"
  local fp
  # M1 has exactly one internal CA. More lines mean a rotation or a second
  # CA, and pinning the wrong one would break the join, so stop instead.
  fp=$("$KUBECTL" -n "$CP_NS" exec deploy/zeroray-controlplane -c controlplane -- \
    /usr/local/bin/controlplane pki trust-bundle -fingerprint)
  [[ "$fp" =~ ^[0-9a-f]{64}$ ]] || die "expected exactly one internal CA fingerprint from the control plane, got: $fp"
  start_admin_api
  ( umask 077
    admin_api POST /enrollment-tokens '{"kind":"dataplane","description":"k3d-install","expires_in_seconds":2592000}' \
      > "$WORK/join-token.json" ) || { cat "$WORK/join-token.json" >&2; die "Admin API refused the data plane join token"; }
  stop_admin_api
  ( umask 077
    python3 -c 'import json,sys; sys.stdout.write(json.load(open(sys.argv[1]))["token"])' "$WORK/join-token.json" > "$WORK/join-token" )
  rm -f "$WORK/join-token.json"
  "$KUBECTL" -n "$DP_NS" create secret generic zeroray-dataplane-join --from-file=token="$WORK/join-token" \
    --dry-run=client -o yaml | "$KUBECTL" apply -f - >/dev/null
  rm -f "$WORK/join-token"
  HELM_ARGS+=(--set dataplane.edge.enabled=true --set dataplane.edge.joinTokenSecret=zeroray-dataplane-join
    --set "dataplane.edge.joinCAFingerprint=$fp")
  "$HELM" upgrade "$RELEASE" "$CHART" --namespace "$RELEASE_NS" "${HELM_ARGS[@]}" --timeout "$TIMEOUT"
  "$KUBECTL" -n "$CP_NS" rollout status deployment/zeroray-controlplane --timeout "$TIMEOUT"
  "$KUBECTL" -n "$DP_NS" rollout status deployment/zeroray-dataplane --timeout "$TIMEOUT"
}

# check_rolling_restart: stateless replicas survive a rolling restart: the
# new pods join again under their new names with the same token and become
# ready (issue #64, NFR-HA-01).
check_rolling_restart() {
  log "check: data plane rolling restart"
  "$KUBECTL" -n "$DP_NS" rollout restart deployment/zeroray-dataplane >/dev/null
  "$KUBECTL" -n "$DP_NS" rollout status deployment/zeroray-dataplane --timeout "$TIMEOUT"
  [[ "$(ready_replicas "$DP_NS" deployment/zeroray-dataplane)" == "$(dataplane_want)" ]] \
    || die "data plane does not have $(dataplane_want) ready replicas after a rolling restart"
}

# ready_replicas <namespace> <kind/name>
# dataplane_want: the data plane Deployment's replicas (2 in values-k3d.yaml,
# more with an extra values file such as values-ha.yaml).
dataplane_want() {
  "$KUBECTL" -n "$DP_NS" get deployment/zeroray-dataplane -o jsonpath='{.spec.replicas}'
}

ready_replicas() {
  "$KUBECTL" -n "$1" get "$2" -o jsonpath='{.status.readyReplicas}'
}

check_ready() {
  log "check: components ready"
  # One replica with the SoftHSM2 token, more in the network HSM mode
  # (deploy/ci/k3d-ha.sh, ADR-0082).
  local cp_want
  cp_want=$("$KUBECTL" -n "$CP_NS" get deployment/zeroray-controlplane -o jsonpath='{.spec.replicas}')
  [[ "$(ready_replicas "$CP_NS" deployment/zeroray-controlplane)" == "$cp_want" ]] || die "control plane not ready ($cp_want replicas)"
  if [[ "$REQUIRE_DATAPLANE_READY" == "1" ]]; then
    [[ "$(ready_replicas "$DP_NS" deployment/zeroray-dataplane)" == "$(dataplane_want)" ]] || die "data plane does not have $(dataplane_want) ready replicas"
  else
    local running
    running=$("$KUBECTL" -n "$DP_NS" get pods -l app.kubernetes.io/component=dataplane \
      -o jsonpath='{range .items[*]}{.status.containerStatuses[0].started}{" "}{.status.containerStatuses[0].restartCount}{"\n"}{end}')
    [[ "$(grep -c '^true 0$' <<<"$running")" == "$(dataplane_want)" ]] || die "data plane does not have $(dataplane_want) running replicas without restarts: $running"
    log "data plane: $(dataplane_want) replicas running; readiness waits for the control plane's edge link (REQUIRE_DATAPLANE_READY=0)"
  fi
  check_database
  [[ "$(ready_replicas "$IDP_NS" deployment/zeroray-keycloak)" == "1" ]] || die "Keycloak not ready"
  local pod
  pod=$("$KUBECTL" -n "$CP_NS" get pods -l app.kubernetes.io/component=controlplane -o name | head -n1)
  if [[ " $("$KUBECTL" -n "$CP_NS" get "$pod" -o jsonpath='{.spec.initContainers[*].name}') " == *" token-init "* ]]; then
    grep -q "token .* initialized\|already initialized" <<<"$("$KUBECTL" -n "$CP_NS" logs "$pod" -c token-init)" \
      || die "SoftHSM2 token was not initialized"
  else
    log "control plane: no token-init container (network HSM mode, controlplane.pkcs11.initSoftHSM=false)"
  fi
  "$KUBECTL" -n "$IDP_NS" exec deploy/zeroray-keycloak -- \
    bash -c 'exec 3<>/dev/tcp/127.0.0.1/8080 && printf "GET /realms/zeroray-dev/.well-known/openid-configuration HTTP/1.0\r\n\r\n" >&3 && head -n1 <&3' \
    | grep -q " 200" || die "Keycloak realm zeroray-dev not served"
}

# Every container of the ZeroRay pods (control plane, data plane) must run
# as non-root with a read-only root filesystem and probe with healthcheck.
check_security() {
  log "check: non-root, read-only root filesystem, healthcheck probes"
  "$KUBECTL" get pods -n "$CP_NS" -l app.kubernetes.io/component=controlplane -o json > "$WORK/cp.json"
  "$KUBECTL" get pods -n "$DP_NS" -l app.kubernetes.io/component=dataplane -o json > "$WORK/dp.json"
  python3 - "$WORK/cp.json" "$WORK/dp.json" <<'PY'
import json, sys
problems = []
for path in sys.argv[1:]:
    for pod in json.load(open(path))["items"]:
        name = pod["metadata"]["name"]
        psc = pod["spec"].get("securityContext", {})
        for c in pod["spec"].get("initContainers", []) + pod["spec"]["containers"]:
            sc = c.get("securityContext", {})
            if not (sc.get("runAsNonRoot") or psc.get("runAsNonRoot")):
                problems.append(f"{name}/{c['name']}: runAsNonRoot not set")
            if (sc.get("runAsUser", psc.get("runAsUser")) or 0) == 0:
                problems.append(f"{name}/{c['name']}: runs as UID 0")
            if not sc.get("readOnlyRootFilesystem"):
                problems.append(f"{name}/{c['name']}: root filesystem is writable")
            if sc.get("allowPrivilegeEscalation", True):
                problems.append(f"{name}/{c['name']}: privilege escalation allowed")
        for c in pod["spec"]["containers"]:
            for probe in ("startupProbe", "readinessProbe", "livenessProbe"):
                if probe not in c and probe != "readinessProbe":
                    continue
                cmd = c.get(probe, {}).get("exec", {}).get("command", [])
                if len(cmd) != 2 or cmd[1] != "healthcheck":
                    problems.append(f"{name}/{c['name']}: {probe} does not run healthcheck")
if problems:
    print("\n".join(problems), file=sys.stderr)
    sys.exit(1)
PY
}

# A throwaway pod in the data plane namespace (restricted Pod Security) with
# the data plane's network role label, so the data plane policies apply to
# it, tries to open TCP connections; every attempt must fail. Each name must
# resolve first, so a DNS failure does not count as "blocked".
check_network_policies() {
  log "check: data plane namespace cannot reach PostgreSQL, MinIO, the private ACME CA or the control plane"
  local db="zeroray-postgresql.$CP_NS.svc.cluster.local:5432"
  [[ "$K3D_DATABASE" == "cloudnativepg" ]] && db="zeroray-pg-rw.$CP_NS.svc.cluster.local:5432"
  local targets="$db zeroray-minio.$CP_NS.svc.cluster.local:9000 zeroray-controlplane.$CP_NS.svc.cluster.local:443 zeroray-keycloak.$IDP_NS.svc.cluster.local:8080 zeroray-acme-ca.$CP_NS.svc.cluster.local:443"
  probe_blocked "$DP_NS" "$targets" "zeroray.io/network-role: dataplane" \
    || die "a connection from the data plane namespace was not blocked"
  # Production default (issue #277): with no adminIngressFrom peers the
  # Admin API admits no namespace at all; the profile reaches it through
  # kubectl port-forward. The probe runs in the default namespace, which no
  # value of the profile lists; EXTRA_VALUES that open the Admin API to it
  # (adminIngressDefault cluster, or default listed) fail this check.
  log "check: another namespace of the cluster cannot reach the Admin API (adminIngressDefault deny)"
  probe_blocked default "zeroray-controlplane.$CP_NS.svc.cluster.local:443" "zeroray.io/ci-probe: admin-api" \
    || die "a connection from the default namespace to the Admin API was not blocked"
}

# probe_blocked <namespace> <host:port ...> <extra label line>: runs a probe
# pod in the namespace that tries a TCP connection to every target; fails
# when one connects or does not resolve.
probe_blocked() {
  local ns=$1 targets=$2 extra=$3 probe_args="" t
  for t in $targets; do probe_args+="\"$t\", "; done
  probe_args=${probe_args%, }
  "$KUBECTL" -n "$ns" delete pod netpol-probe --ignore-not-found --wait=true --timeout=60s >/dev/null || return 1
  "$KUBECTL" -n "$ns" apply -f - >/dev/null <<EOF || return 1
apiVersion: v1
kind: Pod
metadata:
  name: netpol-probe
  labels:
    app.kubernetes.io/name: zeroray-ci-probe
    ${extra}
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: probe
      image: $IMAGE_REPO/controlplane:$IMAGE_TAG
      imagePullPolicy: $PROBE_PULL_POLICY
      # The image is distroless (ADR-0086): zeroray-tools probes.
      command: ["/usr/local/bin/zeroray-tools", "tcp-probe", "-require-blocked"]
      args: [${probe_args}]
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
EOF
  local phase=""
  for _ in $(seq 1 60); do
    phase=$("$KUBECTL" -n "$ns" get pod netpol-probe -o jsonpath='{.status.phase}')
    [[ "$phase" == "Succeeded" || "$phase" == "Failed" ]] && break
    sleep 2
  done
  "$KUBECTL" -n "$ns" logs netpol-probe >&2 || true
  "$KUBECTL" -n "$ns" delete pod netpol-probe --wait=false >/dev/null
  [[ "$phase" == "Succeeded" ]]
}

# check_minio_from_controlplane: the control plane reaches the bundled
# object store on 9000 and it reports ready (FR-REC-03); the data plane side
# is refused in check_network_policies.
check_minio_from_controlplane() {
  log "check: control plane reaches the bundled MinIO"
  local status=""
  for _ in $(seq 1 10); do
    status=$("$KUBECTL" -n "$CP_NS" exec deploy/zeroray-controlplane -c controlplane -- /usr/local/bin/zeroray-tools \
      http-get "http://zeroray-minio.$CP_NS.svc.cluster.local:9000/minio/health/ready" 2>/dev/null | head -n1 | tr -d '\r') || true
    [[ "$status" == *" 200"* ]] && return 0
    sleep 3
  done
  "$KUBECTL" -n "$CP_NS" describe statefulset/zeroray-minio >&2 || true
  "$KUBECTL" -n "$CP_NS" logs statefulset/zeroray-minio --tail 50 >&2 || true
  die "control plane cannot reach the bundled MinIO (got: ${status:-no response})"
}

# The ray from the Compose file (with the k3d overlay) runs with only
# the data plane URL and a token, as non-root with a read-only root
# filesystem, next to the sample web target (FR-CON-01). guacd runs in the
# same container on 127.0.0.1:4822 only (ADR-0035), and the sample SSH,
# telnet, VNC and RDP targets must become healthy (issue #115). Until the data
# plane is ready the public Service has no endpoints: the ray must keep
# retrying (and not fail on the certificate), and TLS with the exported CA is
# checked against a data plane pod directly (check_dataplane_tls). With
# REQUIRE_DATAPLANE_READY=1 it must get an HTTP answer from the enrollment API
# through the k3d load balancer; the placeholder token is then refused with
# 401, which ends the process (Compose restarts it), so it need not be running.
check_ray_compose() {
  log "check: ray from the Compose file"
  export ZERORAY_SERVER_CA_FILE="$WORK/dataplane-ca.crt"
  export_dataplane_ca "$ZERORAY_SERVER_CA_FILE"
  local helper="$ROOT/deploy/ci/e2e-ray.sh"
  RAY_IMAGE="$IMAGE_REPO/ray:$IMAGE_TAG" TARGET_TAG=$TARGET_TAG ZERORAY_E2E_RAY_NAME=ci \
    ZERORAY_E2E_ENROLLMENT_TOKEN=ci-placeholder-token "$helper" start >"$WORK/compose-start.log" 2>&1 \
    || { cat "$WORK/compose-start.log" >&2; die "docker compose could not start the ray"; }
  sleep 15
  local c=zeroray-ray-ci-ray-1
  [[ "$(docker inspect -f '{{.Config.User}} {{.HostConfig.ReadonlyRootfs}}' "$c")" == "65532:65532 true" ]] \
    || { docker logs "$c" 2>&1 | tail -n 20 >&2; die "ray is not hardened"; }
  if [[ "$REQUIRE_DATAPLANE_READY" != "1" ]]; then
    [[ "$(docker inspect -f '{{.State.Running}} {{.RestartCount}}' "$c")" == "true 0" ]] \
      || { docker logs "$c" 2>&1 | tail -n 20 >&2; die "ray exited instead of retrying enrollment"; }
    # grep reads the captured logs: with pipefail, "docker logs | grep -q"
    # fails when grep exits on the first match and docker logs gets SIGPIPE.
    if grep -Eq 'x509|certificate' <<<"$(docker logs "$c" 2>&1)"; then
      docker logs "$c" 2>&1 | tail -n 20 >&2
      die "the ray does not trust the data plane certificate (check compose.server-ca.yaml)"
    fi
  fi
  [[ "$(docker inspect -f '{{.State.Running}}' zeroray-ray-ci-target-web-1)" == "true" ]] || die "sample web target not running"
  grep -q 'Listening on host 127.0.0.1, port 4822' <<<"$(docker logs "$c" 2>&1)" \
    || { docker logs "$c" 2>&1 | tail -n 20 >&2; die "guacd is not listening on the ray's loopback"; }
  local t health
  for t in ssh telnet vnc rdp; do
    for _ in $(seq 30); do
      health=$(docker inspect -f '{{.State.Health.Status}}' "zeroray-ray-ci-target-$t-1" 2>/dev/null || true)
      [[ "$health" == "healthy" ]] && break
      sleep 2
    done
    [[ "$health" == "healthy" ]] \
      || { docker logs "zeroray-ray-ci-target-$t-1" 2>&1 | tail -n 20 >&2; die "sample $t target is not healthy ($health)"; }
  done
  local want='enrollment failed, retrying|enrollment API: HTTP|enrolled'
  if [[ "$REQUIRE_DATAPLANE_READY" == "1" ]]; then
    # An HTTP answer proves ray -> k3d load balancer -> data plane
    # over TLS with the trusted CA.
    want='enrollment API: HTTP|enrolled'
  fi
  grep -Eq "$want" <<<"$(docker logs "$c" 2>&1)" \
    || { docker logs "$c" 2>&1 | tail -n 20 >&2; die "the ray did not try to enroll as expected ($want)"; }
  ZERORAY_E2E_RAY_NAME=ci "$helper" stop >"$WORK/compose-stop.log" 2>&1 \
    || { cat "$WORK/compose-stop.log" >&2; die "docker compose could not remove the ray"; }
  [[ "$REQUIRE_DATAPLANE_READY" == "1" ]] || check_dataplane_tls
}

# check_dataplane_tls: a data plane pod that is not ready yet still serves
# TLS for tunnel.<baseDomain> with the certificate the ray trusts.
# kubectl port-forward reaches pods regardless of readiness.
check_dataplane_tls() {
  log "check: data plane serves TLS with the exported CA"
  local pod; pod=$("$KUBECTL" -n "$DP_NS" get pods -l app.kubernetes.io/component=dataplane -o jsonpath='{.items[0].metadata.name}')
  # A free local port, read from kubectl's "Forwarding from" line.
  "$KUBECTL" -n "$DP_NS" port-forward "pod/$pod" :10443 >"$WORK/port-forward.log" 2>&1 &
  PORT_FORWARD_PID=$!
  local port="" code=000
  for _ in $(seq 1 15); do
    port=$(sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9]*\) .*/\1/p' "$WORK/port-forward.log" | head -n 1)
    [[ -n "$port" ]] && break
    sleep 1
  done
  if [[ -n "$port" ]]; then
    for _ in $(seq 1 15); do
      code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 --cacert "$ZERORAY_SERVER_CA_FILE" \
        --resolve "tunnel.zeroray.localhost:$port:127.0.0.1" "https://tunnel.zeroray.localhost:$port/" || true)
      [[ "$code" != "000" ]] && break
      sleep 1
    done
  fi
  kill "$PORT_FORWARD_PID" 2>/dev/null || true
  PORT_FORWARD_PID=""
  [[ "$code" != "000" ]] || { cat "$WORK/port-forward.log" >&2; die "no TLS answer from $pod with the exported CA"; }
  log "data plane answered HTTP $code over TLS"
}

# export_dataplane_ca <file>: the data plane's self-signed certificate, which
# the ray and the end-to-end suite trust in the k3d profile.
export_dataplane_ca() {
  "$KUBECTL" -n "$DP_NS" get secret zeroray-dataplane-tls -o jsonpath='{.data.tls\.crt}' | base64 -d > "$1"
}

secret_value() {
  "$KUBECTL" -n "$CP_NS" get secret zeroray-generated -o jsonpath="{.data.$1}" | base64 -d
}

# check_host_keycloak: the issuer's discovery document must come back through
# the Keycloak port-forward with the browser-facing Host header, as the e2e
# test process requests it. check_lb_keycloak checks the path through k3d's
# load balancer that browsers use.
check_host_keycloak() {
  local path="/realms/$REALM_NAME/.well-known/openid-configuration" body
  body=$(curl -sS --max-time 15 --connect-to "$KEYCLOAK_HOST:$KEYCLOAK_PORT:127.0.0.1:$KEYCLOAK_LOCAL_PORT" \
    "http://$KEYCLOAK_HOST:$KEYCLOAK_PORT$path" 2>&1) \
    || die "Keycloak not reachable from the host through the port-forward: $body"
  grep -q "\"issuer\":\"$OIDC_ISSUER\"" <<<"$body" \
    || die "no discovery document with issuer $OIDC_ISSUER through the port-forward: $(head -c 300 <<<"$body")"
  log "host: Keycloak answers through the port-forward on 127.0.0.1:$KEYCLOAK_LOCAL_PORT"
}

# check_lb_keycloak: browsers on the host reach Keycloak through k3d's load
# balancer on 8080 (issue #102). A few attempts, because the load balancer
# may try a node whose svclb pod is not ready yet.
check_lb_keycloak() {
  local path="/realms/$REALM_NAME/.well-known/openid-configuration" body=""
  for _ in 1 2 3 4 5 6; do
    if body=$(curl -fsS --max-time 10 --resolve "$KEYCLOAK_HOST:$KEYCLOAK_PORT:127.0.0.1" \
      "http://$KEYCLOAK_HOST:$KEYCLOAK_PORT$path" 2>&1) && grep -q "\"issuer\":\"$OIDC_ISSUER\"" <<<"$body"; then
      log "host: Keycloak answers through the load balancer on 127.0.0.1:$KEYCLOAK_PORT"
      return 0
    fi
    sleep 5
  done
  "$KUBECTL" get svc -A -o wide --field-selector spec.type=LoadBalancer >&2 || true
  "$KUBECTL" -n kube-system get pods -o wide -l svccontroller.k3s.cattle.io/svcnamespace="$IDP_NS" >&2 || true
  "$KUBECTL" -n "$IDP_NS" get pods -o wide >&2 || true
  "$KUBECTL" get nodes -o custom-columns=NAME:.metadata.name,IP:.status.addresses[0].address,PODCIDR:.spec.podCIDR >&2 || true
  "$KUBECTL" -n "$IDP_NS" get networkpolicy zeroray-keycloak -o yaml >&2 || true
  die "Keycloak not reachable through the load balancer on 127.0.0.1:$KEYCLOAK_PORT: $(head -c 300 <<<"$body")"
}

# create_tour_accounts <secrets file>: the feature tour's accounts, one per
# tour role (system-admin, policy-admin, auditor, access-approver,
# user-allowed, user-denied, user-totp), in the realm (ADR-0061, NFR-QA-02,
# issue #157). test/e2e/tour/bin/keycloak-accounts.py creates them through
# the Keycloak admin API with random passwords and TOTP secrets generated
# here, and writes them only to the 0600 secrets file; the realm template
# holds none of them. --keycloak-admin adds keycloak_admin: a realm user with
# only the realm-management roles for users and groups, for the tour features
# that change group membership or create accounts (capability keycloak-admin).
# --security-key user-allowed gives the allowed user the realm role
# zeroray-security-key instead of TOTP: its first sign-in registers a
# security key through the realm's setup subflow (amr hwk), which the
# tour's virtual authenticator answers (login.portal-security-key, FR-IDN-04).
# Each admin role has a realm group of its own, which
# gets an admin role mapping to exactly that role here. Needs the Keycloak
# port-forward of write_e2e_env and IDP_ID.
create_tour_accounts() {
  local out=$1 mappings group role
  log "feature tour: test accounts in realm $REALM_NAME"
  # The administrator's password goes on stdin, never on a command line.
  mappings=$(secret_value keycloak-admin-password | python3 "$ROOT/test/e2e/tour/bin/keycloak-accounts.py" \
    --base-url "http://$KEYCLOAK_HOST:$KEYCLOAK_PORT" --connect "127.0.0.1:$KEYCLOAK_LOCAL_PORT" \
    --realm "$REALM_NAME" --keycloak-admin --security-key user-allowed --out "$out") || die "cannot create the feature tour accounts"
  [[ -s "$out" ]] || die "no feature tour secrets file"
  start_admin_api
  admin_api GET /admin-role-mappings > "$WORK/role-mappings.json" \
    || { stop_admin_api; die "Admin API refused to list admin role mappings"; }
  while IFS=$'\t' read -r group role; do
    [[ -n "$group" ]] || continue
    if python3 -c 'import json,sys; sys.exit(0 if any(m.get("idp_id") == sys.argv[2] and m.get("group_id") == sys.argv[3] for m in json.load(open(sys.argv[1])).get("items", [])) else 1)' \
      "$WORK/role-mappings.json" "$IDP_ID" "$group"; then
      continue
    fi
    log "feature tour: realm group $group -> $role"
    admin_api POST /admin-role-mappings \
      "$(python3 -c 'import json,sys; print(json.dumps({"idp_id": sys.argv[1], "group_id": sys.argv[2], "group_display_name": sys.argv[2], "role": sys.argv[3]}))' "$IDP_ID" "$group" "$role")" >/dev/null \
      || { stop_admin_api; die "Admin API refused the admin role mapping $group -> $role"; }
  done <<<"$mappings"
  stop_admin_api
}

# write_e2e_env writes what test/e2e needs from this installation, including
# the Admin API URL, the break-glass token, a Policy Administrator API
# token and the person who approves access requests in the admin UI
# through the provider's admin_client (ZERORAY_E2E_APPROVER_*, ADR-0069:
# bob, whose realm group engineering the scenario maps to Access Approver
# for its run). Values are unquoted (no spaces, so ROOT must not contain any) so that the file works
# both sourced with `set -a; . file` and as a dotenv or --env-file file.
write_e2e_env() {
  [[ -n "$E2E_ENV_FILE" ]] || return 0
  local dir; dir=$(cd "$(dirname "$E2E_ENV_FILE")" 2>/dev/null && pwd) \
    || die "directory of E2E_ENV_FILE does not exist: $(dirname "$E2E_ENV_FILE")"
  export_dataplane_ca "$dir/dataplane-ca.crt"
  # One bundle for the harness: the data plane and the Admin API listener
  # have separate self-signed certificates in the k3d profile.
  { cat "$dir/dataplane-ca.crt"
    "$KUBECTL" -n "$CP_NS" get secret zeroray-controlplane-api-tls -o jsonpath='{.data.tls\.crt}' | base64 -d
  } > "$dir/ca-bundle.crt"
  local admin_token; admin_token=$(secret_value break-glass-token)
  [[ ${#admin_token} -ge 32 ]] || die "break-glass token not found in zeroray-generated"
  create_policy_admin_token
  local policy_token; policy_token=$(cat "$WORK/policy-token")
  local bob carol
  bob=$(secret_value bob-password)
  carol=$(secret_value carol-password)
  [[ -n "$bob" && -n "$carol" ]] || die "realm user passwords not found in zeroray-generated"
  # The Admin API stays reachable after this script exits through a
  # port-forward on localhost:$ADMIN_PORT (the API certificate names
  # localhost in the k3d profile). It reconnects after control plane
  # restarts; stop it with kill "$(cat <dir>/admin-port-forward.pid)".
  stop_persistent_port_forward "$dir/admin-port-forward.pid"
  local pf
  pf=$(persistent_port_forward "$CP_NS" zeroray-controlplane "$ADMIN_PORT:443" "$dir/admin-port-forward.log") \
    || die "no port-forward to the Admin API on $ADMIN_PORT"
  echo "$pf" > "$dir/admin-port-forward.pid"
  # The test process on the host reaches Keycloak through a port-forward
  # as well, mapped to the issuer's host name with ZERORAY_E2E_RESOLVE,
  # so the OIDC redirects keep the issuer URL and do not depend on k3d's
  # load balancer path (issue #90).
  stop_persistent_port_forward "$dir/keycloak-port-forward.pid"
  pf=$(persistent_port_forward "$IDP_NS" zeroray-keycloak "$KEYCLOAK_LOCAL_PORT:$KEYCLOAK_PORT" "$dir/keycloak-port-forward.log") \
    || die "no port-forward to Keycloak on $KEYCLOAK_LOCAL_PORT"
  echo "$pf" > "$dir/keycloak-port-forward.pid"
  check_host_keycloak
  create_tour_accounts "$dir/tour-secrets.json"
  if [[ "$TOUR_KIT" == "1" ]]; then
    merge_tour_secret "$dir/tour-secrets.json" break_glass "$WORK/break-glass/tour.json"
    # The account of the sample remote-access targets (user demo), for the
    # tour features that type target credentials at launch
    # (capability target-account). The password goes through the
    # environment, never a command line.
    (umask 077; REMOTE_PASSWORD=$ZERORAY_E2E_REMOTE_PASSWORD python3 -c '
import json, os
print(json.dumps({"username": "demo", "password": os.environ["REMOTE_PASSWORD"]}))' > "$WORK/remote-target.json") \
      || die "cannot write the remote target account"
    merge_tour_secret "$dir/tour-secrets.json" remote_target "$WORK/remote-target.json"
  fi
  local tmp="$E2E_ENV_FILE.tmp.$$"
  (
    umask 077
    cat > "$tmp" <<ENV
ZERORAY_E2E_TARGET=live
ZERORAY_E2E_PORTAL_URL=https://portal.zeroray.localhost
ZERORAY_E2E_ENROLL_URL=https://tunnel.zeroray.localhost
ZERORAY_E2E_ADMIN_URL=https://localhost:$ADMIN_PORT/api/admin/v1
ZERORAY_E2E_ADMIN_TOKEN=$admin_token
ZERORAY_E2E_POLICY_ADMIN_TOKEN=$policy_token
ZERORAY_E2E_CA_FILE=$dir/ca-bundle.crt
ZERORAY_E2E_RESOLVE=$KEYCLOAK_HOST=127.0.0.1:$KEYCLOAK_LOCAL_PORT,*.zeroray.localhost=127.0.0.1:443
ZERORAY_E2E_IDP_ID=$IDP_ID
ZERORAY_E2E_ALLOWED_USER=bob
ZERORAY_E2E_ALLOWED_PASSWORD=$bob
ZERORAY_E2E_DENIED_USER=carol
ZERORAY_E2E_DENIED_PASSWORD=$carol
ZERORAY_E2E_APPROVER_USER=bob
ZERORAY_E2E_APPROVER_PASSWORD=$bob
ZERORAY_E2E_APPROVER_GROUP=engineering
ZERORAY_E2E_TOTP_FILE=$dir/totp.env
ZERORAY_E2E_RAY_CMD=$ROOT/deploy/ci/e2e-ray.sh
ZERORAY_E2E_RAY_STOP_CMD=$ROOT/deploy/ci/e2e-ray-stop.sh
ZERORAY_SERVER_CA_FILE=$dir/dataplane-ca.crt
RAY_IMAGE=$IMAGE_REPO/ray:$IMAGE_TAG
TARGET_TAG=$TARGET_TAG
ZERORAY_E2E_TARGET_HOST=target-web
ZERORAY_E2E_TARGET_PORT=8080
ZERORAY_E2E_REMOTE_TARGETS=ssh=target-ssh:22,telnet=target-telnet:23,vnc=target-vnc:5900,rdp=target-rdp:3389
ZERORAY_E2E_REMOTE_USER=demo
ZERORAY_E2E_REMOTE_PASSWORD=$ZERORAY_E2E_REMOTE_PASSWORD
UXT_SECRETS_FILE=$dir/tour-secrets.json
ENV
    # Fault injection hooks of the WS13 drills (test/e2e/README.md, "Fault
    # injection drills"); each is a script without arguments.
    cat >> "$tmp" <<ENV
ZERORAY_E2E_KUBE_CONTEXT=$(kube_context)
ZERORAY_E2E_HOOK_DIR=$dir
ZERORAY_E2E_CONTROLPLANE_STOP_CMD=$ROOT/deploy/ci/e2e-controlplane-stop.sh
ZERORAY_E2E_CONTROLPLANE_START_CMD=$ROOT/deploy/ci/e2e-controlplane-start.sh
ZERORAY_E2E_DATAPLANE_KILL_CMD=$ROOT/deploy/ci/e2e-dataplane-kill.sh
ZERORAY_E2E_DATAPLANE_REPLICAS=$(dataplane_want)
ENV
    # On an existing cluster the hooks (which source this script) need its
    # kind and images, and run against a context that is not k3d-* on
    # purpose: the cluster was made for the test (deploy/ci/cloud).
    if [[ "$CLUSTER_KIND" == "k3s" ]]; then
      printf 'CLUSTER_KIND=k3s\nIMAGE_REPO=%s\nIMAGE_TAG=%s\nZERORAY_E2E_HOOKS_ALLOW_ANY_CONTEXT=1\n' "$IMAGE_REPO" "$IMAGE_TAG" >> "$tmp"
    fi
    # Scrape hook of the metrics check (test/e2e/metrics_test.go, FR-MON-05).
    echo "ZERORAY_E2E_SCRAPE_CMD=$ROOT/ci/scripts/k3d-scrape-metrics.sh" >> "$tmp"
    # Log hook of the request ID check (test/e2e/requestid_test.go, FR-MON-01).
    echo "ZERORAY_E2E_LOGS_CMD=$ROOT/deploy/ci/e2e-logs.sh" >> "$tmp"
    # NFR-HA-03 drill hook: kills the CloudNativePG primary.
    if [[ "$K3D_DATABASE" == "cloudnativepg" ]]; then
      echo "ZERORAY_E2E_DATABASE_KILL_CMD=$ROOT/deploy/ci/e2e-database-kill.sh" >> "$tmp"
    fi
  )
  # A new file has mode 0600 regardless of an older file's mode.
  mv -f -- "$tmp" "$E2E_ENV_FILE"
  log "wrote the end-to-end settings to $E2E_ENV_FILE (contains test passwords; keep it out of the repository)"
  setup_tour_kit "$dir"
}

# setup_tour_kit <dir>: the feature tour kit of the k3d profile (ADR-0061,
# issue #158, NFR-QA-02). test/e2e/tour/kit/k3d-services.yaml runs the
# webhook stub (HTTPS 443) and the syslog sink (TLS 6514) in namespace
# zeroray-tourkit, where the control plane reaches them; their control API
# is port-forwarded to localhost:$TOUR_KIT_PORT, which the k3d tour profile
# names as webhook_stub and siem_sink. test/e2e/cmd/tourprepare then
# enrolls the kit's ray (Compose project zeroray-ray-tour-kit, with the
# sample remote-access targets and the echo target of
# test/e2e/tour/kit/compose.echo.yaml) and publishes the existing
# applications of the k3d profile with a policy for the realm group
# engineering.
setup_tour_kit() {
  [[ "$TOUR_KIT" == "1" ]] || return 0
  local dir=$1 info="" pf
  log "feature tour kit: webhook stub and syslog sink in $TOUR_KIT_NS"
  sed "s/IMAGE_TAG/$IMAGE_TAG/" "$ROOT/test/e2e/tour/kit/k3d-services.yaml" | "$KUBECTL" apply -f - >/dev/null
  "$KUBECTL" -n "$TOUR_KIT_NS" rollout status deployment/tour-kit --timeout "$TIMEOUT" >/dev/null \
    || { "$KUBECTL" -n "$TOUR_KIT_NS" describe pods >&2 || true; die "the tour kit services did not start"; }
  stop_persistent_port_forward "$dir/tour-kit-port-forward.pid"
  # The control API has no authentication and no Service port: only this
  # port-forward to the pod reaches it from outside the pod network.
  pf=$(persistent_port_forward "$TOUR_KIT_NS" deploy/tour-kit "$TOUR_KIT_PORT:8080" "$dir/tour-kit-port-forward.log") \
    || die "no port-forward to the tour kit on $TOUR_KIT_PORT"
  echo "$pf" > "$dir/tour-kit-port-forward.pid"
  for _ in $(seq 1 15); do
    info=$(curl -fsS --max-time 5 "http://127.0.0.1:$TOUR_KIT_PORT/info" 2>/dev/null) && break
    sleep 1
  done
  [[ "$info" == *webhook_base_url* ]] || die "the tour kit control API does not answer on localhost:$TOUR_KIT_PORT"
  log "feature tour kit: kit ray, echo target and applications (test/e2e/cmd/tourprepare)"
  # The e2e settings hold tokens and passwords: they reach tourprepare
  # through its environment only.
  ( set -a; . "$E2E_ENV_FILE"; set +a
    cd "$ROOT" && go run ./test/e2e/cmd/tourprepare -image "zeroray/tourkit:$IMAGE_TAG" ) \
    || die "cannot set up the tour kit applications"
}

# Break-glass account for the feature tour (login.break-glass, FR-ADM-02,
# issue #158). prepare_tour_break_glass generates a random password, its
# Argon2id hash and a TOTP secret (test/e2e/cmd/tourbreakglass) into
# $WORK/break-glass (0700/0600) and passes the hash and the secret to the
# control plane through controlplane.extraEnv from the Secret
# $TOUR_BREAK_GLASS_SECRET, as the administrator guide (section 18)
# describes. The account can sign in only while the setting
# break_glass.enabled is on, which stays off: the tour feature turns it on
# for its run and off again. apply_tour_break_glass_secret writes the Secret
# once the control plane namespace exists (after the install; the backup
# drill saves and applies it again around its restore); the
# control plane container waits for it. The tour secrets get the user name,
# password and TOTP secret as break_glass (write_e2e_env); nothing of it is
# printed.
TOUR_BREAK_GLASS_SECRET=zeroray-tour-break-glass
prepare_tour_break_glass() {
  [[ "$TOUR_KIT" == "1" ]] || return 0
  (cd "$ROOT" && go run ./test/e2e/cmd/tourbreakglass -out "$WORK/break-glass") \
    || die "cannot create the tour's break-glass account (test/e2e/cmd/tourbreakglass)"
  local ref='{"name":"%s","valueFrom":{"secretKeyRef":{"name":"%s","key":"%s"}}}'
  # shellcheck disable=SC2059 # the format is the fixed JSON above
  HELM_ARGS+=(--set-json "controlplane.extraEnv=[$(printf "$ref" ZERORAY_IDENTITY_BREAK_GLASS_PASSWORD_HASH "$TOUR_BREAK_GLASS_SECRET" password-hash),$(printf "$ref" ZERORAY_IDENTITY_BREAK_GLASS_TOTP_SECRET "$TOUR_BREAK_GLASS_SECRET" totp-secret)]")
}
apply_tour_break_glass_secret() {
  [[ "$TOUR_KIT" == "1" ]] || return 0
  "$KUBECTL" -n "$CP_NS" create secret generic "$TOUR_BREAK_GLASS_SECRET" \
    --from-file=password-hash="$WORK/break-glass/password-hash" --from-file=totp-secret="$WORK/break-glass/totp-secret" \
    --dry-run=client -o yaml | "$KUBECTL" apply -f - >/dev/null \
    || die "cannot write the Secret $CP_NS/$TOUR_BREAK_GLASS_SECRET"
}

# merge_tour_secret <secrets file> <key> <json file>: sets <key> of the tour
# secrets file to the JSON object in <json file>, keeping mode 0600.
merge_tour_secret() {
  python3 -c '
import json, os, sys
path, key, src = sys.argv[1:]
doc = json.load(open(path))
doc[key] = json.load(open(src))
fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as f:
    json.dump(doc, f, indent=2)
    f.write("\n")
os.replace(path + ".tmp", path)
os.chmod(path, 0o600)' "$1" "$2" "$3" || die "cannot add $2 to the tour secrets"
}

# check_acme_ca: the private ACME CA (FR-CRT-03, FR-CRT-04, ADR-0056). The
# root published in zeroray-acme-ca-root must be what the control plane
# mounts as its upstream trust (and hands to rays). A sample HTTPS
# target in its own namespace then gets a certificate with a standard ACME
# client (lego, http-01) from the in-cluster directory URL, trusting only
# that root, and the certificate must chain to the root.
check_acme_ca() {
  log "check: private ACME CA issues a target certificate over ACME"
  local root ns=zeroray-acme-check host
  root=$("$KUBECTL" -n "$CP_NS" get configmap zeroray-acme-ca-root -o jsonpath='{.data.ca\.crt}')
  [[ "$root" == *"BEGIN CERTIFICATE"* ]] || die "zeroray-acme-ca-root holds no root certificate"
  printf '%s\n' "$root" > "$WORK/acme-root.crt"
  local mounted
  mounted=$("$KUBECTL" -n "$CP_NS" exec deploy/zeroray-controlplane -c controlplane -- \
    /usr/local/bin/zeroray-tools cat /etc/zeroray/upstream-trust/private-ca.crt) || die "control plane has no upstream trust file"
  [[ "$mounted" == "$root" ]] || die "control plane upstream trust differs from the ACME CA root"
  host="web.$ns.svc.cluster.local"
  "$KUBECTL" delete namespace "$ns" --ignore-not-found --wait >/dev/null
  "$KUBECTL" create namespace "$ns" >/dev/null
  "$KUBECTL" -n "$ns" create configmap acme-root --from-file=ca.crt="$WORK/acme-root.crt" >/dev/null
  "$KUBECTL" -n "$ns" apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Service
metadata:
  name: web
spec:
  selector:
    app: acme-check
  ports:
    - name: http
      port: 80
      targetPort: 80
---
apiVersion: batch/v1
kind: Job
metadata:
  name: acme-check
spec:
  backoffLimit: 0
  activeDeadlineSeconds: 300
  template:
    metadata:
      labels:
        app: acme-check
    spec:
      restartPolicy: Never
      automountServiceAccountToken: false
      containers:
        - name: lego
          image: $ACME_CLIENT_IMAGE
          imagePullPolicy: IfNotPresent
          env:
            - name: LEGO_CA_CERTIFICATES
              value: /etc/acme-root/ca.crt
          command:
            - /bin/sh
            - -ec
            - |
              /lego --server https://zeroray-acme-ca.$CP_NS.svc/acme/acme/directory \
                --email ci@zeroray.invalid --accept-tos --path /tmp/lego \
                --domains $host --http --http.port :80 run
              cat /tmp/lego/certificates/$host.crt
          volumeMounts:
            - name: root
              mountPath: /etc/acme-root
      volumes:
        - name: root
          configMap:
            name: acme-root
YAML
  # Poll both conditions, so a failed client is reported at once.
  local i state=""
  for (( i = 0; i < 150; i++ )); do
    state=$("$KUBECTL" -n "$ns" get job/acme-check -o jsonpath='{range .status.conditions[?(@.status=="True")]}{.type} {end}')
    [[ "$state" == *Complete* || "$state" == *Failed* ]] && break
    sleep 2
  done
  if [[ "$state" != *Complete* ]]; then
    "$KUBECTL" -n "$ns" logs job/acme-check --tail=40 >&2 || true
    die "ACME client did not get a certificate from the private ACME CA (job: ${state:-no result after 300 s})"
  fi
  "$KUBECTL" -n "$ns" logs job/acme-check | sed -n '/BEGIN CERTIFICATE/,/END CERTIFICATE/p' > "$WORK/acme-leaf.crt"
  docker run --rm -v "$WORK/acme-leaf.crt:/leaf.crt:ro" -v "$WORK/acme-root.crt:/root.crt:ro" \
    --entrypoint step "$IMAGE_REPO/acme-ca:$IMAGE_TAG" certificate verify /leaf.crt --roots /root.crt --host "$host" \
    || die "target certificate does not chain to the private ACME root"
  log "target certificate for $host issued by the private ACME CA and verified against its root"
  "$KUBECTL" delete namespace "$ns" --wait=false >/dev/null
}

# check_backup_restore: the backup and restore drill of database and keys
# (section 10 WS12, ADR-0055). It backs up with deploy/backup/backup.sh,
# deletes the release and its namespaces (database volume and token volume
# included), installs again with the restored Secrets and the control plane
# stopped, restores the database and the token, starts the control plane and
# requires: the same internal CA (fingerprint), the identity provider created
# before the backup, a valid audit chain (and a valid checkpoint signature
# when a pruning checkpoint exists), and with the edge link both data
# plane replicas ready again (they join with the restored token against the
# restored CA), and the private ACME CA back with the same root (its keys
# come from its restored token). Run from main (BACKUP_DRILL=1), the
# end-to-end flows afterwards run on the restored system. The session recordings in the bundled MinIO are part of
# the backup; with DRILL_RECORDING=1 (deploy/ci/k3d-backup-drill.sh, after
# the feature tour made recordings) the drill also replays a complete
# recording before the backup and requires the same bytes and a passed
# integrity check after the restore (issue #261), and requires every ray
# that was online before to be online again.
DRILL_RECORDING=${DRILL_RECORDING:-0}
check_backup_restore() {
  [[ "$BACKUP_DRILL" == "1" ]] || { log "BACKUP_DRILL=0: backup and restore drill skipped"; return 0; }
  log "drill: backup, delete the installation, restore"
  local fp_before fp_after acme_before acme_after rec_id="" rays_before="" idp_id=$IDP_ID
  fp_before=$("$KUBECTL" -n "$CP_NS" exec deploy/zeroray-controlplane -c controlplane -- \
    /usr/local/bin/controlplane pki trust-bundle -fingerprint)
  acme_before=$("$KUBECTL" -n "$CP_NS" get configmap zeroray-acme-ca-root -o jsonpath='{.data.ca\.crt}')
  if [[ "$DRILL_RECORDING" == "1" ]]; then
    start_admin_api
    rec_id=$(admin_api GET '/recordings?limit=100' | python3 -c '
import json, sys
items = [r for r in json.load(sys.stdin)["items"] if r["state"] == "complete"]
# Prefer one whose last integrity check passed, so a recording that a fault
# injection of the tour damaged does not fail the drill.
items.sort(key=lambda r: (r.get("integrity") or {}).get("verified") is not True)
print(items[0]["id"] if items else "")')
    [[ -n "$rec_id" ]] || { stop_admin_api; die "drill: no complete recording to replay (the feature tour's recordings features make one)"; }
    replay_recording "$rec_id" "$WORK/replay-before.bin" || { stop_admin_api; die "drill: replay of recording $rec_id failed before the backup"; }
    rays_before=$(online_rays)
    [[ -n "$rays_before" ]] || { stop_admin_api; die "drill: no ray is online before the backup (the tour kit ray should be)"; }
    [[ -n "$idp_id" ]] || idp_id=$(admin_api GET /identity-providers | python3 -c '
import json, sys
print(next((p["id"] for p in json.load(sys.stdin)["items"]), ""))')
    stop_admin_api
    log "drill: replayed recording $rec_id ($(wc -c < "$WORK/replay-before.bin") bytes); online rays: ${rays_before:-none}"
  fi
  # Both parts under $WORK, which the EXIT trap removes; --same-place
  # because the drill restores at once and keeps nothing.
  KUBECTL="$KUBECTL" "$ROOT/deploy/backup/backup.sh" --same-place "$WORK/backup/data" "$WORK/backup/secrets"
  # The tour's break-glass account (prepare_tour_break_glass) is a Secret of
  # the test setup that the control plane's environment refers to.
  local tour_secret="$WORK/backup/tour-break-glass.json"
  if "$KUBECTL" -n "$CP_NS" get secret "$TOUR_BREAK_GLASS_SECRET" >/dev/null 2>&1; then
    ( umask 077; "$KUBECTL" -n "$CP_NS" get secret "$TOUR_BREAK_GLASS_SECRET" -o json | python3 -c '
import json, sys
s = json.load(sys.stdin)
s["metadata"] = {"name": s["metadata"]["name"], "namespace": s["metadata"]["namespace"]}
json.dump(s, sys.stdout)' > "$tour_secret" )
  fi
  "$HELM" uninstall "$RELEASE" --namespace "$RELEASE_NS" --wait --timeout "$TIMEOUT" >/dev/null
  "$KUBECTL" delete namespace "$CP_NS" "$DP_NS" "$IDP_NS" --wait --timeout "$TIMEOUT" >/dev/null
  # A ray seen after this time has connected to the restored installation.
  local restored_at; restored_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  log "drill: installation deleted; restoring"
  RELEASE="$RELEASE" RELEASE_NS="$RELEASE_NS" KUBECTL="$KUBECTL" "$ROOT/deploy/backup/restore.sh" secrets "$WORK/backup/secrets"
  if [[ -s "$tour_secret" ]]; then "$KUBECTL" apply -f "$tour_secret" >/dev/null; fi
  "$HELM" upgrade --install "$RELEASE" "$CHART" --namespace "$RELEASE_NS" --create-namespace \
    "${HELM_ARGS[@]}" --set controlplane.replicas=0 --set acmeCA.replicas=0 --timeout "$TIMEOUT" >/dev/null
  "$KUBECTL" -n "$CP_NS" rollout status statefulset/zeroray-postgresql --timeout "$TIMEOUT" >/dev/null
  RELEASE="$RELEASE" RELEASE_NS="$RELEASE_NS" KUBECTL="$KUBECTL" "$ROOT/deploy/backup/restore.sh" data "$WORK/backup/data"
  "$HELM" upgrade "$RELEASE" "$CHART" --namespace "$RELEASE_NS" "${HELM_ARGS[@]}" --timeout "$TIMEOUT" >/dev/null
  "$KUBECTL" -n "$IDP_NS" rollout status deployment/zeroray-keycloak --timeout "$TIMEOUT" >/dev/null
  "$KUBECTL" -n "$CP_NS" rollout status deployment/zeroray-acme-ca --timeout "$TIMEOUT" >/dev/null
  "$KUBECTL" -n "$CP_NS" rollout status deployment/zeroray-controlplane --timeout "$TIMEOUT" >/dev/null
  acme_after=$("$KUBECTL" -n "$CP_NS" get configmap zeroray-acme-ca-root -o jsonpath='{.data.ca\.crt}')
  [[ -n "$acme_after" && "$acme_after" == "$acme_before" ]] || die "private ACME CA root after restore differs from before"
  fp_after=$("$KUBECTL" -n "$CP_NS" exec deploy/zeroray-controlplane -c controlplane -- \
    /usr/local/bin/controlplane pki trust-bundle -fingerprint)
  [[ "$fp_after" == "$fp_before" ]] || die "internal CA after restore ($fp_after) differs from before ($fp_before)"
  if [[ "$REQUIRE_DATAPLANE_READY" == "1" ]]; then
    "$KUBECTL" -n "$DP_NS" rollout status deployment/zeroray-dataplane --timeout "$TIMEOUT" >/dev/null
    [[ "$(ready_replicas "$DP_NS" deployment/zeroray-dataplane)" == "$(dataplane_want)" ]] \
      || die "data plane does not have $(dataplane_want) ready replicas after the restore"
  fi
  rm -f "$WORK/admin-auth.header"
  start_admin_api
  [[ -z "$idp_id" ]] || admin_api GET "/identity-providers/$idp_id" >/dev/null \
    || { stop_admin_api; die "identity provider $idp_id is missing after the restore"; }
  admin_api GET /audit-events:verify > "$WORK/audit-verify.json" || { stop_admin_api; die "audit chain verification failed after the restore"; }
  if [[ -n "$rec_id" ]]; then
    replay_recording "$rec_id" "$WORK/replay-after.bin" \
      || { stop_admin_api; die "drill: recording $rec_id from before the backup cannot be replayed after the restore"; }
    cmp -s "$WORK/replay-before.bin" "$WORK/replay-after.bin" \
      || { stop_admin_api; die "drill: replay of recording $rec_id after the restore differs from before"; }
    [[ "$(admin_api GET "/recordings/$rec_id" | python3 -c 'import json,sys; print(json.load(sys.stdin)["integrity"]["verified"])')" == "True" ]] \
      || { stop_admin_api; die "drill: recording $rec_id does not verify against the audit chain after the restore"; }
    log "drill: recording $rec_id replays with the same bytes and verifies after the restore"
    local ray missing
    for _ in $(seq 60); do
      missing=""
      for ray in $rays_before; do grep -qx "$ray" <<<"$(online_rays "$restored_at")" || missing+=" $ray"; done
      [[ -z "$missing" ]] && break
      sleep 5
    done
    [[ -z "$missing" ]] || { stop_admin_api; die "drill: rays not online again 5 minutes after the restore:$missing"; }
  fi
  stop_admin_api
  python3 -c '
import json, sys
v = json.load(open(sys.argv[1]))
cp = v.get("checkpoint")
# A checkpoint exists only after pruning (section 5.10); when there is one,
# its signature must be valid.
ok = v.get("valid") is True and (cp is None or cp.get("signature_valid") is True)
sig = "no checkpoint" if cp is None else cp.get("signature_valid")
print("audit chain after restore: valid=%s events=%s checkpoint_signature=%s" % (v.get("valid"), v.get("checked_events"), sig), file=sys.stderr)
sys.exit(0 if ok else 1)' "$WORK/audit-verify.json" || die "audit chain is not valid after the restore"
  rm -rf -- "$WORK/backup"
  log "drill: restore passed (same CA $fp_after, identity provider and audit chain intact)"
}

# replay_recording <id> <file>: starts an audited replay (FR-REC-04) and
# writes the decrypted recording stream to <file>; the control plane checks
# every chunk against the audit chain while it serves it (FR-REC-03).
replay_recording() {
  local token
  token=$(admin_api POST "/recordings/$1:replay" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])') || return 1
  ( umask 077; printf 'Zeroray-Replay-Token: %s\n' "$token" > "$WORK/replay-token.header" )
  curl -sS --fail-with-body --max-time 120 --cacert "$WORK/controlplane-ca.crt" -H "@$WORK/admin-auth.header" \
    -H "@$WORK/replay-token.header" -o "$2" "https://localhost:$ADMIN_LOCAL_PORT/api/admin/v1/recordings/$1/stream" || return 1
  rm -f "$WORK/replay-token.header"
  [[ -s "$2" ]]
}

# online_rays [since]: IDs of the rays in state online, one per line; with
# an RFC 3339 UTC time only those whose last_seen_at is at or after it, that
# is, rays that reported a tunnel to the restored installation.
online_rays() {
  admin_api GET '/rays?limit=200' | python3 -c '
import datetime, json, sys
since = datetime.datetime.fromisoformat(sys.argv[1].replace("Z", "+00:00")) if len(sys.argv) > 1 else None
for r in json.load(sys.stdin)["items"]:
    seen = r.get("last_seen_at")
    if r.get("state") != "online":
        continue
    if since and not (seen and datetime.datetime.fromisoformat(seen.replace("Z", "+00:00")) >= since):
        continue
    print(r["id"])' "$@"
}

main() {
  if [[ -n "$E2E_ENV_FILE" && "${KEEP_CLUSTER:-0}" != "1" ]]; then
    die "E2E_ENV_FILE needs KEEP_CLUSTER=1 (the cluster is deleted otherwise)"
  fi
  WORK=$(mktemp -d)
  # Password of user "demo" on the sample remote-access targets
  # (compose.targets.yaml); random per installation.
  ZERORAY_E2E_REMOTE_PASSWORD=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
  export ZERORAY_E2E_REMOTE_PASSWORD
  # Admin login (ADR-0044) redirects to the origin the e2e harness and the
  # feature tour use: the Admin API port-forward on localhost:$ADMIN_PORT
  # (write_e2e_env). The realm's admin client registers the same callback.
  [[ "$ADMIN_PORT" =~ ^[0-9]+$ ]] || die "ADMIN_PORT must be a port number: $ADMIN_PORT"
  if [[ "$CLUSTER_KIND" == "k3s" ]]; then
    [[ "$TOUR_KIT" == "0" ]] || die "CLUSTER_KIND=k3s needs TOUR_KIT=0 (the tour kit image is built and imported on k3d only)"
  fi
  HELM_ARGS=(-f "$VALUES"
    --set "images.controlplane.repository=$IMAGE_REPO/controlplane" --set "images.dataplane.repository=$IMAGE_REPO/dataplane"
    --set "images.acmeCA.repository=$IMAGE_REPO/acme-ca"
    --set "images.controlplane.tag=$IMAGE_TAG" --set "images.dataplane.tag=$IMAGE_TAG" --set "images.acmeCA.tag=$IMAGE_TAG"
    --set "controlplane.identity.adminURL=https://localhost:$ADMIN_PORT"
    --set-file "keycloak.bundled.realmTemplate=$REALM")
  if [[ "$TOUR_KIT" == "1" ]]; then
    # The SIEM export reaches the tour kit's syslog sink on the standard
    # syslog-over-TLS port, as an operator opens it for a SIEM (values.yaml,
    # controlplane.networkPolicy.externalEgressPorts).
    HELM_ARGS+=(--set-json 'controlplane.networkPolicy.externalEgressPorts=[443,6514]')
    # siem.checkpoint-anchoring waits for the first signed audit checkpoint
    # after it creates a SIEM destination: a short checkpoint interval
    # (FR-AUD-03) instead of the hourly default. Test installations only.
    HELM_ARGS+=(--set controlplane.audit.checkpointInterval=2m)
  fi
  if [[ "$CLUSTER_KIND" == "k3s" ]]; then
    # values-k3d.yaml drops the digests of the third-party images because
    # k3d imports them by tag; nodes that pull them get the pins of
    # values.yaml back (ADR-0048).
    local pin
    while read -r pin; do HELM_ARGS+=(--set "$pin"); done < <(third_party_digests)
  fi
  local extra
  for extra in $EXTRA_VALUES; do
    [[ -f "$extra" ]] || die "EXTRA_VALUES: $extra does not exist"
    HELM_ARGS+=(-f "$extra")
  done
  if [[ "$K3D_DATABASE" == "cloudnativepg" ]]; then
    HELM_ARGS+=(--set database.bundled.enabled=false --set database.cloudnativepg.enabled=true
      --set "database.cloudnativepg.instances=$CNPG_INSTANCES" --set database.cloudnativepg.storage.size=1Gi)
  fi
  trap cleanup EXIT
  prepare_tour_break_glass
  local start; start=$(date +%s)
  log "helm lint and chart tests"
  "$HELM" lint "$CHART" "${HELM_ARGS[@]}" >/dev/null
  (cd "$ROOT" && ZERORAY_REQUIRE_HELM=1 go test -count=1 ./deploy/...)
  if [[ "$CLUSTER_KIND" == "k3d" ]]; then
    build_images
  else
    # The ray check (check_ray_compose) starts the sample targets on this host.
    sample_target_images
  fi
  if [[ "$K3D_DATABASE" == "cloudnativepg" ]]; then fetch_cnpg_manifest; fi
  if [[ "$CLUSTER_KIND" == "k3d" ]]; then create_cluster; else use_existing_cluster; fi
  if [[ "$K3D_DATABASE" == "cloudnativepg" ]]; then install_cnpg_operator; fi
  if [[ -n "$PRE_INSTALL_HOOK" ]]; then
    log "pre-install hook: $PRE_INSTALL_HOOK"
    "$BASH" -c "$PRE_INSTALL_HOOK" || die "the pre-install hook failed"
  fi
  install_chart
  if [[ "$ENABLE_EDGE" == "1" ]]; then enable_edge; fi
  register_idp
  check_ready
  check_lb_keycloak
  check_security
  check_network_policies
  check_acme_ca
  check_minio_from_controlplane
  check_database_failover
  if [[ "$ENABLE_EDGE" == "1" ]]; then check_rolling_restart; fi
  check_backup_restore
  check_ray_compose
  write_e2e_env
  log "PASS in $(( $(date +%s) - start ))s"
}

# deploy/ci/k3d-split.sh and the e2e hook scripts (e2e-controlplane-start.sh)
# source this file for its functions.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
