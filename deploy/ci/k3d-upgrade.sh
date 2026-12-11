#!/usr/bin/env bash
# Rolling upgrade from the previous release under load (NFR-OPS-01,
# issue #259), on k3d:
#
#   deploy/ci/k3d-upgrade.sh install-previous
#       installs the previous release (PREV_VERSION, default 0.1.0) with its
#       own deploy/ci/k3d-install.sh from a worktree of its tag and its
#       published images (ghcr.io/zerorayhq/zeroray/*:PREV_VERSION), and
#       writes the e2e settings (E2E_ENV_FILE, KEEP_CLUSTER=1)
#   deploy/ci/k3d-upgrade.sh prepare
#       builds this checkout's images and imports them into the cluster
#   deploy/ci/k3d-upgrade.sh upgrade
#       helm upgrade to this checkout's chart, the way an operator upgrades:
#       the values the release runs with (helm get values), then this
#       checkout's values-k3d.yaml and image tags on top; returns when the
#       control plane and the data plane have rolled out
#   deploy/ci/k3d-upgrade.sh restart-dataplane
#       rolling restart of the upgraded data plane (both sides drain)
#
# The end-to-end test TestUpgradeUnderLoad_NFR_OPS_01 (test/e2e) runs
# "upgrade" as ZERORAY_E2E_UPGRADE_CMD while sessions send requests, so
# building the images (prepare) happens before the load starts. The
# previous release keeps its own sample targets and rays: rays are upgraded
# separately (docs/operations/upgrade.md), so the candidate data plane also
# serves rays of the previous release.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
PREV_VERSION=${PREV_VERSION:-0.1.0}
PREV_REF=${PREV_REF:-v$PREV_VERSION}
PREV_DIR=${PREV_DIR:-/tmp/zeroray-prev}
PREV_REGISTRY=${PREV_REGISTRY:-ghcr.io/zerorayhq/zeroray}
PREV_TAG=prev
step=${1:-}
# shellcheck source-path=SCRIPTDIR source=k3d-install.sh
. "$here/k3d-install.sh"

install_previous() {
  [[ -n "$E2E_ENV_FILE" && "${KEEP_CLUSTER:-0}" == "1" ]] || die "install-previous needs E2E_ENV_FILE and KEEP_CLUSTER=1"
  if [[ ! -d "$PREV_DIR" ]]; then
    git -C "$ROOT" rev-parse -q --verify "refs/tags/$PREV_REF" >/dev/null \
      || git -C "$ROOT" fetch -q --depth=1 origin "refs/tags/$PREV_REF:refs/tags/$PREV_REF"
    git -C "$ROOT" worktree add -q --detach "$PREV_DIR" "$PREV_REF"
  fi
  local c b
  for c in controlplane dataplane acme-ca ray; do
    log "previous release: $PREV_REGISTRY/$c:$PREV_VERSION"
    docker pull -q "$PREV_REGISTRY/$c:$PREV_VERSION" >/dev/null || die "cannot pull $PREV_REGISTRY/$c:$PREV_VERSION"
    docker tag "$PREV_REGISTRY/$c:$PREV_VERSION" "zeroray/$c:$PREV_TAG"
  done
  # SKIP_BUILD also skips the sample targets: build the previous release's own.
  for b in ssh telnet vnc rdp; do
    docker build -q -f "$PREV_DIR/deploy/targets/Dockerfile" --target "$b" -t "zeroray/target-$b:$PREV_TAG" "$PREV_DIR/deploy/targets" >/dev/null
  done
  wait_lb_ports
  log "installing $PREV_REF with its own k3d-install.sh"
  # TARGET_TAG: the Compose files of the previous release name the sample
  # targets zeroray/target-*:${ZERORAY_TARGET_TAG:-ci} (deploy/ci/e2e-ray.sh).
  ( cd "$PREV_DIR" && IMAGE_TAG=$PREV_TAG TARGET_TAG=$PREV_TAG SKIP_BUILD=1 SKIP_PORTAL_BUILD=1 TOUR_KIT=0 BACKUP_DRILL=0 \
      "$PREV_DIR/deploy/ci/k3d-install.sh" )
}

# candidate_args: HELM_ARGS of the upgrade.
candidate_args() {
  ( umask 077; "$HELM" get values "$RELEASE" --namespace "$RELEASE_NS" -o yaml > "$WORK/previous-values.yaml" )
  HELM_ARGS=(-f "$WORK/previous-values.yaml" -f "$VALUES"
    --set "images.controlplane.tag=$IMAGE_TAG" --set "images.dataplane.tag=$IMAGE_TAG" --set "images.acmeCA.tag=$IMAGE_TAG"
    --set-file "keycloak.bundled.realmTemplate=$REALM")
}

prepare() {
  TOUR_KIT=0 build_images
  candidate_args
  render > "$WORK/rendered.yaml" || die "helm template of the candidate failed"
  import_images "$CLUSTER" "$WORK/rendered.yaml" "zeroray/controlplane:$IMAGE_TAG" "zeroray/dataplane:$IMAGE_TAG" \
    "zeroray/acme-ca:$IMAGE_TAG" "zeroray/ray:$IMAGE_TAG"
}

upgrade() {
  candidate_args
  log "helm upgrade to $(git -C "$ROOT" rev-parse --short HEAD) (from $("$HELM" list -n "$RELEASE_NS" -f "^$RELEASE\$" -o json | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["chart"])'))"
  "$HELM" upgrade "$RELEASE" "$CHART" --namespace "$RELEASE_NS" "${HELM_ARGS[@]}" --timeout "$TIMEOUT"
  "$KUBECTL" -n "$CP_NS" rollout status deployment/zeroray-controlplane --timeout "$TIMEOUT"
  "$KUBECTL" -n "$CP_NS" rollout status deployment/zeroray-acme-ca --timeout "$TIMEOUT"
  "$KUBECTL" -n "$DP_NS" rollout status deployment/zeroray-dataplane --timeout "$TIMEOUT"
  restart_e2e_port_forwards
  log "upgrade rolled out"
}

# restart_dataplane: a rolling restart of the upgraded data plane, where the
# stopping and the new replicas both drain (ADR-0084); the test requires
# zero failed requests during it.
restart_dataplane() {
  log "rolling restart of the data plane"
  "$KUBECTL" -n "$DP_NS" rollout restart deployment/zeroray-dataplane
  "$KUBECTL" -n "$DP_NS" rollout status deployment/zeroray-dataplane --timeout "$TIMEOUT"
  log "data plane restarted"
}

# wait_lb_ports: GitHub-hosted runners have now and then had a host port
# of k3d's load balancer (443) taken when the cluster was created, and the
# previous release's k3d-install.sh does not retry. Log who holds a busy
# port and wait up to two minutes for it to come free.
wait_lb_ports() {
  local p busy i
  for i in $(seq 1 24); do
    busy=""
    for p in $LB_PORTS; do
      if ss -Htln "sport = :$p" | grep -q .; then busy="$busy $p"; fi
    done
    [[ -z "$busy" ]] && return 0
    if [[ "$i" == "1" ]]; then
      log "load balancer ports in use:$busy"
      for p in $busy; do { sudo -n ss -Htlnp "sport = :$p" 2>/dev/null || ss -Htln "sport = :$p"; } >&2 || true; done
      docker ps -a --format '{{.Names}} {{.Ports}}' >&2 || true
    fi
    sleep 5
  done
  die "load balancer ports still in use:$busy"
}

# restart_e2e_port_forwards: the tests' port-forward to the Admin API
# (written by the previous release's write_e2e_env next to E2E_ENV_FILE)
# was bound to the replaced control plane pod; its loop would reconnect
# about a second later, but the test calls the Admin API right after the
# upgrade command returns. Start it again, and wait until it forwards.
restart_e2e_port_forwards() {
  [[ -n "${E2E_ENV_FILE:-}" ]] || return 0
  local dir pf
  dir=$(dirname "$E2E_ENV_FILE")
  stop_persistent_port_forward "$dir/admin-port-forward.pid"
  pf=$(persistent_port_forward "$CP_NS" zeroray-controlplane "$ADMIN_PORT:443" "$dir/admin-port-forward.log") \
    || die "no port-forward to the Admin API on $ADMIN_PORT"
  echo "$pf" > "$dir/admin-port-forward.pid"
}

WORK=$(mktemp -d)
trap 'rm -rf -- "$WORK"' EXIT
case "$step" in
  install-previous) install_previous ;;
  prepare) prepare ;;
  upgrade) upgrade ;;
  restart-dataplane) restart_dataplane ;;
  *) echo "usage: $0 install-previous|prepare|upgrade|restart-dataplane" >&2; exit 2 ;;
esac
