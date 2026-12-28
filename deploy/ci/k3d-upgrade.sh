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
#   UPGRADE_HA=1 deploy/ci/k3d-upgrade.sh upgrade-under-login-load
#       runs "upgrade" under the login load of deploy/ci/hacheck and
#       requires that no new login, login start or portal session request
#       fails (issue #307, NFR-HA-02)
#
# UPGRADE_HA=1 (with HSM_WORK, a new directory for the stand-in token)
# installs the previous release with two control plane replicas in the
# network HSM mode, the way deploy/ci/k3d-ha.sh installs this checkout: the
# shared SoftHSM2 token, deploy/ci/nightly/controlplane-ha.yaml and
# k3d-ha.sh's pre-install hook (run with the previous release's control
# plane image). The previous release needs the network HSM mode
# (v1.0.0-rc.3 or later). The upgrade keeps those values, so the control
# plane rolls with maxUnavailable 0: each new replica runs its migrate init
# container while the old replicas serve on the new schema. The migrations
# applied are those this checkout adds since PREV_VERSION, none when it adds
# none; the step logs how many and requires all of this checkout's.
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
UPGRADE_HA=${UPGRADE_HA:-0}
HA_SETTLE=${HA_SETTLE:-90s}
HA_MIN_LOGINS=${HA_MIN_LOGINS:-8}
HA_MIN_LOGINS_DURING=${HA_MIN_LOGINS_DURING:-2}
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
  local extra_values="" hook=""
  if [[ "$UPGRADE_HA" == "1" ]]; then
    [[ -n "${HSM_WORK:-}" ]] || die "UPGRADE_HA=1 needs HSM_WORK"
    export HSM_WORK
    "$here/k3d-ha.sh" prepare-hsm
    K3D_EXTRA_ARGS="${K3D_EXTRA_ARGS:+$K3D_EXTRA_ARGS }--volume $HSM_WORK/token:/var/lib/zeroray-ci-hsm@all"
    extra_values="$here/nightly/controlplane-ha.yaml"
    # IMAGE_TAG reaches the hook: it initializes the token with the previous
    # release's control plane image.
    hook="$here/k3d-ha.sh pre-install"
  fi
  prev_lb_ports
  log "installing $PREV_REF with its own k3d-install.sh${extra_values:+ (two control plane replicas, network HSM mode)}"
  # TARGET_TAG: the Compose files of the previous release name the sample
  # targets zeroray/target-*:${ZERORAY_TARGET_TAG:-ci} (deploy/ci/e2e-ray.sh).
  ( cd "$PREV_DIR" && IMAGE_TAG=$PREV_TAG TARGET_TAG=$PREV_TAG SKIP_BUILD=1 SKIP_PORTAL_BUILD=1 TOUR_KIT=0 BACKUP_DRILL=0 \
      LB_PORTS="$PREV_LB_PORTS" K3D_EXTRA_ARGS="$PREV_K3D_EXTRA_ARGS" EXTRA_VALUES="$extra_values" PRE_INSTALL_HOOK="$hook" \
      "$PREV_DIR/deploy/ci/k3d-install.sh" )
  if [[ "$UPGRADE_HA" == "1" ]]; then
    "$here/k3d-ha.sh" check
  fi
}

# candidate_args: HELM_ARGS of the upgrade.
candidate_args() {
  ( umask 077; "$HELM" get values "$RELEASE" --namespace "$RELEASE_NS" -o yaml > "$WORK/previous-values.yaml" )
  HELM_ARGS=(-f "$WORK/previous-values.yaml" -f "$VALUES")
  [[ "$UPGRADE_HA" != "1" ]] || HELM_ARGS+=(-f "$here/nightly/controlplane-ha.yaml")
  HELM_ARGS+=(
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

# upgrade_under_login_load: "upgrade" as the command of deploy/ci/hacheck,
# which fails on any failed new login, login start or portal session
# request, then the checks of k3d-ha.sh on the upgraded control plane.
upgrade_under_login_load() {
  [[ "$UPGRADE_HA" == "1" ]] || die "upgrade-under-login-load needs UPGRADE_HA=1"
  [[ -n "${E2E_ENV_FILE:-}" && -s "$E2E_ENV_FILE" ]] || die "upgrade-under-login-load needs E2E_ENV_FILE from install-previous"
  [[ "${K3D_DATABASE:-bundled}" != "cloudnativepg" ]] || die "upgrade-under-login-load counts migrations in the bundled PostgreSQL only"
  local migs_before migs_after want
  migs_before=$(db_query "SELECT count(*) FROM schema_migrations") || die "cannot count the applied migrations"
  want=$(find "$ROOT/db/migrations" -name '*.sql' | wc -l)
  log "load: upgrade of two control plane replicas under login load ($migs_before migrations applied, this checkout has $want)"
  local cmd
  printf -v cmd 'UPGRADE_HA=1 %q upgrade' "$here/k3d-upgrade.sh"
  ( set -a
    # shellcheck source=/dev/null # written by the previous release's k3d-install.sh
    . "$E2E_ENV_FILE"
    set +a
    cd "$ROOT"
    go run ./deploy/ci/hacheck -cmd "$cmd" -settle "$HA_SETTLE" -min-logins "$HA_MIN_LOGINS" \
      -min-logins-during "$HA_MIN_LOGINS_DURING"
  ) || die "new logins or portal requests failed during the upgrade of the control plane"
  "$here/k3d-ha.sh" check
  # The pods' own images; an old pod can still be terminating for a while.
  local images i
  for i in $(seq 1 30); do
    images=$("$KUBECTL" -n "$CP_NS" get pods -l app.kubernetes.io/component=controlplane \
      -o jsonpath='{range .items[*]}{.spec.containers[?(@.name=="controlplane")].image}{"\n"}{end}')
    if [[ "$(grep -c . <<<"$images")" == "2" ]] && ! grep -qv ":$IMAGE_TAG\$" <<<"$images"; then
      break
    fi
    (( i < 30 )) || die "control plane pods after the upgrade run: $(paste -sd ' ' <<<"$images"), want two with tag $IMAGE_TAG"
    sleep 2
  done
  migs_after=$(db_query "SELECT count(*) FROM schema_migrations") || die "cannot count the applied migrations"
  [[ "$migs_after" == "$want" ]] || die "$migs_after migrations applied after the upgrade, this checkout has $want"
  # A previous release with every migration of this checkout makes the
  # migrate init containers apply nothing: say so, the job then covers the
  # rollout only.
  log "upgrade under login load passed; $((migs_after - migs_before)) migrations applied during it"
}

# db_query: one SQL query in the bundled PostgreSQL, unaligned output.
db_query() {
  "$KUBECTL" -n "$CP_NS" exec statefulset/zeroray-postgresql -c postgresql -- \
    psql -U postgres -d zeroray -XAtq -v ON_ERROR_STOP=1 -c "$1"
}

# prev_lb_ports: some GitHub-hosted runners run a proxy listening on
# 127.0.0.2:443, so k3d's load balancer cannot publish 443 on 0.0.0.0, and
# the proxy never goes away. As lb_port_args does for this checkout (#305),
# a busy port is published on 127.0.0.1 and on the Docker bridge gateway
# (where the Compose rays reach the host) instead; the previous release's
# k3d-install.sh takes them through K3D_EXTRA_ARGS, the free ones through
# LB_PORTS. Sets PREV_LB_PORTS and PREV_K3D_EXTRA_ARGS.
prev_lb_ports() {
  local p gw=""
  PREV_LB_PORTS=""
  PREV_K3D_EXTRA_ARGS=${K3D_EXTRA_ARGS:-}
  for p in $LB_PORTS; do
    if ss -Htln "sport = :$p" 2>/dev/null | grep -q .; then
      [[ -n "$gw" ]] || gw=$(docker network inspect bridge -f '{{range .IPAM.Config}}{{.Gateway}} {{end}}' | awk '{print $1}')
      [[ "$gw" =~ ^[0-9.]+$ ]] || die "port $p is in use on the host and the Docker bridge gateway is unknown"
      log "port $p is in use on the host ($(ss -Htln "sport = :$p" | awk '{print $4}' | paste -sd ' ')); publishing it on 127.0.0.1 and $gw"
      PREV_K3D_EXTRA_ARGS="$PREV_K3D_EXTRA_ARGS -p 127.0.0.1:$p:$p@server:0 -p $gw:$p:$p@server:0"
    else
      PREV_LB_PORTS="$PREV_LB_PORTS $p"
    fi
  done
  PREV_LB_PORTS=${PREV_LB_PORTS# }
  # An empty LB_PORTS would mean the default (443 8080) to the old script.
  [[ -n "$PREV_LB_PORTS" ]] || die "every load balancer port ($LB_PORTS) is in use on the host"
  PREV_K3D_EXTRA_ARGS=${PREV_K3D_EXTRA_ARGS# }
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
  upgrade-under-login-load) upgrade_under_login_load ;;
  *) echo "usage: $0 install-previous|prepare|upgrade|restart-dataplane|upgrade-under-login-load" >&2; exit 2 ;;
esac
