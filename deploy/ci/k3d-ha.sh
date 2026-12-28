#!/usr/bin/env bash
# Control plane high availability on k3d (issue #278, ADR-0082, NFR-HA-02):
# installs ZeroRay with two control plane replicas in the network HSM mode
# (controlplane.pkcs11.initSoftHSM=false, deploy/ci/nightly/controlplane-ha.yaml)
# and requires that a rolling restart of the control plane under login load
# fails no new login, no login start and no request of an established portal
# session (deploy/ci/hacheck).
#
#   deploy/ci/k3d-ha.sh             build, create the cluster, install, check (the cluster is kept)
#   deploy/ci/k3d-ha.sh clean       delete the cluster and the stand-in token directory
#   SKIP_BUILD=1 deploy/ci/k3d-ha.sh   reuse existing zeroray/*:ci images
#   HSM_WORK=<dir> deploy/ci/k3d-ha.sh prepare-hsm   only prepare the stand-in token directory
#   deploy/ci/k3d-ha.sh check       only the checks of a running installation (no load)
#
# deploy/ci/k3d-upgrade.sh (UPGRADE_HA=1) uses prepare-hsm, pre-install and
# check to install the previous release this way and upgrade it under the
# same login load (issue #307).
#
# Stand-in for the network HSM: one SoftHSM2 token in a host directory
# (HSM_WORK, default a new directory under RUNNER_TEMP or /tmp) that k3d
# mounts into every node at /var/lib/zeroray-ci-hsm. A hostPath
# PersistentVolume with its claim zeroray-ci-hsm brings it into the control
# plane pods, so the namespace keeps the restricted Pod Security level. All
# k3d nodes share the host's kernel, so SoftHSM2's file locks hold across the
# replicas on different nodes. Why not a PKCS#11 network proxy: see
# deploy/ci/nightly/controlplane-ha.yaml.
#
# The installation itself is deploy/ci/k3d-install.sh (all its checks except
# the backup drill and the feature tour kit) with:
#   K3D_EXTRA_ARGS   + --volume <HSM_WORK>/token:/var/lib/zeroray-ci-hsm@all
#   EXTRA_VALUES     + deploy/ci/nightly/controlplane-ha.yaml
#   PRE_INSTALL_HOOK  "deploy/ci/k3d-ha.sh pre-install": initializes the token with
#                    the control plane image, creates the control plane namespace
#                    (with Helm's ownership marks, so the release adopts it), the
#                    PIN Secret zeroray-ci-hsm-pin and the volume and claim
#   E2E_ENV_FILE     <HSM_WORK>/e2e/e2e.env unless set (the load needs it)
# Then it checks that both replicas are ready, that the chart rendered the
# PodDisruptionBudget and no token claim, logs on which nodes the replicas
# run (the anti-affinity only prefers spreading), and runs the load over two
# rolling restarts one after the other (HA_SETTLE, default 90s after them;
# HA_MIN_LOGINS, default 8 full logins in the whole window;
# HA_MIN_LOGINS_DURING, default 2 of them under way while the control plane
# restarted). Each test user can log in once per TOTP period (30 s), so the
# window decides how many logins run (issue #307).
#
# Needs what deploy/ci/k3d-install.sh needs. The cluster is kept for
# diagnostics (ci/scripts/k3d-diagnostics.sh); "clean" removes it.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
HERE="$ROOT/deploy/ci"
CLUSTER=${CLUSTER:-zeroray-ci}
CP_NS=zeroray-controlplane
RELEASE=${RELEASE:-zeroray}
RELEASE_NS=${RELEASE_NS:-zeroray}
IMAGE_TAG=${IMAGE_TAG:-ci}
KUBECTL=${KUBECTL:-kubectl}
K3D=${K3D:-k3d}
NODE_HSM_DIR=/var/lib/zeroray-ci-hsm
HSM_TOKEN_LABEL=zeroray
HSM_SECRET=zeroray-ci-hsm-pin
HA_SETTLE=${HA_SETTLE:-90s}
HA_MIN_LOGINS=${HA_MIN_LOGINS:-8}
HA_MIN_LOGINS_DURING=${HA_MIN_LOGINS_DURING:-2}
TIMEOUT=${TIMEOUT:-10m}

log() { printf '%s k3d-ha: %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
die() { log "FAIL: $*"; exit 1; }

# prepare_hsm: the host directory of the stand-in token, writable by the
# control plane's UID 65532, its SoftHSM2 configuration (paths as the pods
# see them) and a random PIN outside the shared directory.
prepare_hsm() {
  if [[ -z "${HSM_WORK:-}" ]]; then
    HSM_WORK=$(mktemp -d "${RUNNER_TEMP:-/tmp}/zeroray-ci-hsm.XXXXXX")
  fi
  mkdir -p "$HSM_WORK/token/tokens"
  chmod 0777 "$HSM_WORK/token" "$HSM_WORK/token/tokens"
  printf 'directories.tokendir = /opt/pkcs11/tokens\nobjectstore.backend = file\nlog.level = ERROR\nslots.removable = false\n' \
    > "$HSM_WORK/token/softhsm2.conf"
  chmod 0644 "$HSM_WORK/token/softhsm2.conf"
  if [[ ! -s "$HSM_WORK/pin" ]]; then
    ( umask 077; od -An -N12 -tx1 /dev/urandom | tr -d ' \n' > "$HSM_WORK/pin" )
  fi
  export HSM_WORK
}

# pre_install: runs as k3d-install.sh's PRE_INSTALL_HOOK, after the cluster
# exists and the images are built.
pre_install() {
  [[ -n "${HSM_WORK:-}" && -s "$HSM_WORK/pin" ]] || die "HSM_WORK is not prepared; run deploy/ci/k3d-ha.sh without arguments"
  log "stand-in HSM: initializing token $HSM_TOKEN_LABEL in $HSM_WORK/token"
  # The control plane image's zeroray-tools initializes the token (a no-op
  # when it exists, ADR-0086); it runs as the control plane's UID, so the
  # token files belong to the user that opens them later. The PIN reaches the
  # container on standard input (the file is the runner user's and mode 0600,
  # which UID 65532 cannot read) and serves as both PINs.
  docker run --rm -i --user 65532:65532 --network none \
    -v "$HSM_WORK/token:/opt/pkcs11" \
    -e SOFTHSM2_CONF=/opt/pkcs11/softhsm2.conf \
    --entrypoint /usr/local/bin/zeroray-tools "zeroray/controlplane:$IMAGE_TAG" \
    token-init -module /usr/lib/softhsm/libsofthsm2.so -label "$HSM_TOKEN_LABEL" -pin-file - -so-pin-file - \
    < "$HSM_WORK/pin" || die "cannot initialize the stand-in token"
  # The release adopts a namespace that carries Helm's ownership marks.
  "$KUBECTL" apply -f - >/dev/null <<YAML || die "cannot create namespace $CP_NS"
apiVersion: v1
kind: Namespace
metadata:
  name: $CP_NS
  labels:
    app.kubernetes.io/managed-by: Helm
  annotations:
    meta.helm.sh/release-name: $RELEASE
    meta.helm.sh/release-namespace: $RELEASE_NS
YAML
  "$KUBECTL" -n "$CP_NS" create secret generic "$HSM_SECRET" --from-file=pin="$HSM_WORK/pin" \
    --dry-run=client -o yaml | "$KUBECTL" apply -f - >/dev/null || die "cannot create Secret $CP_NS/$HSM_SECRET"
  "$KUBECTL" apply -f - >/dev/null <<YAML || die "cannot create the stand-in token volume"
apiVersion: v1
kind: PersistentVolume
metadata:
  name: zeroray-ci-hsm
spec:
  capacity:
    storage: 64Mi
  accessModes: ["ReadWriteMany"]
  persistentVolumeReclaimPolicy: Retain
  storageClassName: ""
  hostPath:
    path: $NODE_HSM_DIR
    type: Directory
  claimRef:
    namespace: $CP_NS
    name: zeroray-ci-hsm
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: zeroray-ci-hsm
  namespace: $CP_NS
spec:
  accessModes: ["ReadWriteMany"]
  storageClassName: ""
  volumeName: zeroray-ci-hsm
  resources:
    requests:
      storage: 64Mi
YAML
}

# check_ha: two ready replicas, the PodDisruptionBudget, no token claim.
check_ha() {
  log "check: control plane in the network HSM mode with two replicas"
  local want ready
  want=$("$KUBECTL" -n "$CP_NS" get deployment/zeroray-controlplane -o jsonpath='{.spec.replicas}')
  ready=$("$KUBECTL" -n "$CP_NS" get deployment/zeroray-controlplane -o jsonpath='{.status.readyReplicas}')
  [[ "$want" == "2" && "$ready" == "2" ]] || die "control plane: $ready of $want replicas ready, want 2 of 2"
  [[ "$("$KUBECTL" -n "$CP_NS" get deployment/zeroray-controlplane -o jsonpath='{.spec.strategy.type}')" == "RollingUpdate" ]] \
    || die "control plane strategy is not RollingUpdate"
  "$KUBECTL" -n "$CP_NS" get poddisruptionbudget/zeroray-controlplane >/dev/null \
    || die "no PodDisruptionBudget for the control plane"
  if "$KUBECTL" -n "$CP_NS" get pvc/zeroray-controlplane-token >/dev/null 2>&1; then
    die "a SoftHSM2 token claim exists in the network HSM mode"
  fi
  local nodes
  nodes=$("$KUBECTL" -n "$CP_NS" get pods -l app.kubernetes.io/component=controlplane \
    -o jsonpath='{range .items[*]}{.spec.nodeName}{"\n"}{end}' | sort -u | wc -l)
  log "control plane replicas run on $nodes node(s) (the anti-affinity prefers 2)"
  # Both replicas use the keys of the one token: the master key and the
  # internal CA were created once (ADR-0025, ADR-0082).
  local fps
  fps=$(for p in $("$KUBECTL" -n "$CP_NS" get pods -l app.kubernetes.io/component=controlplane -o name); do
    "$KUBECTL" -n "$CP_NS" exec "$p" -c controlplane -- /usr/local/bin/controlplane pki trust-bundle -fingerprint
  done | sort -u)
  [[ -n "$fps" && "$(wc -l <<<"$fps")" == "1" ]] || die "the replicas report different internal CAs: $fps"
}

# load_restart: two rolling restarts of the control plane, one after the
# other, under login load.
load_restart() {
  log "load: two rolling restarts of the control plane under login load"
  local cmd one
  printf -v one '%q -n %q rollout restart deployment/zeroray-controlplane && %q -n %q rollout status deployment/zeroray-controlplane --timeout %q' \
    "$KUBECTL" "$CP_NS" "$KUBECTL" "$CP_NS" "$TIMEOUT"
  cmd="$one && $one"
  ( set -a
    # shellcheck source=/dev/null # written by k3d-install.sh
    . "$E2E_ENV_FILE"
    set +a
    cd "$ROOT"
    go run ./deploy/ci/hacheck -cmd "$cmd" -settle "$HA_SETTLE" -min-logins "$HA_MIN_LOGINS" \
      -min-logins-during "$HA_MIN_LOGINS_DURING"
  ) || die "new logins or portal requests failed during the rolling restart of the control plane"
}

clean() {
  "$K3D" cluster delete "$CLUSTER" >/dev/null 2>&1 || true
  if [[ -n "${HSM_WORK:-}" && -d "$HSM_WORK" ]]; then
    # The token files belong to UID 65532; empty the token directory with the
    # image's helper (the image has no shell): extracting an empty archive
    # removes the directory's contents.
    docker run --rm -i --user 0:0 --network none -v "$HSM_WORK:/w" \
      --entrypoint /usr/local/bin/zeroray-tools "zeroray/controlplane:$IMAGE_TAG" \
      extract /w/token </dev/null >/dev/null 2>&1 || true
    rm -rf -- "$HSM_WORK"
  fi
}

main() {
  prepare_hsm
  log "stand-in token directory: $HSM_WORK/token"
  export K3D_EXTRA_ARGS="${K3D_EXTRA_ARGS:+$K3D_EXTRA_ARGS }--volume $HSM_WORK/token:$NODE_HSM_DIR@all"
  export EXTRA_VALUES="${EXTRA_VALUES:+$EXTRA_VALUES }$HERE/nightly/controlplane-ha.yaml"
  export PRE_INSTALL_HOOK="$HERE/k3d-ha.sh pre-install"
  export KEEP_CLUSTER=1 BACKUP_DRILL=0 TOUR_KIT=0
  export E2E_ENV_FILE=${E2E_ENV_FILE:-$HSM_WORK/e2e/e2e.env}
  mkdir -p "$(dirname "$E2E_ENV_FILE")"
  local start; start=$(date +%s)
  "$HERE/k3d-install.sh"
  check_ha
  load_restart
  log "PASS in $(( $(date +%s) - start ))s"
}

case "${1:-}" in
  "") main ;;
  pre-install) pre_install ;;
  prepare-hsm)
    [[ -n "${HSM_WORK:-}" ]] || die "prepare-hsm needs HSM_WORK (the caller passes it to pre-install too)"
    prepare_hsm ;;
  check) check_ha ;;
  clean) clean ;;
  *) echo "usage: $0 [pre-install|prepare-hsm|check|clean]" >&2; exit 2 ;;
esac
