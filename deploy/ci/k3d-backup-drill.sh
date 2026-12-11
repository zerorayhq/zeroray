#!/usr/bin/env bash
# Backup and restore drill with a session recording (section 10 WS12,
# ADR-0055, issue #261) on the k3d installation that deploy/ci/k3d-install.sh
# left running (KEEP_CLUSTER=1), after the feature tour has made recordings.
#
#   deploy/ci/k3d-backup-drill.sh
#
# It replays a complete recording and notes the online rays, backs up with
# deploy/backup/backup.sh (database, both PKCS#11 tokens, the bundled MinIO
# with the recordings, the generated Secrets), deletes the release and its
# namespaces, restores into a new installation with the release's own values
# (helm get values), and then requires the same internal CA and ACME CA root,
# the identity provider, a valid audit chain, the data plane replicas, the
# same replay bytes with a passed integrity check, and the rays online again
# (check_backup_restore in k3d-install.sh with DRILL_RECORDING=1). With
# E2E_ENV_FILE it starts the tests' port-forwards again; the end-to-end
# workflow then runs live flow A on the restored installation.
#
# Takes the same environment as k3d-install.sh (RELEASE, RELEASE_NS,
# KUBECTL, HELM, TIMEOUT, REQUIRE_DATAPLANE_READY).
set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=k3d-install.sh
. "$(dirname "${BASH_SOURCE[0]}")/k3d-install.sh"

WORK=$(mktemp -d)
trap 'rc=$?; stop_admin_api; rm -rf -- "$WORK"; exit "$rc"' EXIT
"$HELM" status "$RELEASE" --namespace "$RELEASE_NS" >/dev/null 2>&1 \
  || die "no release $RELEASE in $RELEASE_NS; run deploy/ci/k3d-install.sh with KEEP_CLUSTER=1 first"
# The values the release was installed with (all -f files and --set values,
# the join token Secret name and CA fingerprint of the edge link included).
( umask 077; "$HELM" get values "$RELEASE" --namespace "$RELEASE_NS" -o yaml > "$WORK/values.yaml" )
HELM_ARGS=(-f "$WORK/values.yaml")
start=$(date +%s)
BACKUP_DRILL=1 DRILL_RECORDING=1 check_backup_restore
# The port-forwards that write_e2e_env left for the tests gave up while the
# installation was gone: start them again, so the live flow that follows
# reaches the restored Admin API and Keycloak (E2E_ENV_FILE).
if [[ -n "$E2E_ENV_FILE" ]]; then
  dir=$(dirname "$E2E_ENV_FILE")
  stop_persistent_port_forward "$dir/admin-port-forward.pid"
  pf=$(persistent_port_forward "$CP_NS" zeroray-controlplane "$ADMIN_PORT:443" "$dir/admin-port-forward.log") \
    || die "no port-forward to the Admin API on $ADMIN_PORT"
  echo "$pf" > "$dir/admin-port-forward.pid"
  stop_persistent_port_forward "$dir/keycloak-port-forward.pid"
  pf=$(persistent_port_forward "$IDP_NS" zeroray-keycloak "$KEYCLOAK_LOCAL_PORT:$KEYCLOAK_PORT" "$dir/keycloak-port-forward.log") \
    || die "no port-forward to Keycloak on $KEYCLOAK_LOCAL_PORT"
  echo "$pf" > "$dir/keycloak-port-forward.pid"
fi
log "backup drill with recording PASS in $(( $(date +%s) - start ))s"
