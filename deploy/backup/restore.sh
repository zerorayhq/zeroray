#!/usr/bin/env bash
# Restores a backup of backup.sh into a new installation (ADR-0055). Two
# steps around the Helm install:
#
#   deploy/backup/restore.sh secrets <secrets-dir>   before "helm install": creates the
#        namespaces and the generated (and join token) Secrets, so the release
#        reuses the old passwords and token PIN
#   helm install ... --set controlplane.replicas=0 [--set acmeCA.replicas=0]
#   deploy/backup/restore.sh data <data-dir>         loads the database dump and the
#        token into the still empty database and token volume, and the private
#        ACME CA's, the bundled MinIO's (recordings) and the bundled Keycloak's
#        volumes when the backup has them (each workload is stopped, its
#        volume replaced, and the workload started again)
#   helm upgrade ... (controlplane.replicas back to 1)
#
# The control plane must not have started before "data": it would create a
# new master key and schema. "data" refuses a database that has tables.
#
#   KUBE_CONTEXT, KUBECTL, CP_NS, DP_NS   cluster and namespaces
#   DP_KUBE_CONTEXT                       cluster of the data plane namespace
#                                         (default KUBE_CONTEXT; the DMZ
#                                         cluster in the split topology)
#   RELEASE, RELEASE_NS                   Helm release that adopts the namespaces
#                                         (default zeroray / zeroray)
#   IMAGE                                 image of the token restore pod (default:
#                                         the control plane deployment's image)
set -euo pipefail
here=$(dirname "${BASH_SOURCE[0]}")
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$here/lib.sh"
RELEASE=${RELEASE:-zeroray}
RELEASE_NS=${RELEASE_NS:-zeroray}

usage() { echo "usage: $0 secrets <secrets-dir> | data <data-dir>" >&2; exit 2; }
[[ $# -eq 2 ]] || usage
step=$1 dir=$2

# helm_namespace <namespace> [cp|dp|idp]: creates the namespace with the
# release's ownership marks, in that component's cluster.
helm_namespace() {
  kube_role "${2:-cp}" apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Namespace
metadata:
  name: $1
  labels:
    app.kubernetes.io/managed-by: Helm
  annotations:
    meta.helm.sh/release-name: $RELEASE
    meta.helm.sh/release-namespace: $RELEASE_NS
YAML
}

# apply_in <cp|dp|idp> <namespace> <file>: applies a saved object in that
# component's cluster and namespace, whatever namespace it was saved from.
apply_in() {
  python3 -c '
import json, sys
s = json.load(open(sys.argv[1]))
s["metadata"]["namespace"] = sys.argv[2]
json.dump(s, sys.stdout)' "$3" "$2" | kube_role "$1" -n "$2" apply -f - >/dev/null
}

restore_secrets() {
  [[ -s "$dir/generated.json" ]] || bk_die "$dir/generated.json missing"
  helm_namespace "$CP_NS"
  apply_in cp "$CP_NS" "$dir/generated.json" || bk_die "cannot restore Secret $CP_NS/$GENERATED_SECRET"
  bk_log "restored Secret $CP_NS/$GENERATED_SECRET"
  if [[ -s "$dir/join.json" ]]; then
    helm_namespace "$DP_NS" dp
    apply_in dp "$DP_NS" "$dir/join.json" || bk_die "cannot restore Secret $DP_NS/$JOIN_SECRET"
    bk_log "restored Secret $DP_NS/$JOIN_SECRET"
  fi
  local f ns role base name
  # self-signed_<cp|dp|idp>_<name>.json: into that component's namespace of
  # this installation, whatever the namespace was when it was backed up.
  # self-signed-<namespace>-<name>.json (backups before issue #307): into
  # the namespace recorded in the file.
  for f in "$dir"/self-signed_*.json "$dir"/self-signed-*.json; do
    [[ -s "$f" ]] || continue
    base=$(basename "$f" .json)
    if [[ "$base" =~ ^self-signed_(cp|dp|idp)_(.+)$ ]]; then
      role=${BASH_REMATCH[1]}
      ns=$(role_ns "$role")
    else
      ns=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["metadata"]["namespace"])' "$f")
      role="cp"
      [[ "$ns" != "$DP_NS" ]] || role=dp
      [[ "$ns" != "$IDP_NS" ]] || role=idp
    fi
    name=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["metadata"]["name"])' "$f")
    helm_namespace "$ns" "$role"
    apply_in "$role" "$ns" "$f" \
      || bk_die "cannot restore the self-signed certificate $ns/$name"
    bk_log "restored self-signed certificate $ns/$name"
  done
}

# extract_cmd <dir>: shell for a volume pod that replaces the contents of
# <dir> with the archive on stdin. The volume root belongs to root (or to the
# fsGroup), so tar must never touch the "." member: GNU tar in the image
# chmods it even with --no-overwrite-dir. Extract into a staging directory
# inside the volume and move the entries up.
# A second argument z reads a gzip archive (the default); an empty one a
# plain tar archive.
extract_cmd() {
  printf '%s' "find '$1' -mindepth 1 -delete; s=\$(mktemp -d '$1/.restore.XXXXXX'); tar -C \"\$s\" --no-same-permissions -m -x${2-z}f -; find \"\$s\" -mindepth 1 -maxdepth 1 -exec mv {} '$1/' \; ; rmdir \"\$s\""
}

# restore_volume <namespace> <kind/name> <pod selector> <pvc> <uid> <image> <archive> <z or empty>:
# stops a workload of the new installation, replaces its volume's contents
# with the archive from a volume pod that runs as the workload's user, and
# starts the workload again.
restore_volume() {
  local ns=$1 wl=$2 sel=$3 pvc=$4 uid=$5 image=$6 archive=$7 z=$8 replicas
  replicas=$(kube -n "$ns" get "$wl" -o jsonpath='{.spec.replicas}')
  stop_workload "$ns" "$wl" "$sel"
  volume_pod zeroray-restore-volume "$pvc" "$VOLUME_DIR" "$image" "$uid" "$ns" "$(pull_secrets "$ns" "$wl")"
  bk_log "$wl: $(basename "$archive") into $pvc"
  kube -n "$ns" exec -i zeroray-restore-volume -- /bin/sh -ec "$(extract_cmd "$VOLUME_DIR" "$z")" \
    < "$archive" || bk_die "restore of $pvc failed"
  volume_pod_delete zeroray-restore-volume "$ns"
  kube -n "$ns" scale "$wl" --replicas="${replicas:-1}" >/dev/null
}

restore_data() {
  ( cd "$dir" && tail -n +2 manifest.txt | sha256sum -c --quiet - ) || bk_die "backup files do not match manifest.txt"
  local ready
  ready=$(kube -n "$CP_NS" get "deploy/$CP_DEPLOY" -o jsonpath='{.spec.replicas}')
  [[ "$ready" == "0" ]] || bk_die "deployment/$CP_DEPLOY has replicas=$ready; install with --set controlplane.replicas=0 before restoring data"
  kube -n "$CP_NS" wait --for=delete pod -l app.kubernetes.io/component=controlplane --timeout=120s >/dev/null 2>&1 || true

  # Every target the backup needs must exist before anything is loaded, so a
  # missing component never leaves a half-restored installation.
  local kc_claim=""
  if [[ -s "$dir/acme-ca.tar.gz" ]]; then
    exists "$CP_NS" "deploy/$ACME_DEPLOY" \
      || bk_die "the backup has the private ACME CA but deployment/$ACME_DEPLOY is missing; install with acmeCA.enabled=true"
  fi
  if [[ -s "$dir/recordings.tar" ]]; then
    exists "$CP_NS" "statefulset/$MINIO_STS" \
      || bk_die "the backup has the bundled MinIO's recordings but statefulset/$MINIO_STS is missing; install with objectStorage.bundled.enabled=true"
  fi
  if [[ -s "$dir/keycloak.tar.gz" ]]; then
    kc_claim=$(keycloak_claim)
    [[ -n "$kc_claim" ]] \
      || bk_die "the backup has the bundled Keycloak's data but deployment/$KEYCLOAK_DEPLOY has no data volume; install with keycloak.bundled.persistence"
  fi

  local target
  target=$(db_target) || exit 1
  read -r dbpod dbctr <<<"$target"
  local tables
  tables=$(kube -n "$CP_NS" exec "$dbpod" -c "$dbctr" -- psql -U postgres -d "$DB_NAME" -Atc \
    "select count(*) from pg_tables where schemaname not in ('pg_catalog','information_schema')") \
    || bk_die "cannot query database $DB_NAME on $dbpod"
  [[ "$tables" == "0" ]] || bk_die "database $DB_NAME already has $tables tables; restore only into a new installation"
  bk_log "database: pg_restore into $DB_NAME on $dbpod"
  kube -n "$CP_NS" exec -i "$dbpod" -c "$dbctr" -- pg_restore -U postgres -d "$DB_NAME" --exit-on-error --single-transaction \
    < "$dir/database.dump" || bk_die "pg_restore failed"

  # The volumes are ReadWriteOnce and their workloads are stopped, so
  # short-lived pods with the same users write them.
  local image=${IMAGE:-}
  [[ -n "$image" ]] || image=$(deploy_image "$CP_DEPLOY")
  trap 'volume_pod_delete zeroray-token-restore; volume_pod_delete zeroray-acme-ca-restore; volume_pod_delete zeroray-restore-volume; volume_pod_delete zeroray-restore-volume "$IDP_NS"' EXIT
  if [[ -s "$dir/token.tar.gz" ]]; then
    volume_pod zeroray-token-restore "$TOKEN_PVC" "$TOKEN_DIR" "$image" 65532 "$CP_NS" "$(pull_secrets "$CP_NS" "deploy/$CP_DEPLOY")"
    bk_log "keys: token directory into $TOKEN_PVC"
    kube -n "$CP_NS" exec -i zeroray-token-restore -- /bin/sh -ec "$(extract_cmd "$TOKEN_DIR")" \
      < "$dir/token.tar.gz" || bk_die "token restore failed"
    volume_pod_delete zeroray-token-restore
  else
    # A backup of the network HSM mode (ADR-0082): the keys stay in the HSM.
    bk_log "keys: the backup has no token archive (network HSM mode); the control plane uses the keys in the HSM"
  fi

  if [[ -s "$dir/acme-ca.tar.gz" ]]; then
    local acme
    acme=$(kube -n "$CP_NS" get "deploy/$ACME_DEPLOY" -o jsonpath='{.spec.replicas}') \
      || bk_die "cannot read deployment/$ACME_DEPLOY"
    [[ "$acme" == "0" ]] || bk_die "deployment/$ACME_DEPLOY has replicas=$acme; install with --set acmeCA.replicas=0 before restoring data"
    kube -n "$CP_NS" wait --for=delete pod -l "$ACME_PODS" --timeout=120s >/dev/null 2>&1 \
      || [[ -z "$(kube -n "$CP_NS" get pods -l "$ACME_PODS" -o name)" ]] \
      || bk_die "the private ACME CA pod is still running"
    volume_pod zeroray-acme-ca-restore "$ACME_PVC" "$ACME_DIR" "$(deploy_image "$ACME_DEPLOY")" 1000 "$CP_NS" \
      "$(pull_secrets "$CP_NS" "deploy/$ACME_DEPLOY")"
    bk_log "private ACME CA: token, certificates and database into $ACME_PVC"
    kube -n "$CP_NS" exec -i zeroray-acme-ca-restore -- /bin/sh -ec "$(extract_cmd "$ACME_DIR")" \
      < "$dir/acme-ca.tar.gz" || bk_die "private ACME CA restore failed"
    volume_pod_delete zeroray-acme-ca-restore
  fi

  if [[ -s "$dir/recordings.tar" ]]; then
    restore_volume "$CP_NS" "statefulset/$MINIO_STS" "$MINIO_PODS" "$MINIO_PVC" 1000 "$image" "$dir/recordings.tar" ""
  fi
  if [[ -n "$kc_claim" ]]; then
    restore_volume "$IDP_NS" "deploy/$KEYCLOAK_DEPLOY" "$KEYCLOAK_PODS" "$kc_claim" 1000 "$image" "$dir/keycloak.tar.gz" z
  fi
  bk_log "restored database, keys and volumes; now helm upgrade with controlplane.replicas=1 (and acmeCA.replicas=1)"
}

case "$step" in
  secrets) restore_secrets ;;
  data) restore_data ;;
  *) usage ;;
esac
