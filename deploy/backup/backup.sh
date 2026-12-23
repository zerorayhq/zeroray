#!/usr/bin/env bash
# Backs up an ZeroRay installation's database and keys (specification
# section 10 WS12, ADR-0055).
#
#   deploy/backup/backup.sh [--same-place] <data-dir> <secrets-dir>
#
# Writes two directories that must be stored apart (ADR-0055):
#   <data-dir>      database.dump   pg_dump of the zeroray database (custom format)
#                   token.tar.gz    the SoftHSM2 token directory (master key, CA and
#                                   signer keys, encrypted under the token PIN); not
#                                   in the network HSM mode, whose keys the HSM's own
#                                   backup covers (ADR-0082)
#                   acme-ca.tar.gz  the private ACME CA's volume (its SoftHSM2 token,
#                                   CA certificates and database), when it is installed
#                   recordings.tar  the bundled MinIO's volume: the encrypted session
#                                   recordings (objectStorage.bundled), when it is installed
#                   keycloak.tar.gz the bundled Keycloak's data directory (users, second
#                                   factors), when keycloak.bundled.persistence is set
#                   manifest.txt    what was saved, with SHA-256 sums
#   <secrets-dir>   generated.json  the chart's generated Secret (database role
#                                   passwords, token PINs and SO PINs, ...)
#                   join.json       the data plane join token Secret, when present
#                   self-signed_<cp|dp|idp>_<name>.json
#                                   the chart's self-signed certificates, by
#                                   component (control plane, data plane, IdP)
#                                   (rays may pin the data plane's)
# Together they restore the installation; either alone is not enough to read
# the keys. The script refuses when one directory is inside the other or both
# are on the same filesystem; --same-place allows it (the CI drill, or an
# operator who moves one part away right afterwards).
# The dump is a consistent snapshot; the token is archived from the running
# control plane. Do not run a backup while keys are created or rotated (the
# master key, the CA): take it afterwards, or scale the control plane to 0
# for a cold copy.
# The private ACME CA, the bundled MinIO and the bundled Keycloak are stopped
# for a cold copy of their volumes (seconds for the CA and Keycloak; for
# MinIO as long as the recordings take to copy). While MinIO is stopped, a
# session whose policy requires recording is refused and other recordings
# miss chunks; while Keycloak is stopped, logins wait. Recordings in your own
# object storage are not copied: back up the bucket with its own tools on the
# same schedule (docs/operations/backup-and-restore.md).
#
#   KUBE_CONTEXT, KUBECTL, CP_NS, DP_NS   cluster and namespaces
#   DP_KUBE_CONTEXT                       cluster of the data plane namespace
#                                         (default KUBE_CONTEXT; the DMZ
#                                         cluster in the split topology)
#   RELEASE                               Helm release (default zeroray)
set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

usage() { echo "usage: $0 [--same-place] <data-dir> <secrets-dir>" >&2; exit 2; }
same_place=0
if [[ "${1:-}" == "--same-place" ]]; then same_place=1; shift; fi
[[ $# -eq 2 ]] || usage
umask 077
mkdir -p "$1" "$2"
data=$(cd "$1" && pwd -P)
secrets=$(cd "$2" && pwd -P)
if (( ! same_place )); then
  case "$data/" in "$secrets/"*) bk_die "$data is inside $secrets; store the two parts apart (or pass --same-place)" ;; esac
  case "$secrets/" in "$data/"*) bk_die "$secrets is inside $data; store the two parts apart (or pass --same-place)" ;; esac
  [[ "$(stat -c %d "$data")" != "$(stat -c %d "$secrets")" ]] \
    || bk_die "$data and $secrets are on the same filesystem; store the two parts apart (or pass --same-place)"
fi

target=$(db_target) || exit 1
read -r dbpod dbctr <<<"$target"
bk_log "database: pg_dump $DB_NAME from $dbpod"
kube -n "$CP_NS" exec "$dbpod" -c "$dbctr" -- pg_dump -U postgres -Fc -d "$DB_NAME" > "$data/database.dump" \
  || bk_die "pg_dump failed"
[[ -s "$data/database.dump" ]] || bk_die "empty database dump"

# In the network HSM mode (controlplane.pkcs11.initSoftHSM=false, ADR-0082)
# the pod has no token volume: the keys live in the HSM, whose own backup
# procedure (the vendor's tools) covers them.
token_file=""
if [[ -z "$(kube -n "$CP_NS" get "deploy/$CP_DEPLOY" -o jsonpath='{.spec.template.spec.volumes[?(@.name=="token")].name}')" ]]; then
  bk_log "keys: the control plane has no SoftHSM2 token volume; with a network HSM, back up its partition with the vendor's tools"
else
  bk_log "keys: SoftHSM2 token directory from deployment/$CP_DEPLOY"
  # The control plane image is distroless (ADR-0086): zeroray-tools writes
  # the tar archive.
  kube -n "$CP_NS" exec "deploy/$CP_DEPLOY" -c controlplane -- /usr/local/bin/zeroray-tools archive -z "$TOKEN_DIR" \
    > "$data/token.tar.gz" \
    || bk_die "cannot archive the token directory (controlplane.pkcs11.enabled?)"
  [[ "$(tar -tzf "$data/token.tar.gz" | grep -c '\.object$')" != "0" ]] || bk_die "the token archive holds no token objects"
  token_file=token.tar.gz
fi

# Workloads stopped for a cold copy, as "<namespace> <kind/name> <replicas>";
# the EXIT trap starts them again and removes the volume pod when a step
# fails.
stopped=()
on_exit() {
  local w ns wl n
  for ns in "$CP_NS" "$IDP_NS"; do volume_pod_delete zeroray-backup-volume "$ns"; done
  for w in ${stopped[@]+"${stopped[@]}"}; do
    read -r ns wl n <<<"$w"
    kube -n "$ns" scale "$wl" --replicas="$n" >/dev/null 2>&1 || true
  done
}
trap on_exit EXIT
cp_image=$(deploy_image "$CP_DEPLOY")

# cold_copy <namespace> <kind/name> <pod selector> <pvc> <uid> <out> <archive options...>:
# stops the workload, archives its volume from a volume pod (control plane
# image, zeroray-tools archive, ADR-0086) that runs as the workload's user,
# and starts the workload again.
cold_copy() {
  local ns=$1 wl=$2 sel=$3 pvc=$4 uid=$5 out=$6 replicas
  shift 6
  replicas=$(kube -n "$ns" get "$wl" -o jsonpath='{.spec.replicas}')
  stopped+=("$ns $wl $replicas")
  bk_log "$wl: stopping for a cold copy of volume $pvc"
  stop_workload "$ns" "$wl" "$sel"
  volume_pod zeroray-backup-volume "$pvc" "$VOLUME_DIR" "$cp_image" "$uid" "$ns" "$(pull_secrets "$ns" "$wl")"
  kube -n "$ns" exec zeroray-backup-volume -- /usr/local/bin/zeroray-tools archive "$@" "$VOLUME_DIR" > "$out" \
    || bk_die "cannot archive volume $pvc"
  volume_pod_delete zeroray-backup-volume "$ns"
  kube -n "$ns" scale "$wl" --replicas="$replicas" >/dev/null
  unset 'stopped[${#stopped[@]}-1]'
  bk_log "$wl: volume archived, started again"
}

# The private ACME CA is stopped for a few seconds for a consistent copy of
# its database (BadgerDB has no online backup in step-ca); ACME clients retry.
extra_files=()
if exists "$CP_NS" "deploy/$ACME_DEPLOY"; then
  cold_copy "$CP_NS" "deploy/$ACME_DEPLOY" "$ACME_PODS" "$ACME_PVC" 1000 "$data/acme-ca.tar.gz" -z
  [[ "$(tar -tzf "$data/acme-ca.tar.gz" | grep -c 'certs/root_ca\.crt$')" != "0" ]] \
    || bk_die "the private ACME CA archive holds no root certificate"
  extra_files+=(acme-ca.tar.gz)
fi

# Session recordings in the bundled MinIO: its whole data directory (the
# bucket and MinIO's own configuration). The chunks are encrypted, so the
# archive is not compressed.
if exists "$CP_NS" "statefulset/$MINIO_STS"; then
  cold_copy "$CP_NS" "statefulset/$MINIO_STS" "$MINIO_PODS" "$MINIO_PVC" 1000 "$data/recordings.tar"
  extra_files+=(recordings.tar)
else
  bk_log "recordings: no bundled MinIO; back up your recordings bucket with its own tools"
fi

# The bundled Keycloak's H2 database, when it is on a volume. The realm
# import directory is mounted from a ConfigMap and left out.
kc_claim=$(keycloak_claim)
if [[ -n "$kc_claim" ]]; then
  cold_copy "$IDP_NS" "deploy/$KEYCLOAK_DEPLOY" "$KEYCLOAK_PODS" "$kc_claim" 1000 "$data/keycloak.tar.gz" \
    -z -exclude ./import
  extra_files+=(keycloak.tar.gz)
else
  bk_log "keycloak: no bundled Keycloak with a data volume; nothing to copy"
fi

# Secrets without the cluster-assigned metadata, so they apply to a new
# cluster; Helm's ownership marks stay, so the release adopts them.
strip_secret() {
  python3 -c '
import json, sys
s = json.load(sys.stdin)
md = s["metadata"]
for k in ("uid", "resourceVersion", "creationTimestamp", "managedFields", "ownerReferences", "generation"):
    md.pop(k, None)
json.dump(s, sys.stdout, indent=1)'
}
bk_log "secrets: $GENERATED_SECRET"
kube -n "$CP_NS" get secret "$GENERATED_SECRET" -o json | strip_secret > "$secrets/generated.json" \
  || bk_die "cannot read Secret $CP_NS/$GENERATED_SECRET"
if kube_dp -n "$DP_NS" get secret "$JOIN_SECRET" >/dev/null 2>&1; then
  kube_dp -n "$DP_NS" get secret "$JOIN_SECRET" -o json | strip_secret > "$secrets/join.json"
fi
# The chart's self-signed certificates (annotation zeroray.io/self-signed,
# for example the data plane's): a new installation would generate new ones,
# and rays that pinned the old data plane certificate could not reconnect.
# With them restored first, the chart's lookup keeps them. The file name
# carries the component, not the namespace: "_" cannot occur in either part
# (Kubernetes names), and restore.sh writes each into that component's
# namespace of the installation it restores.
for role in cp dp idp; do
  ns=$(role_ns "$role")
  names=$(kube_role "$role" -n "$ns" get secrets -o json 2>/dev/null | python3 -c '
import json, sys
for s in json.load(sys.stdin)["items"]:
    if "zeroray.io/self-signed" in (s["metadata"].get("annotations") or {}):
        print(s["metadata"]["name"])') || bk_die "cannot list Secrets in $ns"
  for name in $names; do
    bk_log "secrets: self-signed certificate $ns/$name"
    kube_role "$role" -n "$ns" get secret "$name" -o json | strip_secret > "$secrets/self-signed_${role}_$name.json" \
      || bk_die "cannot read Secret $ns/$name"
  done
done

( cd "$data" && {
    echo "zeroray backup $(date -u +%Y-%m-%dT%H:%M:%SZ) database=$DB_NAME"
    # shellcheck disable=SC2086 # token_file is empty in the network HSM mode or one file name
    sha256sum database.dump $token_file ${extra_files[@]+"${extra_files[@]}"}
  } > manifest.txt )
bk_log "wrote $data and $secrets; store them apart (ADR-0055)"
