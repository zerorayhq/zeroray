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
#                   manifest.txt    what was saved, with SHA-256 sums
#   <secrets-dir>   generated.json  the chart's generated Secret (database role
#                                   passwords, token PINs and SO PINs, ...)
#                   join.json       the data plane join token Secret, when present
# Together they restore the installation; either alone is not enough to read
# the keys. The script refuses when one directory is inside the other or both
# are on the same filesystem; --same-place allows it (the CI drill, or an
# operator who moves one part away right afterwards).
# The dump is a consistent snapshot; the token is archived from the running
# control plane. Do not run a backup while keys are created or rotated (the
# master key, the CA): take it afterwards, or scale the control plane to 0
# for a cold copy.
#
#   KUBE_CONTEXT, KUBECTL, CP_NS, DP_NS   cluster and namespaces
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
  kube -n "$CP_NS" exec "deploy/$CP_DEPLOY" -c controlplane -- tar -C "$TOKEN_DIR" -czf - . > "$data/token.tar.gz" \
    || bk_die "cannot archive the token directory (controlplane.pkcs11.enabled?)"
  [[ "$(tar -tzf "$data/token.tar.gz" | grep -c '\.object$')" != "0" ]] || bk_die "the token archive holds no token objects"
  token_file=token.tar.gz
fi

# The private ACME CA is stopped for a few seconds for a consistent copy of
# its database (BadgerDB has no online backup in step-ca); ACME clients retry.
acme_files=""
acme_replicas=$(kube -n "$CP_NS" get "deploy/$ACME_DEPLOY" -o jsonpath='{.spec.replicas}' 2>/dev/null || true)
if [[ -n "$acme_replicas" ]]; then
  acme_image=$(deploy_image "$ACME_DEPLOY")
  trap 'volume_pod_delete zeroray-acme-ca-backup; kube -n "$CP_NS" scale "deploy/$ACME_DEPLOY" --replicas="$acme_replicas" >/dev/null 2>&1 || true' EXIT
  bk_log "private ACME CA: stopping deployment/$ACME_DEPLOY for a cold copy"
  kube -n "$CP_NS" scale "deploy/$ACME_DEPLOY" --replicas=0 >/dev/null
  kube -n "$CP_NS" wait --for=delete pod -l "$ACME_PODS" --timeout=120s >/dev/null 2>&1 \
    || [[ -z "$(kube -n "$CP_NS" get pods -l "$ACME_PODS" -o name)" ]] \
    || bk_die "the private ACME CA pod is still running after 120 s; no hot copy of its database is taken"
  volume_pod zeroray-acme-ca-backup "$ACME_PVC" "$ACME_DIR" "$acme_image" 1000
  kube -n "$CP_NS" exec zeroray-acme-ca-backup -- tar -C "$ACME_DIR" -czf - . > "$data/acme-ca.tar.gz" \
    || bk_die "cannot archive the private ACME CA volume"
  volume_pod_delete zeroray-acme-ca-backup
  kube -n "$CP_NS" scale "deploy/$ACME_DEPLOY" --replicas="$acme_replicas" >/dev/null
  [[ "$(tar -tzf "$data/acme-ca.tar.gz" | grep -c 'certs/root_ca\.crt$')" != "0" ]] \
    || bk_die "the private ACME CA archive holds no root certificate"
  acme_files=acme-ca.tar.gz
  bk_log "private ACME CA archived; deployment/$ACME_DEPLOY restarted"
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
if kube -n "$DP_NS" get secret "$JOIN_SECRET" >/dev/null 2>&1; then
  kube -n "$DP_NS" get secret "$JOIN_SECRET" -o json | strip_secret > "$secrets/join.json"
fi

( cd "$data" && {
    echo "zeroray backup $(date -u +%Y-%m-%dT%H:%M:%SZ) database=$DB_NAME"
    # shellcheck disable=SC2086 # token_file and acme_files are empty or one file name
    sha256sum database.dump $token_file $acme_files
  } > manifest.txt )
bk_log "wrote $data and $secrets; store them apart (ADR-0055)"
