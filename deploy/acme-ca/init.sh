#!/bin/sh
# Prepares the private ACME CA (step-ca) on first start and publishes its root
# certificate (FR-CRT-03, FR-CRT-04, ADR-0056). Runs as the init container of
# the chart's step-ca pod; every step is idempotent, so a restart after a
# failure continues where it stopped.
#
#   1. Initializes the SoftHSM2 token TOKEN_LABEL when it does not exist
#      (only with INIT_SOFTHSM=1; another module's token is set up with its
#      vendor's tools beforehand).
#   2. Creates the root and the intermediate key inside the token (EC P-256),
#      unless they exist. No private key ever leaves the token.
#   3. Issues the self-signed root and the intermediate certificate with
#      those keys, unless they exist on the volume.
#   4. With ROOT_CONFIGMAP set, writes the root certificate to that ConfigMap
#      (key ca.crt) through the Kubernetes API, with the service account
#      token mounted into this container only.
#
# Environment: TOKEN_LABEL, MODULE_PATH, PIN_FILE, STEPPATH, CA_NAME,
# INIT_SOFTHSM (default 1; then also SOFTHSM2_CONF and SO_PIN_FILE), ROOT_VALIDITY, INTERMEDIATE_VALIDITY, and optionally
# ROOT_CONFIGMAP, ROOT_CONFIGMAP_NAMESPACE.
set -eu

INIT_SOFTHSM=${INIT_SOFTHSM:-1}
required="TOKEN_LABEL MODULE_PATH PIN_FILE STEPPATH CA_NAME"
[ "$INIT_SOFTHSM" != 1 ] || required="$required SOFTHSM2_CONF SO_PIN_FILE"
for v in $required; do
  eval "[ -n \"\${$v:-}\" ]" || { echo "acme-ca-init: $v is not set" >&2; exit 1; }
done
ROOT_VALIDITY=${ROOT_VALIDITY:-87600h}
INTERMEDIATE_VALIDITY=${INTERMEDIATE_VALIDITY:-43800h}
ROOT_KEY="pkcs11:id=7301;object=zeroray-acme-root"
INTERMEDIATE_KEY="pkcs11:id=7302;object=zeroray-acme-intermediate"
KMS="pkcs11:module-path=$MODULE_PATH;token=$TOKEN_LABEL?pin-source=$PIN_FILE"
certs=$STEPPATH/certs
log() { echo "acme-ca-init: $*" >&2; }

mkdir -p "$certs" "$STEPPATH/db" "$STEPPATH/tokens"

if [ "$INIT_SOFTHSM" != 1 ]; then
  log "INIT_SOFTHSM=$INIT_SOFTHSM: using the existing token $TOKEN_LABEL of $MODULE_PATH"
elif softhsm2-util --show-slots | grep -Eq "Label: +$TOKEN_LABEL *\$"; then
  log "token $TOKEN_LABEL already initialized"
else
  softhsm2-util --init-token --free --label "$TOKEN_LABEL" \
    --pin "$(cat "$PIN_FILE")" --so-pin "$(cat "$SO_PIN_FILE")" >/dev/null
  log "token $TOKEN_LABEL initialized"
fi

# ensure_key <uri>: creates the key in the token unless it exists. Only a
# "not found" answer creates it; any other error (wrong PIN, locked token)
# stops here, so a transient failure never adds a second key with the id.
ensure_key() {
  if out=$(step kms key --kms "$KMS" "$1" 2>&1); then
    log "key $1 exists"
  elif printf '%s' "$out" | grep -q "not found"; then
    step kms create --kms "$KMS" --kty EC --crv P-256 "$1" >/dev/null
    log "key $1 created in the token"
  else
    log "cannot look up key $1: $out"
    exit 1
  fi
}
ensure_key "$ROOT_KEY"
ensure_key "$INTERMEDIATE_KEY"

if [ ! -s "$certs/root_ca.crt" ]; then
  step certificate create "$CA_NAME Root" "$certs/root_ca.crt.new" \
    --profile root-ca --kms "$KMS" --key "$ROOT_KEY" --not-after "$ROOT_VALIDITY" --force >/dev/null
  mv "$certs/root_ca.crt.new" "$certs/root_ca.crt"
  rm -f "$certs/intermediate_ca.crt"
  log "root certificate issued"
fi
if [ ! -s "$certs/intermediate_ca.crt" ]; then
  step certificate create "$CA_NAME Intermediate" "$certs/intermediate_ca.crt.new" \
    --profile intermediate-ca --kms "$KMS" --key "$INTERMEDIATE_KEY" \
    --ca "$certs/root_ca.crt" --ca-kms "$KMS" --ca-key "$ROOT_KEY" \
    --not-after "$INTERMEDIATE_VALIDITY" --force >/dev/null
  mv "$certs/intermediate_ca.crt.new" "$certs/intermediate_ca.crt"
  log "intermediate certificate issued"
fi
log "root fingerprint $(step certificate fingerprint "$certs/root_ca.crt")"

if [ -n "${ROOT_CONFIGMAP:-}" ]; then
  sa=/var/run/secrets/zeroray/serviceaccount
  ns=${ROOT_CONFIGMAP_NAMESPACE:-$(cat "$sa/namespace")}
  # JSON string of the PEM: escape backslashes and quotes, join lines with \n.
  pem=$(sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' "$certs/root_ca.crt" | awk '{printf "%s\\n", $0}')
  curl -fsS --cacert "$sa/ca.crt" -H "Authorization: Bearer $(cat "$sa/token")" \
    -X PATCH -H "Content-Type: application/merge-patch+json" \
    --data "{\"data\":{\"ca.crt\":\"$pem\"}}" \
    "https://kubernetes.default.svc/api/v1/namespaces/$ns/configmaps/$ROOT_CONFIGMAP" >/dev/null
  log "root certificate published to ConfigMap $ns/$ROOT_CONFIGMAP"
fi
