#!/usr/bin/env bash
# Signs the images listed by sbom.sh and attaches each platform's SBOM as a
# signed SPDX attestation (specification section 8.4, ADR-0048).
#
#   deploy/supply-chain/sign.sh <sbom-dir>
#
# Key pair signing with cosign; nothing is sent to a public transparency log
# or certificate authority (signing-config.json lists none), because the
# images and their names are private.
#
#   COSIGN_PRIVATE_KEY  the encrypted private key: a path to the key file or
#                       the PEM text itself (a GitHub Actions secret), never
#                       in the repository
#   COSIGN_PASSWORD     its password (a GitHub Actions secret)
#   COSIGN_FLAGS        extra cosign flags (word-split), for example
#                       --allow-http-registry for a local test registry
set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=tools.sh
source "$(dirname "${BASH_SOURCE[0]}")/tools.sh"

[[ $# -eq 1 ]] || { echo "usage: $0 <sbom-dir>" >&2; exit 2; }
dir=$1
[[ -s "$dir/images.txt" ]] || sc_die "$dir/images.txt missing: run sbom.sh first"
[[ -n "${COSIGN_PRIVATE_KEY:-}" ]] || sc_die "COSIGN_PRIVATE_KEY is not set"
[[ -n "${COSIGN_PASSWORD+x}" ]] || sc_die "COSIGN_PASSWORD is not set"
ensure_tools cosign
COSIGN_FLAGS=${COSIGN_FLAGS:-}

if [[ -f "$COSIGN_PRIVATE_KEY" ]]; then
  key=$COSIGN_PRIVATE_KEY
else
  key=env://COSIGN_PRIVATE_KEY
fi
config="$SUPPLY_CHAIN_DIR/signing-config.json"

declare -A signed=()
while read -r index platform pdigest file; do
  repo=${index%@*}
  if [[ -z "${signed[$index]:-}" ]]; then
    sc_log "sign $index (index and every platform image)"
    # shellcheck disable=SC2086 # COSIGN_FLAGS is word-split on purpose
    cosign sign $COSIGN_FLAGS --yes --recursive --key "$key" --signing-config "$config" "$index" >/dev/null
    signed[$index]=1
  fi
  sc_log "attest SBOM $file -> $repo@$pdigest ($platform)"
  # shellcheck disable=SC2086 # COSIGN_FLAGS is word-split on purpose
  cosign attest $COSIGN_FLAGS --yes --key "$key" --signing-config "$config" \
    --type spdxjson --predicate "$dir/$file" "$repo@$pdigest" >/dev/null
done < "$dir/images.txt"
sc_log "signed ${#signed[@]} images"
