#!/usr/bin/env bash
# Keyless signatures of the release images and the Helm chart, and the SBOM
# of every platform image as a signed SPDX attestation (specification section
# 8.4, ADR-0048, ADR-0079).
#
#   deploy/supply-chain/sign.sh <sbom-dir> [<artifact-ref>...]
#
# Signs every image index listed in <sbom-dir>/images.txt (sbom.sh) and,
# recursively, every platform image in it, attests each platform's SBOM
# (cosign attest --type spdxjson), and signs every <artifact-ref>, an OCI
# artifact such as the Helm chart given by digest (<repo>@sha256:...).
#
# Keyless signing with Sigstore's public instance: cosign takes the workflow's
# OpenID Connect token (GitHub Actions, permission id-token: write), Fulcio
# issues a short-lived certificate for the workflow identity, and every
# signature is recorded in the public Rekor transparency log. There is no key
# and no secret. Outside GitHub Actions, SIGSTORE_ID_TOKEN may carry a token.
#
#   COSIGN_FLAGS   extra cosign flags (word-split), for example
#                  --allow-http-registry for a local test registry
set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=tools.sh
source "$(dirname "${BASH_SOURCE[0]}")/tools.sh"

[[ $# -ge 1 ]] || { echo "usage: $0 <sbom-dir> [<artifact-ref>...]" >&2; exit 2; }
dir=$1; shift
[[ -s "$dir/images.txt" ]] || sc_die "$dir/images.txt missing: run sbom.sh first"
for ref in "$@"; do
  [[ "$ref" =~ @sha256:[0-9a-f]{64}$ ]] || sc_die "$ref: sign artifacts by digest (<repo>@sha256:...), not by tag"
done
if [[ -z "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" || -z "${ACTIONS_ID_TOKEN_REQUEST_TOKEN:-}" ]] \
  && [[ -z "${SIGSTORE_ID_TOKEN:-}" ]]; then
  sc_die "no OpenID Connect token for keyless signing: the GitHub Actions job needs" \
    "'permissions: id-token: write' (or set SIGSTORE_ID_TOKEN)"
fi
ensure_tools cosign
COSIGN_FLAGS=${COSIGN_FLAGS:-}

declare -A signed=()
while read -r index platform pdigest file; do
  repo=${index%@*}
  if [[ -z "${signed[$index]:-}" ]]; then
    sc_log "sign $index (index and every platform image)"
    # shellcheck disable=SC2086 # COSIGN_FLAGS is word-split on purpose
    cosign sign $COSIGN_FLAGS --yes --recursive "$index" >/dev/null \
      || sc_die "cannot sign $index (cosign's error above)"
    signed[$index]=1
  fi
  sc_log "attest SBOM $file -> $repo@$pdigest ($platform)"
  # shellcheck disable=SC2086 # COSIGN_FLAGS is word-split on purpose
  cosign attest $COSIGN_FLAGS --yes --type spdxjson --predicate "$dir/$file" "$repo@$pdigest" >/dev/null \
    || sc_die "cannot attest the SBOM of $repo@$pdigest (cosign's error above)"
done < "$dir/images.txt"
for ref in "$@"; do
  sc_log "sign $ref"
  # shellcheck disable=SC2086 # COSIGN_FLAGS is word-split on purpose
  cosign sign $COSIGN_FLAGS --yes "$ref" >/dev/null || sc_die "cannot sign $ref (cosign's error above)"
done
sc_log "signed ${#signed[@]} images and $# other artifacts"
