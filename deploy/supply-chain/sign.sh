#!/usr/bin/env bash
# Keyless signatures of the release images, their SBOMs and the Helm chart
# (specification section 8.4, ADR-0048, ADR-0079).
#
#   deploy/supply-chain/sign.sh <sbom-dir> [<artifact-ref>...]
#   deploy/supply-chain/sign.sh --blob <file>...
#
# With --blob, signs only the given files as blobs, each with a Sigstore
# bundle <file>.sigstore.json, under the same identity: the release signs its
# SHA256SUMS this way, the checksums of every release asset (verify.sh --sums).
#
# Signs every image index listed in <sbom-dir>/images.txt (sbom.sh) and,
# recursively, every platform image in it; signs every <artifact-ref>, an OCI
# artifact such as the Helm chart given by digest (<repo>@sha256:...); and
# signs every SBOM file and images.txt itself as blobs, writing a Sigstore
# bundle next to each (<file>.sigstore.json). images.txt binds each SBOM file
# to its platform image digest. A blob signature puts only the file's hash in
# the transparency log, so SBOMs of any size can be signed (an attestation
# would upload the whole SBOM to Rekor, whose request size is limited).
#
# Keyless signing with Sigstore's public instance: cosign takes the workflow's
# OpenID Connect token (GitHub Actions, permission id-token: write), Fulcio
# issues a short-lived certificate for the workflow identity, and every
# signature is recorded in the public Rekor transparency log. There is no key
# and no secret. Outside GitHub Actions, SIGSTORE_ID_TOKEN may carry a token.
#
#   COSIGN_FLAGS   extra cosign flags for the image signatures (word-split),
#                  for example --allow-http-registry for a local test registry
set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=tools.sh
source "$(dirname "${BASH_SOURCE[0]}")/tools.sh"

usage() { echo "usage: $0 <sbom-dir> [<artifact-ref>...] | $0 --blob <file>..." >&2; exit 2; }
[[ $# -ge 1 ]] || usage
blobs_only=
if [[ "$1" == --blob ]]; then
  shift
  [[ $# -ge 1 ]] || usage
  blobs_only=1
  for f in "$@"; do
    [[ -f "$f" && -s "$f" ]] || sc_die "$f: no such file, or empty"
  done
else
  dir=$1; shift
  [[ -s "$dir/images.txt" ]] || sc_die "$dir/images.txt missing: run sbom.sh first"
  for ref in "$@"; do
    [[ "$ref" =~ @sha256:[0-9a-f]{64}$ ]] || sc_die "$ref: sign artifacts by digest (<repo>@sha256:...), not by tag"
  done
fi
if [[ -z "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" || -z "${ACTIONS_ID_TOKEN_REQUEST_TOKEN:-}" ]] \
  && [[ -z "${SIGSTORE_ID_TOKEN:-}" ]]; then
  sc_die "no OpenID Connect token for keyless signing: the GitHub Actions job needs" \
    "'permissions: id-token: write' (or set SIGSTORE_ID_TOKEN)"
fi
ensure_tools cosign
COSIGN_FLAGS=${COSIGN_FLAGS:-}

# sign_blob <file> <what>: keyless blob signature, bundle in <file>.sigstore.json.
sign_blob() {
  sc_log "sign $2: $(basename "$1") ($(wc -c < "$1") bytes)"
  # No COSIGN_FLAGS: they are registry flags, and a blob needs no registry.
  cosign sign-blob --yes --bundle "$1.sigstore.json" "$1" >/dev/null \
    || sc_die "cannot sign $1 (cosign's error above)"
}

if [[ -n "$blobs_only" ]]; then
  for f in "$@"; do sign_blob "$f" "blob"; done
  sc_log "signed $# blobs"
  exit 0
fi

# Before anything is signed: every SBOM must still be the one sbom.sh hashed
# into images.txt, which is signed below and binds each SBOM's content to its
# image digest.
while read -r index platform pdigest file hash; do
  [[ -f "$dir/$file" ]] || sc_die "SBOM $dir/$file of ${index%@*}@$pdigest ($platform) is missing"
  [[ "$hash" == "sha256:$(sha256sum "$dir/$file" | cut -d' ' -f1)" ]] \
    || sc_die "SBOM $dir/$file does not match its hash in images.txt (${hash:-none}); re-run sbom.sh"
done < "$dir/images.txt"

declare -A signed=()
# images.txt is read on descriptor 3, so no cosign call can consume it.
while read -r index platform pdigest file _ <&3; do
  repo=${index%@*}
  if [[ -z "${signed[$index]:-}" ]]; then
    sc_log "sign $index (index and every platform image)"
    # shellcheck disable=SC2086 # COSIGN_FLAGS is word-split on purpose
    cosign sign $COSIGN_FLAGS --yes --recursive "$index" >/dev/null \
      || sc_die "cannot sign $index (cosign's error above)"
    signed[$index]=1
  fi
  sign_blob "$dir/$file" "SBOM of $repo@$pdigest ($platform)"
done 3< "$dir/images.txt"
sign_blob "$dir/images.txt" "the list of images and their SBOMs"
for ref in "$@"; do
  sc_log "sign $ref"
  # shellcheck disable=SC2086 # COSIGN_FLAGS is word-split on purpose
  cosign sign $COSIGN_FLAGS --yes "$ref" >/dev/null || sc_die "cannot sign $ref (cosign's error above)"
done
sc_log "signed ${#signed[@]} images, their SBOMs and $# other artifacts"
