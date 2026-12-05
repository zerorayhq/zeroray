#!/usr/bin/env bash
# Verifies the keyless signatures of the release images, their SBOMs and other
# release artifacts such as the Helm chart (ADR-0048, ADR-0079).
#
#   deploy/supply-chain/verify.sh [--sboms <dir>] <image-ref>... [-- <artifact-ref>...]
#
# Every <image-ref> must be a multi-platform index: the signature of the index
# and of every platform image in PLATFORMS is checked. An <artifact-ref> after
# "--" (the chart) is checked for its signature.
#
# With --sboms <dir> (sign.sh's directory, or supply-chain.tar.gz unpacked):
# the Sigstore bundle of images.txt is checked (cosign verify-blob), every SBOM
# file it lists must have the sha256 recorded there and a valid bundle of its
# own, and every platform image of each <image-ref> must be listed in
# images.txt under that index digest, so each SBOM's content is bound to the
# image digest it describes.
#
# The policy: a certificate from Sigstore's public Fulcio for the issuer
# https://token.actions.githubusercontent.com whose identity is ZeroRay's
# release workflow (the regular expression of sign_plan.py), and
# an entry in the public Rekor log, which cosign checks by default.
#
#   COSIGN_CERTIFICATE_IDENTITY  exact identity instead of the regular
#                                expression; the release job sets it to its
#                                own workflow ref
#   COSIGN_FLAGS                 extra cosign flags for the image and artifact
#                                checks (word-split), as in sign.sh
set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=tools.sh
source "$(dirname "${BASH_SOURCE[0]}")/tools.sh"

usage() { echo "usage: $0 [--sboms <dir>] <image-ref>... [-- <artifact-ref>...]" >&2; exit 2; }
sboms=
if [[ "${1:-}" == --sboms ]]; then
  [[ $# -ge 2 ]] || usage
  sboms=$2; shift 2
fi
images=()
artifacts=()
seen_sep=
for a in "$@"; do
  if [[ "$a" == -- && -z "$seen_sep" ]]; then seen_sep=1; continue; fi
  if [[ -n "$seen_sep" ]]; then artifacts+=("$a"); else images+=("$a"); fi
done
[[ ${#images[@]} -ge 1 || ${#artifacts[@]} -ge 1 ]] || usage
IDENTITY_REGEXP=$(python3 "$SUPPLY_CHAIN_DIR/sign_plan.py" policy --field identity-regexp)
OIDC_ISSUER=$(python3 "$SUPPLY_CHAIN_DIR/sign_plan.py" policy --field oidc-issuer)
if [[ -n "${COSIGN_CERTIFICATE_IDENTITY:-}" ]]; then
  identity=(--certificate-identity "$COSIGN_CERTIFICATE_IDENTITY")
else
  identity=(--certificate-identity-regexp "$IDENTITY_REGEXP")
fi
policy=("${identity[@]}" --certificate-oidc-issuer "$OIDC_ISSUER")
ensure_tools cosign crane
COSIGN_FLAGS=${COSIGN_FLAGS:-}

# verify_blob <file>: its Sigstore bundle <file>.sigstore.json under the policy.
verify_blob() {
  [[ -f "$1" && -f "$1.sigstore.json" ]] || sc_die "$1 or its bundle $1.sigstore.json is missing"
  cosign verify-blob "${policy[@]}" --bundle "$1.sigstore.json" "$1" >/dev/null \
    || sc_die "$1: no valid signature (cosign's error above)"
}

if [[ -n "$sboms" ]]; then
  verify_blob "$sboms/images.txt"
  while read -r _ _ _ file hash <&3; do
    [[ -n "$file" ]] || continue
    [[ -f "$sboms/$file" ]] || sc_die "$sboms/$file or its bundle $sboms/$file.sigstore.json is missing"
    [[ "$hash" == "sha256:$(sha256sum "$sboms/$file" | cut -d' ' -f1)" ]] \
      || sc_die "$sboms/$file: its content does not match the sha256 in the signed images.txt (${hash:-none})"
    verify_blob "$sboms/$file"
  done 3< "$sboms/images.txt"
  sc_log "verified images.txt and $(grep -c . "$sboms/images.txt") SBOMs in $sboms"
fi

for ref in "${images[@]}"; do
  repo=$(image_repo "$ref")
  index=$(crane digest "$ref") || sc_die "cannot resolve $ref"
  # cosign's own error (stderr) stays visible.
  # shellcheck disable=SC2086 # COSIGN_FLAGS is word-split on purpose
  cosign verify $COSIGN_FLAGS "${policy[@]}" "$repo@$index" >/dev/null \
    || sc_die "$repo@$index: no valid signature (cosign's error above)"
  IFS=, read -r -a plats <<<"$PLATFORMS"
  for p in "${plats[@]}"; do
    # Every image is published for every platform in PLATFORMS (M3 gate).
    pd=$(crane digest --platform "$p" "$repo@$index") \
      || sc_die "$repo@$index has no $p image (PLATFORMS=$PLATFORMS)"
    # shellcheck disable=SC2086 # COSIGN_FLAGS is word-split on purpose
    cosign verify $COSIGN_FLAGS "${policy[@]}" "$repo@$pd" >/dev/null \
      || sc_die "$repo@$pd ($p): no valid signature (cosign's error above)"
    if [[ -n "$sboms" ]]; then
      awk -v want="$repo@$index $p $pd" 'NF == 5 && ($1 " " $2 " " $3) == want { found = 1 } END { exit !found }' \
        "$sboms/images.txt" || sc_die "$repo@$pd ($p): no signed SBOM in $sboms/images.txt"
    fi
  done
  sc_log "verified $repo@$index"
done
for ref in "${artifacts[@]}"; do
  # shellcheck disable=SC2086 # COSIGN_FLAGS is word-split on purpose
  cosign verify $COSIGN_FLAGS "${policy[@]}" "$ref" >/dev/null \
    || sc_die "$ref: no valid signature (cosign's error above)"
  sc_log "verified $ref"
done
