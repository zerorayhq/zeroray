#!/usr/bin/env bash
# Verifies the keyless signatures and SBOM attestations of the release images,
# and the signatures of other release artifacts such as the Helm chart
# (ADR-0048, ADR-0079).
#
#   deploy/supply-chain/verify.sh <image-ref>... [-- <artifact-ref>...]
#
# Every <image-ref> must be a multi-platform index: its signature, the
# signature of every platform image in PLATFORMS and that image's SPDX SBOM
# attestation are checked. An <artifact-ref> after "--" (the chart) is checked
# for its signature only.
#
# The policy: a certificate from Sigstore's public Fulcio for the issuer
# https://token.actions.githubusercontent.com whose identity is ZeroRay's
# release workflow (the regular expression of sign_plan.py), and
# an entry in the public Rekor log, which cosign checks by default.
#
#   COSIGN_CERTIFICATE_IDENTITY  exact identity instead of the regular
#                                expression; the release job sets it to its
#                                own workflow ref
#   COSIGN_FLAGS                 extra cosign flags (word-split), as in sign.sh
set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=tools.sh
source "$(dirname "${BASH_SOURCE[0]}")/tools.sh"

images=()
artifacts=()
seen_sep=
for a in "$@"; do
  if [[ "$a" == -- && -z "$seen_sep" ]]; then seen_sep=1; continue; fi
  if [[ -n "$seen_sep" ]]; then artifacts+=("$a"); else images+=("$a"); fi
done
[[ ${#images[@]} -ge 1 || ${#artifacts[@]} -ge 1 ]] || { echo "usage: $0 <image-ref>... [-- <artifact-ref>...]" >&2; exit 2; }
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
    # shellcheck disable=SC2086 # COSIGN_FLAGS is word-split on purpose
    cosign verify-attestation $COSIGN_FLAGS "${policy[@]}" --type spdxjson "$repo@$pd" >/dev/null \
      || sc_die "$repo@$pd ($p): no valid SBOM attestation (cosign's error above)"
  done
  sc_log "verified $repo@$index"
done
for ref in "${artifacts[@]}"; do
  # shellcheck disable=SC2086 # COSIGN_FLAGS is word-split on purpose
  cosign verify $COSIGN_FLAGS "${policy[@]}" "$ref" >/dev/null \
    || sc_die "$ref: no valid signature (cosign's error above)"
  sc_log "verified $ref"
done
