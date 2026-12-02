#!/usr/bin/env bash
# Verifies the signatures and SBOM attestations of images against the
# project's public key (ADR-0048).
#
#   deploy/supply-chain/verify.sh <image-ref>...
#
#   COSIGN_PUBLIC_KEY  public key file (default deploy/supply-chain/cosign.pub)
#   COSIGN_FLAGS       extra cosign flags (word-split), as in sign.sh
#
# Signatures carry no transparency log entry by design, so the check is
# against the key only (--insecure-ignore-tlog).
set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=tools.sh
source "$(dirname "${BASH_SOURCE[0]}")/tools.sh"

[[ $# -ge 1 ]] || { echo "usage: $0 <image-ref>..." >&2; exit 2; }
pub=${COSIGN_PUBLIC_KEY:-$SUPPLY_CHAIN_DIR/cosign.pub}
[[ -f "$pub" ]] || sc_die "public key $pub missing (see ADR-0048: it is added when the signing key pair is created)"
ensure_tools cosign crane
COSIGN_FLAGS=${COSIGN_FLAGS:-}

for ref in "$@"; do
  repo=$(image_repo "$ref")
  index=$(crane digest "$ref") || sc_die "cannot resolve $ref"
  # cosign's own error (stderr) stays visible.
  # shellcheck disable=SC2086 # COSIGN_FLAGS is word-split on purpose
  cosign verify $COSIGN_FLAGS --key "$pub" --insecure-ignore-tlog=true "$repo@$index" >/dev/null \
    || sc_die "$repo@$index: no valid signature (cosign's error above)"
  IFS=, read -r -a plats <<<"$PLATFORMS"
  for p in "${plats[@]}"; do
    # Every image is published for every platform in PLATFORMS (M3 gate).
    pd=$(crane digest --platform "$p" "$repo@$index") \
      || sc_die "$repo@$index has no $p image (PLATFORMS=$PLATFORMS)"
    # shellcheck disable=SC2086 # COSIGN_FLAGS is word-split on purpose
    cosign verify-attestation $COSIGN_FLAGS --key "$pub" --insecure-ignore-tlog=true --type spdxjson "$repo@$pd" >/dev/null \
      || sc_die "$repo@$pd ($p): no valid SBOM attestation (cosign's error above)"
  done
  sc_log "verified $repo@$index"
done
