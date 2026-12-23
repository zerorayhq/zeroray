#!/usr/bin/env bash
# Verifies the keyless signatures of the release images, their SBOMs and other
# release artifacts such as the Helm chart (ADR-0048, ADR-0079).
#
#   deploy/supply-chain/verify.sh [--release <tag>] [--sboms <dir>] [--sums <SHA256SUMS>] [<image-ref>...] [-- <artifact-ref>...]
#
# Every <image-ref> must be a multi-platform index: the signature of the index
# and of every platform image in PLATFORMS is checked. An <artifact-ref> after
# "--" (the charts zeroray and zeroray-operator, each <repo>@sha256:...) is
# checked for its signature.
#
# With --sums <file> (the release asset SHA256SUMS, with SHA256SUMS.sigstore.json
# next to it): the Sigstore bundle of the file is checked (cosign verify-blob),
# every line must be "<sha256>  <asset name>", and every listed asset that is
# present in the same directory must have that sha256. Assets that were not
# downloaded are skipped and counted; at least one listed asset must be
# present. Only cosign is needed for this check;
# crane is installed only when an <image-ref> is given.
#
# With --bundle <dir> (an unpacked single-node bundle, zeroray-<version>-linux-
# <arch>/; needs --sboms and the <image-ref> of every ZeroRay image): the
# bundle's files must match its SHA256SUMS, and every ZeroRay image archive in
# it (controlplane, dataplane, ray, acme-ca) must be the platform image of an
# index digest verified in this run: its manifest digest in images/images.txt
# must be listed under that index in the signed images.txt, the platform
# manifest in the registry must name the config digest recorded for it, and the
# archive must carry that config (the digest the installer checks after the
# import). The third-party images in the bundle are pinned by digest in the
# chart and are not signed by ZeroRay; they are listed, not verified.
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
# release workflow at a release tag (the regular expression of sign_plan.py),
# and an entry in the public Rekor log, which cosign checks by default.
#
# With --release <tag> only that release's tag identity is accepted. The
# releases signed from main before ADR-0079's amendment of 2026-12-23
# (sign_plan.py LEGACY_MAIN_RELEASES: v0.1.0-rc.3, v0.1.0-rc.4, v0.1.0)
# verify only this way: for them the identity of the run on main is accepted
# as well.
#
#   COSIGN_CERTIFICATE_IDENTITY  exact identity instead of the regular
#                                expression; the release job sets it to its
#                                own workflow ref
#   COSIGN_FLAGS                 extra cosign flags for the image and artifact
#                                checks (word-split), as in sign.sh
set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=tools.sh
source "$(dirname "${BASH_SOURCE[0]}")/tools.sh"

usage() {
  echo "usage: $0 [--release <tag>] [--sboms <dir>] [--sums <SHA256SUMS>] [--bundle <dir>] [<image-ref>...] [-- <artifact-ref>...]" >&2
  exit 2
}
sboms=
sums=
bundle=
release=
while [[ "${1:-}" == --sboms || "${1:-}" == --sums || "${1:-}" == --bundle || "${1:-}" == --release ]]; do
  [[ $# -ge 2 ]] || usage
  case "$1" in
    --sboms) sboms=$2 ;;
    --sums) sums=$2 ;;
    --release) release=$2 ;;
    *) bundle=$2 ;;
  esac
  shift 2
done
images=()
artifacts=()
seen_sep=
for a in "$@"; do
  if [[ "$a" == -- && -z "$seen_sep" ]]; then seen_sep=1; continue; fi
  if [[ -n "$seen_sep" ]]; then artifacts+=("$a"); else images+=("$a"); fi
done
[[ ${#images[@]} -ge 1 || ${#artifacts[@]} -ge 1 || -n "$sums" || -n "$bundle" ]] || usage
if [[ -n "$bundle" ]]; then
  [[ -n "$sboms" && ${#images[@]} -ge 1 ]] \
    || sc_die "--bundle needs --sboms and the index digest of every ZeroRay image (controlplane, dataplane, ray, acme-ca)"
  [[ -s "$bundle/images/images.txt" && -s "$bundle/SHA256SUMS" ]] \
    || sc_die "$bundle is not an unpacked single-node bundle (images/images.txt or SHA256SUMS missing)"
fi
IDENTITY_REGEXP=$(python3 "$SUPPLY_CHAIN_DIR/sign_plan.py" policy --field identity-regexp ${release:+--release "$release"}) \
  || sc_die "--release $release is not a release tag"
OIDC_ISSUER=$(python3 "$SUPPLY_CHAIN_DIR/sign_plan.py" policy --field oidc-issuer)
if [[ -n "${COSIGN_CERTIFICATE_IDENTITY:-}" ]]; then
  identity=(--certificate-identity "$COSIGN_CERTIFICATE_IDENTITY")
else
  identity=(--certificate-identity-regexp "$IDENTITY_REGEXP")
fi
policy=("${identity[@]}" --certificate-oidc-issuer "$OIDC_ISSUER")
if [[ ${#images[@]} -ge 1 ]]; then ensure_tools cosign crane; else ensure_tools cosign; fi
COSIGN_FLAGS=${COSIGN_FLAGS:-}

# verify_blob <file>: its Sigstore bundle <file>.sigstore.json under the policy.
verify_blob() {
  [[ -f "$1" && -f "$1.sigstore.json" ]] || sc_die "$1 or its bundle $1.sigstore.json is missing"
  cosign verify-blob "${policy[@]}" --bundle "$1.sigstore.json" "$1" >/dev/null \
    || sc_die "$1: no valid signature (cosign's error above)"
}

if [[ -n "$sums" ]]; then
  verify_blob "$sums"
  # A release signed from main must present the SHA256SUMS it published
  # (sign_plan.py LEGACY_MAIN_SUMS).
  if [[ -n "$release" ]]; then
    pin=$(python3 "$SUPPLY_CHAIN_DIR/sign_plan.py" policy --field legacy-sums-sha256 --release "$release") \
      || sc_die "--release $release is not a release tag"
    [[ -z "$pin" || "$(sha256sum "$sums" | cut -d' ' -f1)" == "$pin" ]] \
      || sc_die "$sums is not the SHA256SUMS that $release published (pinned sha256 $pin)"
  fi
  sums_dir=$(dirname "$sums") sums_name=$(basename "$sums")
  declare -A listed=()
  total=0 checked=0
  while IFS= read -r l <&3 || [[ -n "$l" ]]; do
    # sha256sum's format: hash, two spaces (or space and "*"), the file name.
    [[ "$l" =~ ^([0-9a-f]{64})\ [\ *]([^/[:space:]]+)$ ]] \
      || sc_die "$sums: malformed line '$l' (expected '<sha256>  <asset name>')"
    hash=${BASH_REMATCH[1]} name=${BASH_REMATCH[2]}
    [[ "$name" != . && "$name" != .. ]] || sc_die "$sums: malformed line '$l'"
    [[ -z "${listed[$name]:-}" ]] || sc_die "$sums lists $name twice"
    listed[$name]=1
    total=$((total + 1))
    [[ -f "$sums_dir/$name" ]] || continue
    [[ "$(sha256sum "$sums_dir/$name" | cut -d' ' -f1)" == "$hash" ]] \
      || sc_die "$sums_dir/$name: its content does not match the sha256 in the signed $sums_name"
    checked=$((checked + 1))
  done 3< "$sums"
  [[ $total -ge 1 ]] || sc_die "$sums lists no file"
  [[ $checked -ge 1 ]] \
    || sc_die "the signature of $sums is valid, but none of its $total assets is in $sums_dir: put the downloaded assets next to it"
  sc_log "verified $sums_name ($total assets); $checked present in $sums_dir match, $((total - checked)) not downloaded"
fi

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

declare -A verified=()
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
  verified[$repo]=$index
  sc_log "verified $repo@$index"
done
for ref in "${artifacts[@]}"; do
  # shellcheck disable=SC2086 # COSIGN_FLAGS is word-split on purpose
  cosign verify $COSIGN_FLAGS "${policy[@]}" "$ref" >/dev/null \
    || sc_die "$ref: no valid signature (cosign's error above)"
  sc_log "verified $ref"
done

if [[ -n "$bundle" ]]; then
  ( cd "$bundle" && sha256sum -c --quiet --strict SHA256SUMS ) \
    || sc_die "$bundle: files do not match the bundle's SHA256SUMS (unpack a fresh copy)"
  declare -A seen=()
  while read -r file ref manifest config <&3; do
    [[ -n "$file" && "$file" != \#* ]] || continue
    case "$file" in
      controlplane | dataplane | ray | acme-ca) ;;
      *) sc_log "bundle: $file ($ref, $manifest) is a third-party image pinned by the chart, not signed by ZeroRay"; continue ;;
    esac
    repo=$(image_repo "$ref")
    index=${verified[$repo]:-}
    [[ -n "$index" ]] || sc_die "bundle: $file is $ref, but no index digest of $repo was verified in this run"
    awk -v want="$repo@$index" -v pd="$manifest" 'NF == 5 && $1 == want && $3 == pd { found = 1 } END { exit !found }' \
      "$sboms/images.txt" \
      || sc_die "bundle: $file ($manifest) is not a platform image of the verified $repo@$index (signed images.txt)"
    want=$(crane manifest "$repo@$manifest" | python3 -c 'import json, sys; print(json.load(sys.stdin)["config"]["digest"])') \
      || sc_die "cannot read the manifest of $repo@$manifest"
    [[ "$want" == "$config" ]] || sc_die "bundle: $file records config $config, but $repo@$manifest has config $want"
    # The archive's manifest.json names its config file; its content must
    # hash to the recorded config digest (the file name alone proves nothing).
    cfgpath=$(tar -xOf "$bundle/images/$file.tar" manifest.json | python3 -c '
import json, sys
print(json.load(sys.stdin)[0]["Config"])') || sc_die "cannot read manifest.json of $bundle/images/$file.tar"
    [[ -n "$cfgpath" ]] || sc_die "bundle: images/$file.tar names no config file"
    packed=$(tar -xOf "$bundle/images/$file.tar" "$cfgpath" | sha256sum | cut -d' ' -f1) \
      || sc_die "bundle: images/$file.tar has no config file $cfgpath"
    [[ "sha256:$packed" == "$config" ]] \
      || sc_die "bundle: images/$file.tar carries a config with sha256:$packed, not $config"
    seen[$file]=1
    sc_log "bundle: $file is $repo@$manifest of the verified index $index"
  done 3< "$bundle/images/images.txt"
  for c in controlplane dataplane ray acme-ca; do
    [[ -n "${seen[$c]:-}" ]] || sc_die "bundle: no $c image in $bundle/images/images.txt"
  done
  sc_log "verified the ZeroRay images in $bundle against the verified index digests"
fi
