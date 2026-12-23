#!/usr/bin/env bash
# Downloads a ZeroRay installation bundle for this host from the GitHub
# releases, verifies its signature and runs its installer
# (deploy/single-node/README.md). For demos and evaluations, not production.
#
# Always name the release to install with VERSION:
#
#   curl -fsSL https://raw.githubusercontent.com/zerorayhq/zeroray/main/deploy/single-node/get.sh \
#     | sudo DOMAIN=zeroray.example.com VERSION=v0.1.0 bash
#
# Each release from v1.0.0 on also carries this script as the asset get.sh,
# listed in its signed SHA256SUMS, with GET_RELEASE set to that release
# (stamp-get.sh, issue #286). That copy installs its own release unless
# VERSION names another one.
#
# Before anything is unpacked or run (ADR-0079, issue #257):
#   1. The release assets SHA256SUMS and SHA256SUMS.sigstore.json are
#      downloaded, and cosign checks the Sigstore bundle: a certificate from
#      Sigstore's public Fulcio for the issuer
#      https://token.actions.githubusercontent.com whose identity is ZeroRay's
#      release workflow at the tag VERSION (for v0.1.0-rc.3, rc.4 and v0.1.0,
#      which were started from the Actions tab, also on main), and its entry
#      in the Rekor transparency log.
#   2. The bundle archive must have the sha256 that the verified SHA256SUMS
#      lists for it.
#   3. The installer of the unpacked bundle checks the signature, the archive
#      and the unpacked files once more.
# Any failure stops the script before the archive is unpacked.
#
# cosign: COSIGN if set; otherwise a cosign on PATH that reports exactly
# COSIGN_VERSION; otherwise the released cosign binary of COSIGN_VERSION,
# downloaded from github.com/sigstore/cosign into a temporary directory,
# checked against the sha256 pinned below, run from there and deleted at the
# end. Network access to Sigstore's public instance is needed
# (tuf-repo-cdn.sigstore.dev for the trusted root), unless COSIGN_TRUSTED_ROOT
# is given: the Sigstore bundle carries the Rekor entry and its inclusion
# proof, so cosign then needs no Sigstore service at all.
#
# Settings: every setting of install.sh (DOMAIN is required), plus
#   VERSION                 release tag to install, for example v0.1.0
#                           (default: the release this copy of get.sh was
#                           attached to, otherwise the latest release)
#   WORKDIR                 where the release files are downloaded and the
#                           bundle is unpacked (default: /opt/zeroray)
#   COSIGN                  path of the cosign binary to use
#   COSIGN_TRUSTED_ROOT     a copy of Sigstore's trusted root
#                           (trusted_root.json) for hosts that cannot reach
#                           tuf-repo-cdn.sigstore.dev
#   ZERORAY_SKIP_SIGNATURE  1: do not check the signature (for example a
#                           mirror without the Sigstore bundle). The bundle is
#                           then checked only against the unsigned SHA256SUMS,
#                           which proves nothing about its origin: verify the
#                           release by hand first (deploy/single-node/README.md,
#                           "Verify the bundle yourself").
set -euo pipefail

REPO=zerorayhq/zeroray
# The cosign release the supply-chain scripts pin (deploy/supply-chain/
# tools.sh) and the sha256 of its released linux binaries, taken from the
# release's cosign_checksums.txt and checked against a download of each
# binary. Change all three together, and in install.sh too.
COSIGN_VERSION=v3.1.6
COSIGN_SHA256_amd64=318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6
COSIGN_SHA256_arm64=bbb2ebc765f483cf9fac42da8763dddc2b55b350ee12ea0c44a520a6d6d52334
OIDC_ISSUER=https://token.actions.githubusercontent.com
# The release this copy of the script belongs to: empty in the repository,
# set by deploy/single-node/stamp-get.sh in the copy that the release workflow
# attaches to the release. Keep the line exactly "GET_RELEASE=".
GET_RELEASE=
CURL=(curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3)

log() { printf 'zeroray-get: %s\n' "$*" >&2; }
die() { log "FAIL: $*"; exit 1; }

# release_identity_regexp <tag>: the certificate identity of the release
# workflow at that tag (ADR-0079). Only v0.1.0-rc.3, rc.4 and v0.1.0, which
# were started from the Actions tab, also accept the run on main. The same
# expression as in install.sh and as "sign_plan.py policy --release <tag>".
release_identity_regexp() {
  local tag=v${1#v} ref
  ref="tags/${tag//./\\.}"
  # Signed from main before ADR-0079's amendment of 2026-12-23; the same list
  # as LEGACY_MAIN_RELEASES in deploy/supply-chain/sign_plan.py.
  case "$tag" in
    v0.1.0-rc.3 | v0.1.0-rc.4 | v0.1.0) ref="($ref|heads/main)" ;;
  esac
  printf '^https://github\\.com/zerorayhq/zeroray/\\.github/workflows/release\\.yml@refs/%s$' "$ref"
}

# legacy_sums_sha256 <version>: the sha256 of the SHA256SUMS that a release
# signed from main published (ADR-0079, amendment of 2026-12-23), else
# nothing. Release assets can be replaced, and the run on main is accepted
# for these releases, so their SHA256SUMS is pinned; the same values as
# LEGACY_MAIN_SUMS in deploy/supply-chain/sign_plan.py.
legacy_sums_sha256() {
  case "v${1#v}" in
    v0.1.0-rc.3) echo 16895730fbd06d8a23f67e0136aa702f22e379d5064bf2056efe08daf6b15d83 ;;
    v0.1.0-rc.4) echo af04bc3250e8b6f2abdf8f9e5dc369fadde48fa14b7cfce84d749dbf16f97316 ;;
    v0.1.0) echo e86670668abd9a6472ca5f01cb09b69eaa31d6651f9af95b5b9622ab6233cd43 ;;
  esac
}

skip_warning() {
  log "WARNING: ************************************************************************"
  log "WARNING: ZERORAY_SKIP_SIGNATURE=1: the signature of SHA256SUMS is NOT checked."
  log "WARNING: Nothing shows that this bundle comes from ZeroRay's release workflow."
  log "WARNING: Verify the release by hand first (deploy/supply-chain/verify.sh --sums;"
  log "WARNING: deploy/single-node/README.md, \"Verify the bundle yourself\")."
  log "WARNING: ************************************************************************"
}

# find_cosign <tmpdir>: prints the path of the cosign to use.
find_cosign() {
  local tmp=$1 c want out
  if [[ -n "${COSIGN:-}" ]]; then
    [[ -x "$COSIGN" && ! -d "$COSIGN" ]] || die "COSIGN=$COSIGN is not an executable file"
    echo "$COSIGN"
    return
  fi
  # Output captured first: grep -q may exit early, which pipefail would see.
  if c=$(command -v cosign 2>/dev/null) && out=$("$c" version 2>&1 </dev/null) \
    && grep -Eq "^GitVersion:[[:space:]]+${COSIGN_VERSION//./\\.}$" <<<"$out"; then
    echo "$c"
    return
  fi
  case "$arch" in
    amd64) want=$COSIGN_SHA256_amd64 ;;
    *) want=$COSIGN_SHA256_arm64 ;;
  esac
  log "downloading cosign $COSIGN_VERSION (linux/$arch) from github.com/sigstore/cosign"
  "${CURL[@]}" -o "$tmp/cosign" "https://github.com/sigstore/cosign/releases/download/$COSIGN_VERSION/cosign-linux-$arch" \
    || die "cannot download cosign $COSIGN_VERSION: install it yourself and set COSIGN"
  [[ "$(sha256sum "$tmp/cosign" | cut -d' ' -f1)" == "$want" ]] \
    || die "the downloaded cosign $COSIGN_VERSION does not have the pinned sha256 $want: not using it"
  chmod 0700 "$tmp/cosign"
  echo "$tmp/cosign"
}

# listed_sha256 <SHA256SUMS> <asset>: the sha256 listed for <asset>; fails
# unless it is listed exactly once.
listed_sha256() {
  local h
  h=$(awk -v n="$2" '(NF == 2 && ($2 == n || $2 == "*" n)) { print $1 }' "$1")
  [[ "$h" =~ ^[0-9a-f]{64}$ ]] || return 1
  echo "$h"
}

main() {
  local skip="" kind=signed cosign="" tmp name base want pin rc=0
  WORKDIR=${WORKDIR:-/opt/zeroray}
  : "${DOMAIN:?set DOMAIN to the base domain, for example DOMAIN=zeroray.example.com}"
  case "${ZERORAY_SKIP_SIGNATURE:-}" in
    "" | 0) ;;
    1) skip=1 kind=unsigned ;;
    *) die "ZERORAY_SKIP_SIGNATURE must be 1, 0 or empty, not \"$ZERORAY_SKIP_SIGNATURE\"" ;;
  esac
  [[ $(id -u) -eq 0 ]] || die "run as root (sudo)"

  case "$(uname -m)" in
    x86_64 | amd64) arch=amd64 ;;
    aarch64 | arm64) arch=arm64 ;;
    *) die "unsupported architecture $(uname -m)" ;;
  esac

  if [[ -z "${VERSION:-}" && -n "$GET_RELEASE" ]]; then
    VERSION=$GET_RELEASE
    log "installing $VERSION, the release this get.sh belongs to (set VERSION for another one)"
  fi
  if [[ -z "${VERSION:-}" ]]; then
    VERSION=$("${CURL[@]}" "https://api.github.com/repos/$REPO/releases/latest" |
      python3 -c 'import json,sys; print(json.load(sys.stdin)["tag_name"])') \
      || die "cannot find the latest release: set VERSION, for example VERSION=v0.1.0"
  fi
  # A SemVer tag (ci/scripts/release_meta.py); it goes into the identity.
  [[ "$VERSION" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] \
    || die "VERSION $VERSION is not a release tag such as v0.1.0"
  VERSION=v${VERSION#v}
  name="zeroray-${VERSION#v}-linux-$arch"
  base="https://github.com/$REPO/releases/download/$VERSION"

  tmp=$(mktemp -d)
  # shellcheck disable=SC2064 # expand now: tmp is local to main
  trap "rm -rf '$tmp'" EXIT
  mkdir -p "$WORKDIR"
  cd "$WORKDIR"
  # Files of an earlier run must not stand in for this release's.
  rm -f SHA256SUMS SHA256SUMS.sigstore.json "$name.tar.gz"

  log "downloading SHA256SUMS of $VERSION"
  "${CURL[@]}" -o SHA256SUMS "$base/SHA256SUMS" || die "cannot download SHA256SUMS of release $VERSION"
  if [[ -n "$skip" ]]; then
    skip_warning
  else
    "${CURL[@]}" -o SHA256SUMS.sigstore.json "$base/SHA256SUMS.sigstore.json" \
      || die "cannot download SHA256SUMS.sigstore.json of release $VERSION (releases before v0.1.0-rc.4 are not signed); nothing was unpacked or run"
    cosign=$(find_cosign "$tmp")
    local args=(verify-blob --certificate-identity-regexp "$(release_identity_regexp "$VERSION")"
      --certificate-oidc-issuer "$OIDC_ISSUER" --bundle SHA256SUMS.sigstore.json)
    [[ -z "${COSIGN_TRUSTED_ROOT:-}" ]] || args+=(--trusted-root "$COSIGN_TRUSTED_ROOT")
    log "checking the signature of SHA256SUMS (release workflow of $VERSION)"
    "$cosign" "${args[@]}" SHA256SUMS >&2 \
      || die "SHA256SUMS of $VERSION has no valid signature of ZeroRay's release workflow (cosign's error above); nothing was unpacked or run. Without access to tuf-repo-cdn.sigstore.dev, set COSIGN_TRUSTED_ROOT (deploy/single-node/README.md)"
    pin=$(legacy_sums_sha256 "$VERSION")
    [[ -z "$pin" || "$(sha256sum SHA256SUMS | cut -d' ' -f1)" == "$pin" ]] \
      || die "SHA256SUMS of $VERSION is not the one this release published (pinned sha256 $pin); nothing was unpacked or run"
  fi
  want=$(listed_sha256 SHA256SUMS "$name.tar.gz") \
    || die "the $kind SHA256SUMS of $VERSION does not list $name.tar.gz exactly once"

  log "downloading $name.tar.gz"
  "${CURL[@]}" -o "$name.tar.gz" "$base/$name.tar.gz" || die "cannot download $name.tar.gz"
  [[ "$(sha256sum "$name.tar.gz" | cut -d' ' -f1)" == "$want" ]] \
    || die "$name.tar.gz does not match the sha256 in the $kind SHA256SUMS; nothing was unpacked or run"
  log "$name.tar.gz matches the $kind SHA256SUMS"
  [[ -z "$skip" ]] || skip_warning

  # A directory of an earlier run (perhaps with ZERORAY_SKIP_SIGNATURE=1)
  # must not leave files the verified archive does not have.
  rm -rf -- "$name"
  tar -xzf "$name.tar.gz"
  cd "$name"
  # The installer checks again, with the same cosign (install.sh).
  COSIGN=$cosign ./install.sh || rc=$?
  exit "$rc"
}

# Everything runs from main, so a download cut short runs nothing; sourced
# (tests), the script only defines its functions.
if [[ -z "${BASH_SOURCE[0]:-}" || "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
