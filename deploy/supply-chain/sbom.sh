#!/usr/bin/env bash
# SBOM per image and platform (specification section 8.4, ADR-0048).
#
#   deploy/supply-chain/sbom.sh <out-dir> <image-ref>...
#
# For every image reference (registry:tag or registry@digest) the script
# resolves the digest of the image index, writes one SPDX 2.3 JSON SBOM per
# platform in PLATFORMS to <out-dir>/<name>_<os>-<arch>.spdx.json, and records
# "<ref>@<index digest> <platform> <platform digest> <sbom file> sha256:<sbom hash>"
# lines in <out-dir>/images.txt for sign.sh, verify.sh and notices.py. The
# hash binds each SBOM's content, not only its file name, to the image digest
# once sign.sh has signed images.txt (ADR-0079). Registry credentials come
# from the Docker configuration (docker login).
#
# Syft reads the module list of every Go binary in an image but, by default,
# not the licences of those modules. The script turns on its Go licence search
# (ADR-0066): first the local module cache (go env GOMODCACHE, filled by the
# release build), then the Go module proxy (GOPROXY, default
# https://proxy.golang.org). This covers third-party Go binaries such as
# step-ca as well. notices.py fails on a Go module that still has no licence.
#
#   SYFT_GOLANG_SEARCH_REMOTE_LICENSES=false   offline run; notices.py then
#                                              reports the gaps
set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=tools.sh
source "$(dirname "${BASH_SOURCE[0]}")/tools.sh"

[[ $# -ge 2 ]] || { echo "usage: $0 <out-dir> <image-ref>..." >&2; exit 2; }
out=$1; shift
mkdir -p "$out"
ensure_tools syft crane
export SYFT_CHECK_FOR_APP_UPDATE=false
export SYFT_GOLANG_SEARCH_LOCAL_MOD_CACHE_LICENSES=${SYFT_GOLANG_SEARCH_LOCAL_MOD_CACHE_LICENSES:-true}
export SYFT_GOLANG_SEARCH_REMOTE_LICENSES=${SYFT_GOLANG_SEARCH_REMOTE_LICENSES:-true}
if [[ -z "${SYFT_GOLANG_LOCAL_MOD_CACHE_DIR:-}" ]]; then
  SYFT_GOLANG_LOCAL_MOD_CACHE_DIR=$(go env GOMODCACHE)
  export SYFT_GOLANG_LOCAL_MOD_CACHE_DIR
fi

: > "$out/images.txt"
for ref in "$@"; do
  repo=$(image_repo "$ref")
  index=$(crane digest "$ref") || sc_die "cannot resolve $ref"
  name=$(image_name "$ref")
  IFS=, read -r -a plats <<<"$PLATFORMS"
  for p in "${plats[@]}"; do
    pd=$(crane digest --platform "$p" "$repo@$index" 2>/dev/null) || { sc_log "$ref has no $p image, skipped"; continue; }
    file="${name}_${p//\//-}.spdx.json"
    sc_log "SBOM $repo@$pd ($p)"
    syft scan -q "registry:$repo@$pd" --platform "$p" -o "spdx-json=$out/$file" \
      || sc_die "Syft could not scan $repo@$pd ($p); see its output above"
    echo "$repo@$index $p $pd $file sha256:$(sha256sum "$out/$file" | cut -d' ' -f1)" >> "$out/images.txt"
  done
done
[[ -s "$out/images.txt" ]] || sc_die "no SBOM written"
sc_log "wrote $(wc -l < "$out/images.txt") SBOMs to $out"
