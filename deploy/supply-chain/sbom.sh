#!/usr/bin/env bash
# SBOM per image and platform (specification section 8.4, ADR-0048).
#
#   deploy/supply-chain/sbom.sh <out-dir> <image-ref>...
#
# For every image reference (registry:tag or registry@digest) the script
# resolves the digest of the image index, writes one SPDX 2.3 JSON SBOM per
# platform in PLATFORMS to <out-dir>/<name>_<os>-<arch>.spdx.json, and records
# "<ref>@<index digest> <platform> <platform digest> <sbom file>" lines in
# <out-dir>/images.txt for sign.sh and notices.py. Registry credentials come
# from the Docker configuration (docker login).
set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=tools.sh
source "$(dirname "${BASH_SOURCE[0]}")/tools.sh"

[[ $# -ge 2 ]] || { echo "usage: $0 <out-dir> <image-ref>..." >&2; exit 2; }
out=$1; shift
mkdir -p "$out"
ensure_tools syft crane
export SYFT_CHECK_FOR_APP_UPDATE=false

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
    echo "$repo@$index $p $pd $file" >> "$out/images.txt"
  done
done
[[ -s "$out/images.txt" ]] || sc_die "no SBOM written"
sc_log "wrote $(wc -l < "$out/images.txt") SBOMs to $out"
