#!/usr/bin/env bash
# Licence texts for a ZeroRay image (issue #40, ADR-0048 "Update for licence
# texts in the images"). Run in the build stage of an image Dockerfile, in the
# module root, after `go build`:
#
#   deploy/supply-chain/image-licences.sh <out-dir> <binary>
#
# Writes to <out-dir> (copied to /licenses in the image):
#
#   LICENSE                     ZeroRay's own licence (AGPL-3.0)
#   go/stdlib/LICENSE           the Go standard library and runtime linked into the binary
#   go/<module>@<version>/...   the LICENSE, LICENCE, COPYING, NOTICE and PATENTS files of
#                               every module listed in the binary's build information
#   README.md                   what is where, and where the full package list is
#
# The module list comes from `go version -m <binary>`, so it is exactly what
# was linked; each module's files come from the module cache (`go list -m`).
# A module without any licence file fails the build: the image would ship code
# without its licence text. Licence data of the base image's operating system
# packages stays in that base image (/usr/share/doc/*/copyright) and in the
# SBOM of the release.
set -euo pipefail

[[ $# -eq 2 ]] || { echo "usage: $0 <out-dir> <binary>" >&2; exit 2; }
out=$1
bin=$2

mkdir -p "$out/go/stdlib"
cp LICENSE "$out/LICENSE"
cp "$(go env GOROOT)/LICENSE" "$out/go/stdlib/LICENSE"

# "dep <path> <version> <sum>", optionally followed by "=> <path> <version> <sum>"
# for a replaced module; the replacement is what was linked.
mods=$(go version -m "$bin" | awk '
  $1 == "dep" { m = $2 "@" $3; mods[++n] = m; next }
  $1 == "=>" && n > 0 { if (NF >= 3) mods[n] = $2 "@" $3; else mods[n] = "" }
  END { for (i = 1; i <= n; i++) if (mods[i] != "") print mods[i] }')

missing=()
index=()
for mod in $mods; do
  dir=$(go list -m -f '{{.Dir}}' "$mod")
  [[ -n "$dir" && -d "$dir" ]] || { echo "image-licences: $mod is not in the module cache" >&2; exit 1; }
  dest="$out/go/$mod"
  found=0
  for f in "$dir"/*; do
    name=$(basename "$f")
    [[ -f "$f" ]] || continue
    case "${name^^}" in
      LICENSE*|LICENCE*|COPYING*|NOTICE*|PATENTS*|UNLICENSE*)
        mkdir -p "$dest"
        cp "$f" "$dest/$name"
        chmod 0644 "$dest/$name"
        found=1
        ;;
    esac
  done
  if [[ $found -eq 0 ]]; then missing+=("$mod"); fi
  index+=("- \`$mod\`")
done

if [[ ${#missing[@]} -gt 0 ]]; then
  printf 'image-licences: no licence file in the module root of %s\n' "${missing[@]}" >&2
  exit 1
fi

{
  echo "# Licences of $(basename "$bin")"
  echo
  echo "\`LICENSE\` is ZeroRay's licence (GNU Affero General Public License v3.0). The source of this"
  echo "image is published at https://github.com/zerorayhq/zeroray under the tag of its version."
  echo
  echo "The binary links the Go standard library (\`go/stdlib/LICENSE\`) and the Go modules below, each"
  echo "with its licence files in \`go/<module>@<version>/\`. All are used unmodified."
  echo
  printf '%s\n' "${index[@]}"
  echo
  echo "The packages of the base image's operating system carry their copyright files in"
  echo "\`/usr/share/doc\`. Every package of the image, with version and licence, is listed in the SPDX"
  echo "SBOM attached to the image in the registry and in \`THIRD_PARTY_NOTICES.md\` of the release, which"
  echo "also carries the written offer for the corresponding source of GPL and LGPL components (ADR-0048)."
} > "$out/README.md"
