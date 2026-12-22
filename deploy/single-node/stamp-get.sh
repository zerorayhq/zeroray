#!/usr/bin/env bash
# Writes the copy of get.sh that a release attaches as its asset get.sh
# (issue #286, ADR-0079 amendment item 7): the script of the release's own
# commit with GET_RELEASE set to the release tag, so that
# https://github.com/zerorayhq/zeroray/releases/latest/download/get.sh
# installs the release it came with. SHA256SUMS lists it and is signed with
# the release's other assets.
#
#   deploy/single-node/stamp-get.sh <version> <output file>
#
# <version> with or without the leading v, as release_meta.py gives it.
set -euo pipefail

[[ $# -eq 2 ]] || { echo "usage: $0 <version> <output file>" >&2; exit 2; }
version=v${1#v}
out=$2
[[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] \
  || { echo "stamp-get.sh: $1 is not a release version such as 1.0.0" >&2; exit 1; }
src="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/get.sh"
[[ "$(grep -c '^GET_RELEASE=' "$src")" -eq 1 && "$(grep -cx 'GET_RELEASE=' "$src")" -eq 1 ]] \
  || { echo "stamp-get.sh: $src must contain the line GET_RELEASE= exactly once" >&2; exit 1; }
sed "s/^GET_RELEASE=\$/GET_RELEASE=$version/" "$src" >"$out.tmp"
grep -qx "GET_RELEASE=$version" "$out.tmp" \
  || { echo "stamp-get.sh: stamping failed" >&2; rm -f "$out.tmp"; exit 1; }
chmod 0755 "$out.tmp"
mv "$out.tmp" "$out"
