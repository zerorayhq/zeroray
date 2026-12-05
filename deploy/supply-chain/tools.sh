#!/usr/bin/env bash
# Pinned supply-chain tools (ADR-0048), installed with "go install" so the Go
# checksum database verifies every module. Sourced by the other scripts.
#
# A tool already on PATH (outside TOOLS_DIR) whose "<tool> version" reports
# exactly the pinned version is used instead, without Go: for example the
# released cosign and crane binaries an operator downloaded and checked
# (docs/operations/install.md). Any other version on PATH is ignored and the
# pinned one is installed with "go install".
#
#   TOOLS_DIR   where the binaries go (default: <repo>/bin/supply-chain)
set -euo pipefail

SUPPLY_CHAIN_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "$SUPPLY_CHAIN_DIR/../.." && pwd)
TOOLS_DIR=${TOOLS_DIR:-$REPO_ROOT/bin/supply-chain}

SYFT_MODULE=github.com/anchore/syft/cmd/syft
SYFT_VERSION=v1.57.2
COSIGN_MODULE=github.com/sigstore/cosign/v3/cmd/cosign
COSIGN_VERSION=v3.1.6
CRANE_MODULE=github.com/google/go-containerregistry/cmd/crane
CRANE_VERSION=v0.22.1
# Vulnerability scanner of the release images (ADR-0078); its database is
# downloaded at scan time (vuln-scan.sh).
TRIVY_MODULE=github.com/aquasecurity/trivy/cmd/trivy
TRIVY_VERSION=v0.76.2

# Default platforms of the release images (Makefile PLATFORMS).
PLATFORMS=${PLATFORMS:-linux/amd64,linux/arm64}

sc_log() { printf '%s supply-chain: %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
sc_die() { sc_log "FAIL: $*"; exit 1; }

# ensure_tool <name> <module> <version>: installs the pinned version once;
# a marker file records which version the binary is.
ensure_tool() {
  local name=$1 module=$2 version=$3 found
  if [[ -x "$TOOLS_DIR/$name" && "$(cat "$TOOLS_DIR/.$name.version" 2>/dev/null)" == "$version" ]]; then
    return
  fi
  mkdir -p "$TOOLS_DIR"
  if found=$(tool_on_path "$name" "$version"); then
    # Linked into TOOLS_DIR, which comes first on PATH, so no other version
    # of the tool can shadow it.
    sc_log "using $name $version from $found"
    ln -sf "$found" "$TOOLS_DIR/$name"
    echo "$version" > "$TOOLS_DIR/.$name.version"
    return
  fi
  command -v go >/dev/null \
    || sc_die "$name $version is not on PATH and Go is not installed to build it: install Go, or put the" \
      "released $name $version binary on PATH"
  sc_log "installing $name $version with go install (the first run takes a few minutes)"
  GOBIN="$TOOLS_DIR" go install "$module@$version" >&2
  echo "$version" > "$TOOLS_DIR/.$name.version"
}

# tool_on_path <name> <version>: prints the absolute path of the first <name>
# on PATH outside TOOLS_DIR when "<name> version" reports <version> (with or
# without the leading "v", as release builds print it); fails otherwise.
tool_on_path() {
  local name=$1 want=${2#v} dir bin out tools
  tools=$(cd "$TOOLS_DIR" 2>/dev/null && pwd -P || echo "$TOOLS_DIR")
  local IFS=:
  for dir in $PATH; do
    [[ -n "$dir" && -x "$dir/$name" && ! -d "$dir/$name" ]] || continue
    [[ "$(cd "$dir" 2>/dev/null && pwd -P)" != "$tools" ]] || continue
    bin=$(cd "$dir" && pwd -P)/$name
    out=$("$bin" version 2>&1 </dev/null) || continue
    if grep -Eq "(^|[^0-9.])v?${want//./\\.}([^0-9A-Za-z.+-]|$)" <<<"$out"; then
      echo "$bin"
      return 0
    fi
  done
  return 1
}

ensure_tools() {
  local t
  for t in "$@"; do
    case "$t" in
      syft) ensure_tool syft "$SYFT_MODULE" "$SYFT_VERSION" ;;
      cosign) ensure_tool cosign "$COSIGN_MODULE" "$COSIGN_VERSION" ;;
      crane) ensure_tool crane "$CRANE_MODULE" "$CRANE_VERSION" ;;
      trivy) ensure_tool trivy "$TRIVY_MODULE" "$TRIVY_VERSION" ;;
      *) sc_die "unknown tool $t" ;;
    esac
  done
  export PATH="$TOOLS_DIR:$PATH"
}

# image_repo <ref>: the repository of a reference, without tag or digest
# (a registry port such as localhost:5000 stays).
image_repo() {
  local r=${1%@*}
  local last=${r##*/}
  [[ "$last" == *:* ]] && r=${r%:*}
  echo "$r"
}

# image_name <ref>: last path element without tag or digest, for file names.
image_name() {
  local r=${1%@*}
  r=${r##*/}
  echo "${r%%:*}"
}
