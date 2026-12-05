#!/usr/bin/env bash
# Pinned supply-chain tools (ADR-0048), installed with "go install" so the Go
# checksum database verifies every module. Sourced by the other scripts.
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
  local name=$1 module=$2 version=$3
  if [[ -x "$TOOLS_DIR/$name" && "$(cat "$TOOLS_DIR/.$name.version" 2>/dev/null)" == "$version" ]]; then
    return
  fi
  sc_log "installing $name $version"
  mkdir -p "$TOOLS_DIR"
  GOBIN="$TOOLS_DIR" go install "$module@$version" >&2
  echo "$version" > "$TOOLS_DIR/.$name.version"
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
