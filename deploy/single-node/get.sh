#!/usr/bin/env bash
# Downloads the latest ZeroRay installation bundle for this host from the
# GitHub releases, checks its checksum and runs its installer
# (deploy/single-node/README.md). For demos and evaluations, not production.
#
#   curl -fsSL https://raw.githubusercontent.com/zerorayhq/zeroray/main/deploy/single-node/get.sh \
#     | sudo DOMAIN=zeroray.example.com bash
#
# Settings: every setting of install.sh (DOMAIN is required), plus
#   VERSION   release tag to install, for example v0.1.0 (default: latest)
#   WORKDIR   where the bundle is unpacked (default: /opt/zeroray)
set -euo pipefail

REPO=zerorayhq/zeroray
WORKDIR=${WORKDIR:-/opt/zeroray}
: "${DOMAIN:?set DOMAIN to the base domain, for example DOMAIN=zeroray.example.com}"
[[ $(id -u) -eq 0 ]] || { echo "run as root (sudo)" >&2; exit 1; }

case "$(uname -m)" in
  x86_64 | amd64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) echo "unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac

if [[ -z "${VERSION:-}" ]]; then
  VERSION=$(curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 "https://api.github.com/repos/$REPO/releases/latest" |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["tag_name"])')
fi
name="zeroray-${VERSION#v}-linux-$arch"
base="https://github.com/$REPO/releases/download/$VERSION"

mkdir -p "$WORKDIR"
cd "$WORKDIR"
echo "Downloading $name.tar.gz ($VERSION)"
curl -fL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 -o "$name.tar.gz" "$base/$name.tar.gz"
curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 -o "$name.tar.gz.sha256" "$base/$name.tar.gz.sha256"
sha256sum -c "$name.tar.gz.sha256"
tar -xzf "$name.tar.gz"
cd "$name"
exec ./install.sh
