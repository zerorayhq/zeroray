#!/usr/bin/env bash
# Downloads the pinned envtest binaries (kube-apiserver, etcd, kubectl) of
# Kubernetes 1.37.0, the release asset that controller-tools publishes for
# setup-envtest, checks its SHA-512 and prints the directory to use as
# KUBEBUILDER_ASSETS. The operator's envtest (TestOperatorEnvtest_FR_ADM_08 in
# internal/operator, ADR-0085 decision 12) skips without it.
#
#   export KUBEBUILDER_ASSETS=$(deploy/ci/envtest-assets.sh)
#   ENVTEST_DIR=<dir> deploy/ci/envtest-assets.sh   cache directory (default ~/.cache/zeroray/envtest)
#
# The hashes are those of envtest-releases.yaml in the controller-tools
# repository; a download with another hash is refused. An existing
# extraction with all three binaries is reused.
set -euo pipefail

ENVTEST_VERSION=1.37.0
declare -A SHA512=(
  [linux-amd64]=1d1c453633b72c161a5d5a886cde7ac850be1a2ac796a9e1d4ffacacc64868295bdd2d57aa66cd0c158f5ce510f5dfe3fbc61ac21bd3dcfb875bd70658aa663a
  [linux-arm64]=ae6a670502988200b0131c943758cfd3d3a58cf4e6247ef7f0e6a6467f1cd9a333c802e86101f0446b1b92a0e327387224e1e44fe1a4693da0929c6e529cfe9a
  [darwin-amd64]=19a2a5376a8aa57a7b25ec5198834db29bf2ba0d6ff572d7f45ba683b13fb14c3ebec8069e92db66c39f1c7a9cff1bc2be879e2aacdc9fa8b8a7e861959bdf7b
  [darwin-arm64]=fb38cfacdd71b5e97a4d4cceac861af5f55069cf783f0e49cf181bfc32eb3e557c2091a534dc5d38f1b92c5ba142bc1979f215a5385b3630ea6a661be6fa161b
)

die() { echo "envtest-assets: $*" >&2; exit 1; }

os=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) die "unsupported architecture $(uname -m)" ;;
esac
platform=$os-$arch
want=${SHA512[$platform]:-}
[[ -n "$want" ]] || die "no pinned envtest $ENVTEST_VERSION for $platform"

dir=${ENVTEST_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/zeroray/envtest}/$ENVTEST_VERSION-$platform
bin=$dir/controller-tools/envtest
if [[ -x "$bin/kube-apiserver" && -x "$bin/etcd" && -x "$bin/kubectl" ]]; then
  echo "$bin"
  exit 0
fi

asset=envtest-v$ENVTEST_VERSION-$platform.tar.gz
url=https://github.com/kubernetes-sigs/controller-tools/releases/download/envtest-v$ENVTEST_VERSION/$asset
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
curl -sSfL --retry 3 -o "$tmp/$asset" "$url" || die "cannot download $url"
if command -v sha512sum >/dev/null; then
  got=$(sha512sum "$tmp/$asset" | cut -d' ' -f1)
else
  got=$(shasum -a 512 "$tmp/$asset" | cut -d' ' -f1)
fi
[[ "$got" == "$want" ]] || die "$asset has SHA-512 $got, want $want"
mkdir -p "$tmp/x"
tar -xzf "$tmp/$asset" -C "$tmp/x"
for f in kube-apiserver etcd kubectl; do
  [[ -x "$tmp/x/controller-tools/envtest/$f" ]] || die "$asset has no controller-tools/envtest/$f"
done
mkdir -p "$(dirname "$dir")"
rm -rf -- "$dir"
mv "$tmp/x" "$dir"
echo "$bin"
