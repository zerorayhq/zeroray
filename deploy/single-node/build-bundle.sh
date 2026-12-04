#!/usr/bin/env bash
# Builds the ZeroRay installation bundle: one archive with everything a
# K3s host needs to install a given version without registry access for the
# images (ADR-0058):
#
#   zeroray-<version>-linux-<arch>/
#     install.sh   the installer (deploy/single-node/install.sh)
#     README.md    the installation guide
#     VERSION      the image tag of this bundle
#     COMMIT       the commit the files come from
#     chart/       the Helm chart (deploy/helm/zeroray)
#     realm/       the Keycloak test realm
#     images/      image archives: control plane, data plane, ray,
#                  ACME CA, PostgreSQL, Keycloak, MinIO, Traefik; and
#                  images.txt (archive, reference, manifest digest, config
#                  digest), which install.sh checks after the import
#     bin/helm     Helm (pinned, checksum verified), licenses/ its licence
#     kubernetes/  guide, values and manifests for installing into an
#                  existing cluster by hand (deploy/kubernetes)
#     SHA256SUMS   checksums of every file above
#
#   deploy/single-node/build-bundle.sh <version> [amd64|arm64]
#   deploy/single-node/build-bundle.sh --print-images
#
# A bundle contains copyleft images (the ray, MinIO); their source offer is
# in the notices (ADR-0048). The release workflow attaches the bundles to
# each GitHub release.
#
# <version> is a published image tag (a release such as v0.3.0, or the tag
# of a main build). The files come from the committed HEAD (git archive),
# never from untracked files. Writes zeroray-<version>-linux-<arch>.tar.gz
# and its .sha256 to OUT (default ~/zeroray-bundles, outside the
# checkout). Needs bash, crane, curl, git, python3, tar and sha256sum (or
# shasum), and registry credentials for crane (crane auth login, or
# REGISTRY_TOKEN_FILE with "<user>:<token>" of a deploy token, used for this
# run only). HELM_BIN names a linux helm binary to use instead of
# downloading Helm. --print-images lists the third-party images with their
# pins and exits.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)

# Third-party images exactly as the chart and the installer pin them:
# "<archive name> <repository:tag> <index digest>".
third_party_images() {
  python3 - "$ROOT/deploy/helm/zeroray/values.yaml" "$ROOT/deploy/single-node/install.sh" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
block = text.split("\nimages:\n", 1)[1].split("\n\n", 1)[0]
for name in ("postgresql", "keycloak", "minio"):
    m = re.search(r"\n  %s:\n((?:    .*\n?)+)" % name, "\n" + block)
    if not m:
        sys.exit("values.yaml: images.%s not found" % name)
    fields = dict(re.findall(r"^    (repository|tag|digest): *(\S+)", m.group(1), re.M))
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", fields.get("digest", "")):
        sys.exit("values.yaml: images.%s is not pinned by digest" % name)
    print(name, "%s:%s" % (fields["repository"], fields["tag"]), fields["digest"])
m = re.search(r"^FRONT_IMAGE=\$\{FRONT_IMAGE:-([^@}]+)@(sha256:[0-9a-f]{64})\}$", open(sys.argv[2]).read(), re.M)
if not m:
    sys.exit("install.sh: the front image is not pinned by digest")
print("traefik", m.group(1), m.group(2))
PY
}

if [[ "${1:-}" == --print-images ]]; then
  third_party_images
  exit 0
fi

VERSION=${1:?usage: build-bundle.sh <version> [amd64|arm64]}
ARCH=${2:-amd64}
REGISTRY=${REGISTRY:-ghcr.io/zerorayhq/zeroray}
REGISTRY_TOKEN_FILE=${REGISTRY_TOKEN_FILE:-}
HELM_BIN=${HELM_BIN:-}
HELM_VERSION=v3.19.0
OUT=${OUT:-$HOME/zeroray-bundles}
NAME=zeroray-$VERSION-linux-$ARCH

log() { printf '%s build-bundle: %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
die() { log "FAIL: $*"; exit 1; }
[[ "$ARCH" == amd64 || "$ARCH" == arm64 ]] || die "arch must be amd64 or arm64"
[[ "$VERSION" =~ ^[A-Za-z0-9._-]+$ ]] || die "version $VERSION is not a valid image tag"
for tool in crane curl git python3 tar; do command -v "$tool" >/dev/null || die "$tool not found"; done
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }

STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
if [[ -n "$REGISTRY_TOKEN_FILE" ]]; then
  # A crane login for this run only, removed with the stage; the token
  # goes to crane on stdin, never on a command line.
  export DOCKER_CONFIG=$STAGE/docker
  mkdir -m 700 "$DOCKER_CONFIG"
  cut -d: -f2- "$REGISTRY_TOKEN_FILE" | crane auth login "${REGISTRY%%/*}" -u "$(cut -d: -f1 "$REGISTRY_TOKEN_FILE")" --password-stdin >/dev/null
fi
B=$STAGE/$NAME
mkdir -p "$B/images" "$B/realm" "$B/bin" "$B/licenses" "$STAGE/src"

log "files from $(git -C "$ROOT" rev-parse --short=12 HEAD)"
[[ -z "$(git -C "$ROOT" status --porcelain -- deploy/single-node deploy/kubernetes deploy/helm/zeroray test/fixtures/keycloak)" ]] \
  || log "note: uncommitted changes are not in the bundle (it uses HEAD)"
git -C "$ROOT" archive HEAD deploy/single-node/install.sh deploy/single-node/README.md deploy/helm/zeroray deploy/kubernetes \
  test/fixtures/keycloak/realm-zeroray-dev.json.tmpl | tar -x -C "$STAGE/src"
cp "$STAGE/src/deploy/single-node/install.sh" "$B/install.sh"
cp "$STAGE/src/deploy/single-node/README.md" "$B/README.md"
cp -R "$STAGE/src/deploy/helm/zeroray" "$B/chart"
cp -R "$STAGE/src/deploy/kubernetes" "$B/kubernetes"
cp "$STAGE/src/test/fixtures/keycloak/realm-zeroray-dev.json.tmpl" "$B/realm/"
printf '%s\n' "$VERSION" > "$B/VERSION"
git -C "$ROOT" rev-parse HEAD > "$B/COMMIT"
chmod 755 "$B/install.sh"

# pull <archive name> <repository:tag> [pinned index digest]: one platform
# of the image. The tag names the image after the import; what is packed is
# checked against the digest: the pin, or for ZeroRay images the digest
# the tag pointed at when the build started. The config digest of the
# platform image under that digest must equal the one in the archive, so a
# tag re-pushed in between fails the build.
printf '# archive reference manifest-digest config-digest\n' > "$B/images/images.txt"
pull() {
  local file=$1 ref=$2 pin=${3:-} digest manifest config packed
  digest=$(crane digest "$ref") || die "cannot resolve $ref (published tag? registry credentials?)"
  [[ -z "$pin" || "$digest" == "$pin" ]] || die "$ref is $digest, but the pin is $pin (re-pushed tag?)"
  manifest=$(crane digest --platform "linux/$ARCH" "${ref%:*}@$digest") || die "no linux/$ARCH image in ${ref%:*}@$digest"
  config=$(crane manifest --platform "linux/$ARCH" "${ref%:*}@$digest" | python3 -c 'import json,sys; print(json.load(sys.stdin)["config"]["digest"])') \
    || die "cannot read the manifest of ${ref%:*}@$digest"
  log "image $ref ($ARCH, $manifest)"
  crane pull --platform "linux/$ARCH" "$ref" "$B/images/$file.tar" || die "cannot pull $ref"
  packed=$(tar -xOf "$B/images/$file.tar" manifest.json | python3 -c '
import json, re, sys
cfg = json.load(sys.stdin)[0]["Config"]
m = re.search(r"([0-9a-f]{64})", cfg)
print("sha256:" + m.group(1) if m else "")')
  [[ "$packed" == "$config" ]] || die "$ref changed while it was pulled (config $packed, expected $config)"
  printf '%s %s %s %s\n' "$file" "$ref" "$manifest" "$config" >> "$B/images/images.txt"
}

for c in controlplane dataplane ray acme-ca; do
  pull "$c" "$REGISTRY/$c:$VERSION"
done
third_party_images > "$STAGE/third-party"
while read -r name ref pin; do pull "$name" "$ref" "$pin"; done < "$STAGE/third-party"

if [[ -n "$HELM_BIN" ]]; then
  # A Helm binary for the target architecture that is already at hand (CI);
  # its licence file, if any, next to it as LICENSE.
  log "Helm from $HELM_BIN"
  cp "$HELM_BIN" "$B/bin/helm"
  [[ ! -f "$(dirname "$HELM_BIN")/LICENSE" ]] || cp "$(dirname "$HELM_BIN")/LICENSE" "$B/licenses/helm-LICENSE"
else
  log "Helm $HELM_VERSION"
  f=helm-$HELM_VERSION-linux-$ARCH.tar.gz
  curl -sfL "https://get.helm.sh/$f" -o "$STAGE/$f" || die "cannot download Helm (set HELM_BIN to a linux-$ARCH helm binary)"
  curl -sfL "https://get.helm.sh/$f.sha256sum" -o "$STAGE/$f.sha256sum" || die "cannot download the Helm checksum"
  ( cd "$STAGE" && sha256 -c "$f.sha256sum" >/dev/null ) || die "Helm checksum mismatch"
  tar -xzf "$STAGE/$f" -C "$STAGE" "linux-$ARCH/helm" "linux-$ARCH/LICENSE"
  mv "$STAGE/linux-$ARCH/helm" "$B/bin/helm"
  mv "$STAGE/linux-$ARCH/LICENSE" "$B/licenses/helm-LICENSE"
fi
chmod 755 "$B/bin/helm"

( cd "$B" && find . -type f | LC_ALL=C sort | sed 's#^\./##' | while read -r p; do sha256 "$p"; done ) > "$STAGE/SHA256SUMS"
mv "$STAGE/SHA256SUMS" "$B/SHA256SUMS"
mkdir -p "$OUT"
log "archive $OUT/$NAME.tar.gz"
tar -C "$STAGE" -czf "$OUT/$NAME.tar.gz" "$NAME"
( cd "$OUT" && sha256 "$NAME.tar.gz" > "$NAME.tar.gz.sha256" )
log "done: $OUT/$NAME.tar.gz ($(du -h "$OUT/$NAME.tar.gz" | cut -f1)); for the project's own hosts only (ADR-0058)"
