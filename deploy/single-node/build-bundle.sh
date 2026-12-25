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
#     chart/       the Helm chart (deploy/helm/zeroray) with the operator
#                  subchart, whose version and appVersion are set to
#                  <version> (deploy/helm/set-operator-chart-version.sh on
#                  this copy, as the release workflow does for the
#                  published chart; ADR-0085 decision 10)
#     realm/       the Keycloak test realm
#     images/      image archives: control plane, data plane, ray,
#                  ACME CA, operator (used with install.sh OPERATOR=1),
#                  PostgreSQL, Keycloak, MinIO, Traefik; and
#                  images.txt (archive, reference, manifest digest, config
#                  digest), which install.sh checks after the import
#     bin/helm     Helm (pinned, checksum verified), licenses/ its licence
#     kubernetes/  guide, values and manifests for installing into an
#                  existing cluster by hand (deploy/kubernetes)
#     backup/      backup.sh and restore.sh (deploy/backup, ADR-0055)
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
# downloading Helm: it must be built for <arch>, run on this host and report
# HELM_VERSION, or the build stops. --print-images lists the third-party
# images with their pins and exits.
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
# The one tested Helm (ADR-0058 decision 14) and the sha256 of its archives
# helm-<version>-linux-<arch>.tar.gz, checked against the GPG-signed
# .sha256sum.asc of the Helm release; the same values as in install.sh
# (NFR-OPS-01). A download is checked against these, never against a
# checksum file from the same server.
HELM_VERSION=v3.19.0
HELM_SHA256_amd64=a7f81ce08007091b86d8bd696eb4d86b8d0f2e1b9f6c714be62f82f96a594496
HELM_SHA256_arm64=440cf7add0aee27ebc93fada965523c1dc2e0ab340d4348da2215737fc0d76ad
OUT=${OUT:-$HOME/zeroray-bundles}
NAME=zeroray-$VERSION-linux-$ARCH

log() { printf '%s build-bundle: %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
die() { log "FAIL: $*"; exit 1; }
[[ "$ARCH" == amd64 || "$ARCH" == arm64 ]] || die "arch must be amd64 or arm64"
[[ "$VERSION" =~ ^[A-Za-z0-9._-]+$ ]] || die "version $VERSION is not a valid image tag"
for tool in crane curl git python3 tar; do command -v "$tool" >/dev/null || die "$tool not found"; done
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }

# elf_arch <file>: amd64 or arm64 from the ELF header of a linux binary,
# empty for anything else.
elf_arch() {
  local magic machine
  magic=$(od -An -tx1 -N4 "$1" 2>/dev/null | tr -d ' \n')
  [[ "$magic" == 7f454c46 ]] || return 0
  machine=$(od -An -tx1 -j18 -N2 "$1" 2>/dev/null | tr -d ' \n')
  case "$machine" in 3e00) echo amd64 ;; b700) echo arm64 ;; esac
}

# check_helm_bin <binary>: refuses a HELM_BIN that is not linux-$ARCH or
# does not report HELM_VERSION (the bundle carries the one tested Helm).
check_helm_bin() {
  local arch v
  [[ -f "$1" ]] || die "HELM_BIN $1 is not a file"
  arch=$(elf_arch "$1")
  [[ -n "$arch" ]] || die "HELM_BIN $1 is not a linux amd64 or arm64 binary"
  [[ "$arch" == "$ARCH" ]] || die "HELM_BIN $1 is a linux-$arch binary, not linux-$ARCH"
  v=$("$1" version --short 2>/dev/null) \
    || die "cannot run HELM_BIN $1 on this host to check its version: build on a linux-$ARCH host or leave HELM_BIN unset to download Helm $HELM_VERSION"
  [[ "$v" == "$HELM_VERSION"+* ]] || die "HELM_BIN $1 is Helm $v, not $HELM_VERSION"
}

# Before anything is pulled: a HELM_BIN of another version or architecture
# stops the build at once.
[[ -z "$HELM_BIN" ]] || check_helm_bin "$HELM_BIN"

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
[[ -z "$(git -C "$ROOT" status --porcelain -- deploy/single-node deploy/kubernetes deploy/backup deploy/helm/zeroray deploy/helm/zeroray-operator test/fixtures/keycloak)" ]] \
  || log "note: uncommitted changes are not in the bundle (it uses HEAD)"
# deploy/helm/zeroray/charts/zeroray-operator is a symbolic link to
# ../../zeroray-operator (the operator subchart, ADR-0085); cp -L resolves it.
git -C "$ROOT" archive HEAD deploy/single-node/install.sh deploy/single-node/README.md deploy/helm/zeroray \
  deploy/helm/zeroray-operator deploy/helm/set-operator-chart-version.sh deploy/kubernetes \
  deploy/backup test/fixtures/keycloak/realm-zeroray-dev.json.tmpl | tar -x -C "$STAGE/src"
cp "$STAGE/src/deploy/single-node/install.sh" "$B/install.sh"
cp "$STAGE/src/deploy/single-node/README.md" "$B/README.md"
cp -RL "$STAGE/src/deploy/helm/zeroray" "$B/chart"
# The operator subchart in the bundle's chart defaults to this version's
# operator image; only the staged copy changes, never the checkout. A tag
# that is no SemVer version (a main build) keeps the committed version: the
# installer sets the operator image tag explicitly anyway.
if [[ "${VERSION#v}" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  bash "$STAGE/src/deploy/helm/set-operator-chart-version.sh" "${VERSION#v}" "$B/chart" \
    || die "cannot set the operator chart version in the bundle's chart"
else
  log "note: $VERSION is no SemVer version; the operator subchart keeps its committed version"
fi
cp -R "$STAGE/src/deploy/kubernetes" "$B/kubernetes"
cp -R "$STAGE/src/deploy/backup" "$B/backup"
cp "$STAGE/src/test/fixtures/keycloak/realm-zeroray-dev.json.tmpl" "$B/realm/"
printf '%s\n' "$VERSION" > "$B/VERSION"
git -C "$ROOT" rev-parse HEAD > "$B/COMMIT"
chmod 755 "$B/install.sh"

# pull <archive name> <repository:tag> [pinned index digest]: one platform
# of the image. The tag names the image after the import; what is packed is
# the digest: the pin, or for ZeroRay images the digest the tag pointed at
# when the build started. A pinned third-party image is pulled by its pin,
# never by its tag, because upstream tags are re-pushed when the base image
# is rebuilt (docker.io/library/postgres:16.16-alpine was, between the
# v1.0.0-rc.2 tag and its release run). The config digest of the platform
# image under that digest must equal the one in the archive, so an image
# that changed while it was pulled fails the build.
printf '# archive reference manifest-digest config-digest\n' > "$B/images/images.txt"
pull() {
  local file=$1 ref=$2 pin=${3:-} digest manifest config packed now
  if [[ -n "$pin" ]]; then
    digest=$pin
    now=$(crane digest "$ref" 2>/dev/null) || now=""
    [[ -z "$now" || "$now" == "$pin" ]] || log "note: $ref now points at $now; packing the pin $pin"
  else
    digest=$(crane digest "$ref") || die "cannot resolve $ref (published tag? registry credentials?)"
  fi
  manifest=$(crane digest --platform "linux/$ARCH" "${ref%:*}@$digest") || die "no linux/$ARCH image in ${ref%:*}@$digest"
  config=$(crane manifest --platform "linux/$ARCH" "${ref%:*}@$digest" | python3 -c 'import json,sys; print(json.load(sys.stdin)["config"]["digest"])') \
    || die "cannot read the manifest of ${ref%:*}@$digest"
  log "image $ref ($ARCH, $manifest)"
  crane pull --platform "linux/$ARCH" "${ref%:*}@$digest" "$B/images/$file.tar" || die "cannot pull ${ref%:*}@$digest"
  # A pull by digest writes no tag, or a placeholder, into the archive; name
  # it ref, as a pull by tag would, so that the import names the image ref.
  python3 - "$B/images/$file.tar" "$ref" <<'PY' || die "cannot tag $file.tar as $ref"
import io, json, os, sys, tarfile
path, ref = sys.argv[1], sys.argv[2]
tmp = path + ".tmp"
with tarfile.open(path) as src, tarfile.open(tmp, "w", format=tarfile.GNU_FORMAT) as dst:
    for m in src.getmembers():
        data = src.extractfile(m) if m.isfile() else None
        if m.name == "manifest.json":
            doc = json.load(data)
            if len(doc) != 1:
                sys.exit("expected one image in %s, found %d" % (path, len(doc)))
            doc[0]["RepoTags"] = [ref]
            raw = json.dumps(doc).encode()
            m.size = len(raw)
            data = io.BytesIO(raw)
        dst.addfile(m, data)
os.replace(tmp, path)
PY
  packed=$(tar -xOf "$B/images/$file.tar" manifest.json | python3 -c '
import json, re, sys
cfg = json.load(sys.stdin)[0]["Config"]
m = re.search(r"([0-9a-f]{64})", cfg)
print("sha256:" + m.group(1) if m else "")')
  [[ "$packed" == "$config" ]] || die "$ref changed while it was pulled (config $packed, expected $config)"
  printf '%s %s %s %s\n' "$file" "$ref" "$manifest" "$config" >> "$B/images/images.txt"
}

for c in controlplane dataplane ray acme-ca operator; do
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
  pinned=$HELM_SHA256_amd64
  [[ "$ARCH" == amd64 ]] || pinned=$HELM_SHA256_arm64
  curl -sfL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 -o "$STAGE/$f" "https://get.helm.sh/$f" \
    || die "cannot download Helm (set HELM_BIN to a linux-$ARCH helm $HELM_VERSION binary)"
  [[ "$(sha256 "$STAGE/$f" | cut -d' ' -f1)" == "$pinned" ]] || die "Helm checksum mismatch: $f does not match its pinned sha256"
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
