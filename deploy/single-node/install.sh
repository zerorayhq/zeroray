#!/usr/bin/env bash
# Installs ZeroRay on one Ubuntu host (22.04 or 24.04, amd64 or arm64)
# with a public DNS name: K3s, the chart with its bundled PostgreSQL,
# Keycloak and MinIO, a Traefik front with Let's Encrypt certificates, the
# data plane join, one ray in the cluster and optionally the first
# applications. Guide: deploy/single-node/README.md; decision: ADR-0058.
# For demos, evaluations and internal tests, not for production.
#
# Run it as root on the host, from a checkout of the repository whose
# commit matches the image tag:
#
#   sudo DOMAIN=demo.example.com deploy/single-node/install.sh
#
# Rerunning it with the same settings is safe: finished steps are skipped,
# and a new checkout plus TAG upgrades the installation.
#
# Settings (environment variables):
#   DOMAIN               base domain (required); portal.<DOMAIN>,
#                        admin.<DOMAIN>, keycloak.<DOMAIN>, tunnel.<DOMAIN>
#                        and <application>.<DOMAIN> must resolve to PUBLIC_IP
#   PUBLIC_IP            address the names resolve to; default: what
#                        portal.<DOMAIN> resolves to
#   TAG                  image tag; default: the first 8 characters of the
#                        checkout's commit (published images exist only for
#                        releases, so set TAG to a release or use IMAGES_DIR)
#   REGISTRY             image registry path
#   REGISTRY_TOKEN_FILE  file with "<user>:<token>" for a private registry
#                        (not needed for the public ghcr.io images or with
#                        IMAGES_DIR)
#   IMAGES_DIR           directory with image archives (*.tar) to import
#                        instead of pulling, for hosts without registry access
#   APPS                 applications to publish, space separated:
#                        <slug>=<protocol>://<host>:<port> with protocol http,
#                        https, https+noverify, ssh, rdp, rdp+ignorecert, vnc
#                        or telnet; all go to the realm group "engineering"
#   RAY_GROUP            ray group of the ray in the cluster and
#                        of the APPS (default "local")
#   SECOND_FACTOR        webauthn (default): a security key (YubiKey) is the
#                        second factor users set up at the first login and the
#                        one Keycloak asks for first; totp: an authenticator app
#                        (QR code). The other stays available as an alternative.
#   GEOIP                country database for country rules in policies:
#                        dbip (default; DB-IP IP to Country Lite, CC BY 4.0,
#                        no account), maxmind (GeoLite2-Country; needs
#                        MAXMIND_ACCOUNT_FILE), off, or the absolute path of
#                        a MaxMind DB (.mmdb) country file of your own. A
#                        systemd timer refreshes dbip and maxmind monthly.
#   MAXMIND_ACCOUNT_FILE file with "<account id>:<license key>" (GEOIP=maxmind)
#   TLS_CERT_FILE        own certificate (PEM, with its chain) that the
#   TLS_KEY_FILE         front serves instead of Let's Encrypt, and its key;
#                        it must cover portal, admin, keycloak and every web
#                        application of APPS under DOMAIN (a wildcard
#                        *.<DOMAIN> does). For hosts without a public address
#                        or with a company CA; ports 80 and 443 then need not
#                        be reachable from the internet.
#   TLS_CA_FILE          root (PEM) the certificate chains to, when it is not
#                        publicly trusted: the control plane trusts it for
#                        the identity provider at https://keycloak.<DOMAIN>.
#                        Without it the certificate must chain to a public
#                        root (Mozilla's list, as in the control plane image)
#   TLS_CA_DROP=1        allow a run without TLS_CA_FILE to drop the root an
#                        earlier run gave the control plane
#   ADMIN_ALLOW          comma-separated CIDRs that may reach admin.<DOMAIN>
#                        (recommended); empty leaves the admin login page
#                        reachable from anywhere
#   EXTRA_VALUES         additional Helm values file
#   OPERATOR             the Kubernetes operator (ADR-0085, FR-ADM-08), off
#                        by default: 1 installs it (subchart operator, its
#                        image, the Admin API CA and its two API tokens);
#                        0 switches it off again and revokes the tokens the
#                        installer created for it; unset keeps what an
#                        earlier run chose (saved in STATE_DIR)
#   OPERATOR_NAMESPACES  namespaces whose custom resources the operator
#                        manages, space separated (default "default"); the
#                        installer creates them. Saved like OPERATOR
#   RESTORE_DATA_DIR, RESTORE_SECRETS_DIR
#                        restore a backup of backup.sh (the two parts) into
#                        this host instead of starting empty: the release is
#                        installed with the restored Secrets and the control
#                        plane stopped, the database, keys, recordings and
#                        Keycloak data are loaded, then the run goes on as
#                        usual. Only on a host without an installation (new,
#                        or after UNINSTALL=1 UNINSTALL_DATA=1); use the
#                        same DOMAIN and settings as the backed-up host
#   K3S_VERSION          K3s release to install when K3s is missing
#   NODE_NAME            K3s node name, pinned in a K3s drop-in so that a
#                        restart keeps it even when the host name changes
#                        (cloud VMs, Spot preemption); default: the node of
#                        an existing K3s, else the host name
#   REALM_DISPLAY_NAME   name the login pages show (default "ZeroRay")
#   STATE_DIR            install state (default /var/lib/zeroray-install)
#   COSIGN               cosign binary for the release signature check of a
#                        bundle (below); default: a cosign on PATH that
#                        reports the pinned version
#   COSIGN_TRUSTED_ROOT  copy of Sigstore's trusted root (trusted_root.json)
#                        for that check on a host without access to
#                        tuf-repo-cdn.sigstore.dev
#   ZERORAY_SKIP_SIGNATURE=1  skip that check (prints a warning)
#   RESET=1              remove an earlier installation first (all data!)
#
# Removal (UNINSTALL=1; DOMAIN and the other settings are not needed):
#   UNINSTALL=1          remove what this script created: the Helm release,
#                        the front, the ray, the CoreDNS key, the K3s
#                        drop-ins that disable Traefik and pin the node
#                        name, the GeoIP refresh and
#                        its user, the installer's own Helm, the registry
#                        credentials (if this script wrote them) and the
#                        images
#   UNINSTALL_DATA       1: also delete the data (namespaces with their
#                        volumes, database, recordings, keys, /var/lib/zeroray
#                        and STATE_DIR); 0: keep it. Unset, the script asks on
#                        a terminal and keeps the data when it cannot ask.
#   UNINSTALL_K3S=1      also uninstall K3s, only if this script installed it
#                        and only together with the data
#   UNINSTALL_UNMARKED   K3s and Helm that an installer before v0.1.0 (rc.1,
#                        rc.2) installed carry no marker. When their version
#                        and the install state match such an installer:
#                        1 removes them too (K3s only with UNINSTALL_K3S=1),
#                        0 keeps them; unset, the script asks on a terminal
#                        and keeps them when it cannot ask.
#   DRY_RUN=1            print the removal steps without changing anything
#                        (as root too: the install state is root-only)
#
# Release signature (ADR-0079, issue #257): when the directory that holds the
# unpacked bundle also holds the release assets SHA256SUMS and
# SHA256SUMS.sigstore.json and the bundle archive (the layout get.sh
# downloads into), the installer checks the signature of SHA256SUMS with
# cosign, the archive against it, and that the archive's SHA256SUMS is the
# one of the unpacked files, before anything else; any failure stops it.
# Without SHA256SUMS.sigstore.json there it says that the signature was not
# checked here and goes on (verify a copied bundle first: the guide).
#
# The break-glass token (System Administrator) is turned on only while the
# script configures the installation and turned off again at the end.
# Secrets stay in STATE_DIR (mode 0700) and in Kubernetes Secrets; nothing
# secret is printed or passed on a command line.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# Two layouts: an installation bundle (build-bundle.sh: VERSION, chart/,
# images/, bin/helm next to this script) or a repository checkout.
if [[ -f "$HERE/VERSION" && -d "$HERE/chart" ]]; then
  BUNDLE=1
  ROOT=$HERE
  CHART=$HERE/chart
  REALM_TEMPLATE=$HERE/realm/realm-zeroray-dev.json.tmpl
  BACKUP_DIR=$HERE/backup
else
  BUNDLE=""
  ROOT=$(cd "$HERE/../.." && pwd)
  CHART=$ROOT/deploy/helm/zeroray
  REALM_TEMPLATE=$ROOT/test/fixtures/keycloak/realm-zeroray-dev.json.tmpl
  BACKUP_DIR=$ROOT/deploy/backup
fi
STATE_DIR=${STATE_DIR:-/var/lib/zeroray-install}
REGISTRY=${REGISTRY:-ghcr.io/zerorayhq/zeroray}
REGISTRY_TOKEN_FILE=${REGISTRY_TOKEN_FILE:-}
IMAGES_DIR=${IMAGES_DIR:-}
DOMAIN=${DOMAIN:-}
PUBLIC_IP=${PUBLIC_IP:-}
TAG=${TAG:-}
APPS=${APPS:-}
ADMIN_ALLOW=${ADMIN_ALLOW:-}
# Own certificate instead of Let's Encrypt (ADR-0058, amendment of
# 2026-12-05); empty: Let's Encrypt over HTTP-01.
TLS_CERT_FILE=${TLS_CERT_FILE:-}
TLS_KEY_FILE=${TLS_KEY_FILE:-}
TLS_CA_FILE=${TLS_CA_FILE:-}
# 1: run without TLS_CA_FILE although the release has a root from an
# earlier TLS_CA_FILE (controlplane.extraRootCAs.pem), and so drop it.
TLS_CA_DROP=${TLS_CA_DROP:-}
# The public roots the control plane image trusts (Debian's ca-certificates,
# Mozilla's list; Ubuntu ships the same files). A certificate without
# TLS_CA_FILE is checked against these, never against the host's store,
# which may hold a company root the control plane does not know.
PUBLIC_ROOTS_DIR=${PUBLIC_ROOTS_DIR:-/usr/share/ca-certificates/mozilla}
SECOND_FACTOR=${SECOND_FACTOR:-webauthn}
GEOIP=${GEOIP:-dbip}
MAXMIND_ACCOUNT_FILE=${MAXMIND_ACCOUNT_FILE:-}
DATA_DIR=/var/lib/zeroray
GEOIP_DIR=$DATA_DIR/geoip
RAY_GROUP=${RAY_GROUP:-local}
EXTRA_VALUES=${EXTRA_VALUES:-}
# The Kubernetes operator (ADR-0085 owner decision 7: off by default, on
# with this switch): 1 on, 0 off, empty as the last run left it.
OPERATOR=${OPERATOR:-}
OPERATOR_NAMESPACES=${OPERATOR_NAMESPACES:-}
OPERATOR_ON=""
OP_WATCH=()
# Restore of a backup taken with backup.sh (issue #261): the data part and
# the secrets part. Only into a host without an installation.
RESTORE_DATA_DIR=${RESTORE_DATA_DIR:-}
RESTORE_SECRETS_DIR=${RESTORE_SECRETS_DIR:-}
RESTORED=""
# The release CI runs (deploy/ci/k3d-install.sh). Its install script and
# binary are checked against the sha256 values pinned below, not against
# files from the same server (NFR-OPS-01): taken from the release's
# sha256sum-<arch>.txt and checked against a second download. Another
# K3S_VERSION needs K3S_INSTALL_SH_SHA256 (install.sh at that tag) and
# K3S_SHA256 (the k3s binary for this host's architecture).
K3S_PINNED_VERSION=v1.31.5+k3s1
K3S_VERSION=${K3S_VERSION:-$K3S_PINNED_VERSION}
if [[ "$K3S_VERSION" == "$K3S_PINNED_VERSION" ]]; then
  K3S_INSTALL_SH_SHA256=f60c3d8940dfc896f7d83aaf57726c91cf21afc4bca40036472df108d9700b4b
  K3S_SHA256_amd64=399b87b432ce55013fa81adad572a8e4ecf56e0df97369cf02d4b8a41f039091
  K3S_SHA256_arm64=b719566c43ab1379fe2a7ce477e02bc1c79ea106bdaa7223fa9f6e19a735b477
else
  K3S_INSTALL_SH_SHA256=${K3S_INSTALL_SH_SHA256:-}
  K3S_SHA256_amd64=${K3S_SHA256:-}
  K3S_SHA256_arm64=${K3S_SHA256:-}
fi
NODE_NAME=${NODE_NAME:-}
# Set by the operator: also renames a realm renamed in the console since.
REALM_DISPLAY_NAME_SET=${REALM_DISPLAY_NAME:+1}
REALM_DISPLAY_NAME=${REALM_DISPLAY_NAME:-ZeroRay}
RESET=${RESET:-}
TIMEOUT=${TIMEOUT:-15m}
# The one tested Helm (ADR-0058 decision 14) and the sha256 of its archives
# helm-<version>-linux-<arch>.tar.gz, pinned here and checked against the
# GPG-signed .sha256sum.asc of the Helm release, so a download is checked
# against a value that did not come from the same server (NFR-OPS-01).
# Change all three together, and in build-bundle.sh too.
HELM_VERSION=v3.19.0
HELM_SHA256_amd64=a7f81ce08007091b86d8bd696eb4d86b8d0f2e1b9f6c714be62f82f96a594496
HELM_SHA256_arm64=440cf7add0aee27ebc93fada965523c1dc2e0ab340d4348da2215737fc0d76ad
# Pinned by tag and digest (ADR-0048 decision 7); MIT licence, run unmodified.
FRONT_IMAGE=${FRONT_IMAGE:-docker.io/library/traefik:v3.3.4@sha256:cc11989f418e2cfe5e60fc40c92c1813be847f58eda15eced7d5ac890255ad9e}
PULL_POLICY=IfNotPresent
if [[ -n "$BUNDLE" ]]; then
  # The bundle brings every image. Imported archives carry no registry
  # digest, so images are referenced by tag, as in the k3d profile
  # (ADR-0048 decision 7, ADR-0058): build-bundle.sh pulled them by the
  # pinned digest and recorded each image's config digest in
  # images/images.txt, which the import checks. Nothing is pulled from a
  # registry (pull policy Never), so a missing image fails instead of
  # falling back to an unpinned pull by tag.
  TAG=${TAG:-$(cat "$HERE/VERSION")}
  IMAGES_DIR=${IMAGES_DIR:-$HERE/images}
  FRONT_IMAGE=${FRONT_IMAGE%@*}
  PULL_POLICY=Never
fi
# The release signature check of a bundle (verify_release_signature): the
# cosign version and sha256 values pinned in get.sh, which downloads it.
COSIGN_VERSION=v3.1.6
COSIGN_SHA256_amd64=318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6
COSIGN_SHA256_arm64=bbb2ebc765f483cf9fac42da8763dddc2b55b350ee12ea0c44a520a6d6d52334
OIDC_ISSUER=https://token.actions.githubusercontent.com
COSIGN=${COSIGN:-}
COSIGN_TRUSTED_ROOT=${COSIGN_TRUSTED_ROOT:-}
ZERORAY_SKIP_SIGNATURE=${ZERORAY_SKIP_SIGNATURE:-}
UNINSTALL=${UNINSTALL:-}
UNINSTALL_DATA=${UNINSTALL_DATA:-}
UNINSTALL_K3S=${UNINSTALL_K3S:-}
UNINSTALL_UNMARKED=${UNINSTALL_UNMARKED:-}
DRY_RUN=${DRY_RUN:-}
# Switches take "", 0 or 1 only; 0 is off, as if unset.
for flag in UNINSTALL UNINSTALL_K3S DRY_RUN TLS_CA_DROP ZERORAY_SKIP_SIGNATURE; do
  case "${!flag}" in
    ""|1) ;;
    0) printf -v "$flag" '%s' "" ;;
    *) printf 'zeroray-install: FAIL: %s must be 1, 0 or empty, not "%s"\n' "$flag" "${!flag}" >&2; exit 1 ;;
  esac
done
unset flag
# Three states: 1 remove, 0 keep without asking, empty ask.
case "$UNINSTALL_UNMARKED" in
  ""|0|1) ;;
  *) printf 'zeroray-install: FAIL: UNINSTALL_UNMARKED must be 1 (remove K3s and Helm of an installer before markers), 0 (keep them) or empty (ask), not "%s"\n' "$UNINSTALL_UNMARKED" >&2; exit 1 ;;
esac
# Three states: 1 on, 0 off, empty as an earlier run chose.
case "$OPERATOR" in
  ""|0|1) ;;
  *) printf 'zeroray-install: FAIL: OPERATOR must be 1 (install the operator), 0 (switch it off) or empty (keep the earlier choice), not "%s"\n' "$OPERATOR" >&2; exit 1 ;;
esac
# Names of everything the installation creates, shared by the install and
# the removal (UNINSTALL=1): keep every new host or cluster object here.
RELEASE=zeroray
RELEASE_NS=zeroray
CP_NS=zeroray-controlplane
DP_NS=zeroray-dataplane
IDP_NS=zeroray-idp
CONN_NS=zeroray-ray
# Host name of the ray pod, and so the ray's initial display name.
RAY_HOSTNAME=zeroray-ray
FRONT_NS=zeroray-front
# The operator (OPERATOR=1): the namespace the subchart creates (and keeps
# on uninstall), its instance name, the ConfigMap with the Admin API CA,
# and its two token Secrets, each also the name of its API token, in the
# order of OP_ROLES (chart defaults of tokens.*.secret).
OP_NS=zeroray-operator
OP_INSTANCE=single-node
OP_ADMIN_CA=zeroray-admin-ca
OP_ROLES=("System Administrator" "Policy Administrator")
OP_SECRETS=(zeroray-operator-system-administrator zeroray-operator-policy-administrator)
# Saved OPERATOR choice in STATE_DIR: present means on; holds the watched
# namespaces.
OP_STATE=operator
# Annotation of an operator token Secret: the ID of the API token it holds.
OP_TOKEN_ID=zeroray.io/api-token-id
REALM=zeroray-dev
# Namespaces in removal order: the installer's own workloads first.
ZERORAY_NAMESPACES=("$CONN_NS" "$FRONT_NS" "$OP_NS" "$DP_NS" "$IDP_NS" "$CP_NS" "$RELEASE_NS")
K3S_DIR=/etc/rancher/k3s
K3S_DROPIN=$K3S_DIR/config.yaml.d/50-zeroray.yaml
# Pins the node name (issue #165): K3s otherwise registers a new node when
# the host name changes at a restart, and the pods stay on the old one.
K3S_NODE_DROPIN=$K3S_DIR/config.yaml.d/40-zeroray-node-name.yaml
K3S_REGISTRIES=$K3S_DIR/registries.yaml
K3S_UNINSTALL=/usr/local/bin/k3s-uninstall.sh
# Local-path volumes of the bundled K3s storage class.
K3S_STORAGE=/var/lib/rancher/k3s/storage
# The installer's own pinned Helm (issue #175): in a directory of its own,
# called by path, never on the PATH. A Helm of the operator's, in
# /usr/local/bin or elsewhere, is neither used, replaced nor removed.
HELM_DIR=/usr/local/lib/zeroray
HELM=$HELM_DIR/helm
# Where installers up to v0.1.0 put Helm when it was missing or not v3. The
# removal deletes it only with this installer's marker ($MARK_HELM) or, for
# rc.1 and rc.2, after a confirmation (UNINSTALL_UNMARKED).
HELM_BIN=/usr/local/bin/helm
COREDNS_KEY=zeroray.override
GEOIP_PV=zeroray-geoip
GEOIP_USER=zeroray-geoip
GEOIP_UNIT=zeroray-geoip-update
GEOIP_SCRIPT=/usr/local/sbin/zeroray-geoip-update
# Markers in STATE_DIR: what this script installed itself and may remove.
MARK_K3S=installed-k3s
# Written by installers up to v0.1.0 for $HELM_BIN; no longer written.
MARK_HELM=installed-helm
MARK_REGISTRIES=wrote-registries
# K3s or Helm that the first run of a marker-aware installer found already
# installed: the user's, never offered for removal.
MARK_FOUND_K3S="found-k3s"
MARK_FOUND_HELM="found-helm"
# Versions the installers before markers (v0.1.0-rc.1, v0.1.0-rc.2) pinned
# and installed when they were missing (issue #168).
UNMARKED_K3S_VERSIONS=(v1.31.5+k3s1)
UNMARKED_HELM_VERSIONS=(v3.19.0)
UNINSTALL_IMAGES=uninstall-images
# Output of the upstream K3s install script (run_logged, issue #230).
K3S_INSTALL_LOG=k3s-install.log
# Marks STATE_DIR as this script's: the removal deletes it as a whole only
# when the file is there.
STATE_SENTINEL=.zeroray-install-state
# Files earlier versions wrote in STATE_DIR (no STATE_SENTINEL yet): the
# removal deletes only these there, then the directory if it is empty.
LEGACY_STATE_FILES=(join-ca-fingerprint ray-group geoip-source maxmind-account realm.json.tmpl
  controlplane-ca.crt dataplane-ca.crt front-dynamic.yaml keycloak-realm.log pf.log admin-auth.header
  registries.tmp idp.tmp join.tmp enroll.tmp policy-auth.tmp k3s-install.sh k3s.download
  "$MARK_K3S" "$MARK_HELM" "$MARK_REGISTRIES" "$MARK_FOUND_K3S" "$MARK_FOUND_HELM" "$UNINSTALL_IMAGES")
PORT_FORWARD_PID=""
ADMIN_LOCAL_PORT=""
IDP_ID=""
BREAK_GLASS=false
BREAK_GLASS_LIVE=""
EARLIER_RUN=""
export KUBECONFIG=$K3S_DIR/k3s.yaml
case ":$PATH:" in *:/usr/local/bin:*) ;; *) PATH=/usr/local/bin:$PATH ;; esac
export PATH

log() { printf '%s zeroray-install: %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
die() { log "FAIL: $*"; exit 1; }

cleanup() {
  local rc=$?
  if [[ -n "$PORT_FORWARD_PID" ]]; then kill "$PORT_FORWARD_PID" 2>/dev/null || true; fi
  rm -f "${STATE_DIR:?}"/*.tmp "${STATE_DIR:?}/admin-auth.header"
  # A failed or interrupted run must not leave the break-glass token on.
  if [[ -n "$BREAK_GLASS_LIVE" ]]; then
    log "turning the break-glass token off after a failed run"
    trap - INT TERM
    # A subshell outside any || list, so set -e stops at the first failed
    # step and the key is dropped only after a successful upgrade.
    local off=0
    set +e
    ( set -e; disable_break_glass )
    off=$?
    set -e
    if (( off != 0 )); then
      log "WARNING: the break-glass token may still be on. Recover with: $HELM -n $RELEASE_NS status $RELEASE (if pending-upgrade: $HELM -n $RELEASE_NS rollback $RELEASE), then rerun this script, or: $HELM upgrade $RELEASE $CHART -n $RELEASE_NS --reuse-values --set controlplane.breakGlassToken.generate=false && kubectl -n $CP_NS patch secret zeroray-generated --type=json -p '[{\"op\":\"remove\",\"path\":\"/data/break-glass-token\"}]'"
      (( rc != 0 )) || rc=1
    fi
  fi
  return "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
json() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }

# --- settings and host checks -------------------------------------------

# release_identity_regexp <version>: the certificate identity of the release
# workflow at that version's tag (ADR-0079). Only v0.1.0-rc.3, rc.4 and
# v0.1.0, which were started from the Actions tab, also accept the run on
# main. The same expression as in get.sh and as "sign_plan.py policy
# --release <tag>".
release_identity_regexp() {
  local tag=v${1#v} ref
  ref="tags/${tag//./\\.}"
  # Signed from main before ADR-0079's amendment of 2026-12-23; the same list
  # as LEGACY_MAIN_RELEASES in deploy/supply-chain/sign_plan.py.
  case "$tag" in
    v0.1.0-rc.3 | v0.1.0-rc.4 | v0.1.0) ref="($ref|heads/main)" ;;
  esac
  printf '^https://github\\.com/zerorayhq/zeroray/\\.github/workflows/release\\.yml@refs/%s$' "$ref"
}

# legacy_sums_sha256 <version>: the sha256 of the SHA256SUMS that a release
# signed from main published (ADR-0079, amendment of 2026-12-23), else
# nothing. Release assets can be replaced, and the run on main is accepted
# for these releases, so their SHA256SUMS is pinned; the same values as
# LEGACY_MAIN_SUMS in deploy/supply-chain/sign_plan.py.
legacy_sums_sha256() {
  case "v${1#v}" in
    v0.1.0-rc.3) echo 16895730fbd06d8a23f67e0136aa702f22e379d5064bf2056efe08daf6b15d83 ;;
    v0.1.0-rc.4) echo af04bc3250e8b6f2abdf8f9e5dc369fadde48fa14b7cfce84d749dbf16f97316 ;;
    v0.1.0) echo e86670668abd9a6472ca5f01cb09b69eaa31d6651f9af95b5b9622ab6233cd43 ;;
  esac
}

signature_skip_warning() {
  log "WARNING: ************************************************************************"
  log "WARNING: ZERORAY_SKIP_SIGNATURE=1: the release signature of this bundle is NOT checked."
  log "WARNING: Nothing shows that it comes from ZeroRay's release workflow; verify it by"
  log "WARNING: hand first (deploy/single-node/README.md, \"Verify the bundle yourself\")."
  log "WARNING: ************************************************************************"
}

# verify_release_signature: the signed release SHA256SUMS next to the
# unpacked bundle (see the top of this file).
verify_release_signature() {
  local rel name sums sig archive version cosign want inner args out pin
  rel=$(dirname "$HERE")
  name=$(basename "$HERE")
  sums=$rel/SHA256SUMS sig=$rel/SHA256SUMS.sigstore.json archive=$rel/$name.tar.gz
  if [[ -n "$ZERORAY_SKIP_SIGNATURE" ]]; then
    signature_skip_warning
    return 0
  fi
  if [[ ! -e "$sig" ]]; then
    log "NOTE: no SHA256SUMS.sigstore.json in $rel: the release signature of this bundle is not checked here."
    log "NOTE: get.sh checks it before it unpacks a bundle; verify a bundle you copied yourself first (guide: \"Verify the bundle yourself\")."
    return 0
  fi
  [[ -f "$sums" ]] || die "$sig is there but $sums is missing: download the release's SHA256SUMS next to it"
  [[ -f "$archive" ]] \
    || die "$sig is there but the bundle archive $archive is missing: keep the downloaded archive next to SHA256SUMS (or set ZERORAY_SKIP_SIGNATURE=1 after verifying the bundle yourself)"
  version=$(cat "$HERE/VERSION")
  [[ "$version" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || die "the bundle's VERSION ($version) is not a release version"
  if [[ -n "$COSIGN" ]]; then
    [[ -x "$COSIGN" && ! -d "$COSIGN" ]] || die "COSIGN=$COSIGN is not an executable file"
    cosign=$COSIGN
  # Output captured first: grep -q may exit early, which pipefail would see.
  elif cosign=$(command -v cosign 2>/dev/null) && out=$("$cosign" version 2>&1 </dev/null) \
    && grep -Eq "^GitVersion:[[:space:]]+${COSIGN_VERSION//./\\.}$" <<<"$out"; then
    :
  else
    die "cosign $COSIGN_VERSION is needed to check the release signature of this bundle: put the released binary on PATH (sha256 linux/amd64 $COSIGN_SHA256_amd64, linux/arm64 $COSIGN_SHA256_arm64) or set COSIGN, or use get.sh"
  fi
  args=(verify-blob --certificate-identity-regexp "$(release_identity_regexp "$version")"
    --certificate-oidc-issuer "$OIDC_ISSUER" --bundle "$sig")
  [[ -z "$COSIGN_TRUSTED_ROOT" ]] || args+=(--trusted-root "$COSIGN_TRUSTED_ROOT")
  log "checking the release signature of $sums (release workflow of v${version#v})"
  "$cosign" "${args[@]}" "$sums" >&2 \
    || die "$sums has no valid signature of ZeroRay's release workflow (cosign's error above). Without access to tuf-repo-cdn.sigstore.dev, set COSIGN_TRUSTED_ROOT (guide)"
  pin=$(legacy_sums_sha256 "$version")
  [[ -z "$pin" || "$(sha256sum "$sums" | cut -d' ' -f1)" == "$pin" ]] \
    || die "$sums is not the SHA256SUMS that release v${version#v} published (pinned sha256 $pin)"
  want=$(awk -v n="$name.tar.gz" '(NF == 2 && ($2 == n || $2 == "*" n)) { print $1 }' "$sums")
  [[ "$want" =~ ^[0-9a-f]{64}$ ]] || die "the signed $sums does not list $name.tar.gz exactly once"
  [[ "$(sha256sum "$archive" | cut -d' ' -f1)" == "$want" ]] \
    || die "$archive does not match the sha256 in the signed SHA256SUMS: download the release again"
  # The archive's own SHA256SUMS must be the one the unpacked files are
  # checked against next, so the unpacked files are tied to the archive.
  inner=$(tar -xzOf "$archive" "$name/SHA256SUMS" | sha256sum | cut -d' ' -f1) \
    || die "$archive has no $name/SHA256SUMS"
  [[ "$(sha256sum "$HERE/SHA256SUMS" | cut -d' ' -f1)" == "$inner" ]] \
    || die "$HERE/SHA256SUMS differs from the one in the signed archive $archive: unpack a fresh copy"
  log "release signature of the bundle verified ($name.tar.gz is listed in the signed SHA256SUMS)"
}

# valid_display_name <name>: plain text for the realm display name, without
# markup, quotes, backslashes or commas (Helm and kcadm arguments).
valid_display_name() { [[ "$1" =~ ^[[:alnum:]][[:alnum:]\ ._()-]{0,63}$ ]]; }

preflight() {
  [[ $EUID -eq 0 ]] || die "run as root (sudo)"
  local tool
  for tool in curl python3 sha256sum tar getent; do command -v "$tool" >/dev/null || die "$tool not found (apt-get install $tool)"; done
  case "$(uname -m)" in x86_64|aarch64) ;; *) die "unsupported architecture $(uname -m) (amd64 or arm64)" ;; esac
  if [[ -n "$BUNDLE" ]]; then
    verify_release_signature
    # Shows a damaged or altered bundle; authenticity comes from the
    # release signature above, or from the operator's own check (the guide).
    log "checking the bundle against SHA256SUMS"
    ( cd "$HERE" && sha256sum -c --quiet --strict SHA256SUMS ) || die "bundle files do not match SHA256SUMS: unpack a fresh copy"
  fi
  [[ -n "$DOMAIN" ]] || die "set DOMAIN to the base domain (see deploy/single-node/README.md)"
  [[ "$DOMAIN" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ && "$DOMAIN" == *.* ]] || die "DOMAIN $DOMAIN is not a lowercase DNS name"
  [[ "$SECOND_FACTOR" == webauthn || "$SECOND_FACTOR" == totp ]] || die "SECOND_FACTOR must be webauthn or totp"
  case "$GEOIP" in
    dbip|off) ;;
    maxmind)
      if [[ ! -s "$MAXMIND_ACCOUNT_FILE" ]] || ! grep -q '^[0-9]\+:.\+' "$MAXMIND_ACCOUNT_FILE"; then
        die "GEOIP=maxmind needs MAXMIND_ACCOUNT_FILE with <account id>:<license key>"
      fi ;;
    /*) [[ -s "$GEOIP" ]] || die "GEOIP file $GEOIP not found" ;;
    *) die "GEOIP must be dbip, maxmind, off or the absolute path of an .mmdb file" ;;
  esac
  [[ "$RAY_GROUP" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$ ]] || die "RAY_GROUP: letters, digits, dot, dash, underscore"
  if [[ -n "$RESTORE_DATA_DIR$RESTORE_SECRETS_DIR" ]]; then
    [[ -s "$RESTORE_DATA_DIR/manifest.txt" ]] || die "RESTORE_DATA_DIR must be the data part of a backup (manifest.txt missing)"
    [[ -s "$RESTORE_SECRETS_DIR/generated.json" ]] || die "RESTORE_SECRETS_DIR must be the secrets part of a backup (generated.json missing)"
    [[ -x "$BACKUP_DIR/restore.sh" ]] || die "$BACKUP_DIR/restore.sh not found"
  fi
  valid_display_name "$REALM_DISPLAY_NAME" \
    || die "REALM_DISPLAY_NAME: up to 64 letters, digits, spaces, dot, dash, underscore, parentheses"
  if [[ -z "$PUBLIC_IP" ]]; then
    PUBLIC_IP=$(getent ahostsv4 "portal.$DOMAIN" | awk 'NR==1 {print $1}')
    [[ -n "$PUBLIC_IP" ]] || die "portal.$DOMAIN does not resolve; create the DNS records first (see the guide)"
  fi
  local n
  for n in portal admin keycloak tunnel; do
    [[ "$(getent ahostsv4 "$n.$DOMAIN" | awk 'NR==1 {print $1}')" == "$PUBLIC_IP" ]] \
      || die "$n.$DOMAIN does not resolve to $PUBLIC_IP; add the record (or a wildcard *.$DOMAIN)"
  done
  check_tls_files
  if [[ -z "$TAG" ]]; then
    command -v git >/dev/null || die "git not found: install it or set TAG"
    TAG=$(git -C "$ROOT" rev-parse --short=8 HEAD 2>/dev/null) || die "set TAG (no git checkout to derive it from)"
  fi
  # The public ghcr.io images need no credentials; a private registry does.
  if [[ -z "$IMAGES_DIR" && -n "$REGISTRY_TOKEN_FILE" ]]; then
    [[ -s "$REGISTRY_TOKEN_FILE" ]] || die "REGISTRY_TOKEN_FILE $REGISTRY_TOKEN_FILE is missing or empty"
    grep -q '^[^:]\+:.\+' "$REGISTRY_TOKEN_FILE" || die "$REGISTRY_TOKEN_FILE must contain <user>:<token>"
  fi
  KEYCLOAK_URL=https://keycloak.$DOMAIN
  OIDC_ISSUER=$KEYCLOAK_URL/realms/$REALM
  KEYCLOAK_ACCOUNT_URL=$OIDC_ISSUER/account/
  ADMIN_HOST=admin.$DOMAIN
  mark_state_dir
  operator_setting
  if [[ -f "$STATE_DIR/restore-incomplete" && -z "$RESTORE_DATA_DIR" ]]; then
    die "an earlier restore did not finish, so the database is empty: remove the installation with UNINSTALL=1 UNINSTALL_DATA=1 and run the restore again (RESTORE_DATA_DIR, RESTORE_SECRETS_DIR)"
  fi
  if [[ -f "$STATE_DIR/restore-incomplete" ]]; then
    die "an earlier restore did not finish: remove the partial installation with UNINSTALL=1 UNINSTALL_DATA=1 first"
  fi
  # Read the break-glass token fresh in every run.
  rm -f "$STATE_DIR/admin-auth.header"
  log "domain $DOMAIN ($PUBLIC_IP), image tag $TAG, operator $([[ -n "$OPERATOR_ON" ]] && echo "on (namespaces ${OP_WATCH[*]})" || echo off)"
}

# operator_setting: OPERATOR_ON and OP_WATCH from OPERATOR and
# OPERATOR_NAMESPACES, or, with OPERATOR unset, from the choice an earlier
# run saved in STATE_DIR, so a rerun without the switch keeps the operator
# as it is (ADR-0085 owner decision 7: off unless switched on).
operator_setting() {
  local saved=$STATE_DIR/$OP_STATE ns
  case "$OPERATOR" in
    1) OPERATOR_ON=1 ;;
    0) OPERATOR_ON="" ;;
    *) if [[ -f "$saved" ]]; then OPERATOR_ON=1; else OPERATOR_ON=""; fi ;;
  esac
  OP_WATCH=()
  if [[ -z "$OPERATOR_ON" ]]; then
    [[ -z "$OPERATOR_NAMESPACES" ]] || log "note: OPERATOR_NAMESPACES is ignored while the operator is off (OPERATOR=1 turns it on)"
    # OPERATOR=0 leaves a marker that configure_operator removes only once
    # the operator's tokens are revoked, so a failed run is finished by a
    # rerun without the switch.
    [[ "$OPERATOR" != 0 ]] || : > "$saved.revoke"
    rm -f "$saved"
    return 0
  fi
  rm -f "$saved.revoke"
  [[ -n "$OPERATOR_NAMESPACES" || ! -s "$saved" ]] || OPERATOR_NAMESPACES=$(cat "$saved")
  for ns in ${OPERATOR_NAMESPACES:-default}; do
    [[ "$ns" =~ ^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$ ]] || die "OPERATOR_NAMESPACES: $ns is not a namespace name"
    case " ${ZERORAY_NAMESPACES[*]} kube-system kube-public kube-node-lease " in
      *" $ns "*) die "OPERATOR_NAMESPACES: $ns belongs to the installation or to Kubernetes; name namespaces of your own applications" ;;
    esac
    case " ${OP_WATCH[*]} " in *" $ns "*) ;; *) OP_WATCH+=("$ns") ;; esac
  done
  printf '%s\n' "${OP_WATCH[*]}" > "$saved"
}

# Host names the front terminates TLS for: portal, admin, Keycloak and the
# web applications of APPS (tunnel.<DOMAIN> is passed through).
front_hosts() {
  local a
  printf '%s\n' "portal.$DOMAIN" "admin.$DOMAIN" "keycloak.$DOMAIN"
  for a in $APPS; do
    case "${a#*=}" in http://*|https://*|https+noverify://*) printf '%s\n' "${a%%=*}.$DOMAIN" ;; esac
  done
}

# public_roots <file>: writes the public roots of PUBLIC_ROOTS_DIR into one
# bundle, the trust of the control plane image without extra roots.
public_roots() {
  local f n=0
  : > "$1"
  for f in "$PUBLIC_ROOTS_DIR"/*.crt; do
    [[ -s "$f" ]] || continue
    cat "$f" >> "$1"; echo >> "$1"
    n=$((n + 1))
  done
  (( n > 0 )) || die "no public root certificates in $PUBLIC_ROOTS_DIR (apt-get install ca-certificates), or set TLS_CA_FILE"
}

# Checks an own certificate (TLS_CERT_FILE, TLS_KEY_FILE, TLS_CA_FILE)
# before anything changes: readable PEM, key and certificate belong
# together, valid for at least a day, covers every front host name, and
# chains to TLS_CA_FILE when that is set.
check_tls_files() {
  [[ -n "$TLS_CERT_FILE$TLS_KEY_FILE$TLS_CA_FILE" ]] || return 0
  [[ -n "$TLS_CERT_FILE" && -n "$TLS_KEY_FILE" ]] \
    || die "set TLS_CERT_FILE and TLS_KEY_FILE together (TLS_CA_FILE only with both)"
  command -v openssl >/dev/null || die "openssl not found (apt-get install openssl); it checks TLS_CERT_FILE"
  local f h
  for f in "$TLS_CERT_FILE" "$TLS_KEY_FILE" ${TLS_CA_FILE:+"$TLS_CA_FILE"}; do
    [[ -s "$f" && -r "$f" ]] || die "$f is empty or not readable"
  done
  openssl x509 -in "$TLS_CERT_FILE" -noout 2>/dev/null || die "TLS_CERT_FILE $TLS_CERT_FILE is not a PEM certificate"
  # The front reads the key without a passphrase.
  if grep -q -- '-----BEGIN ENCRYPTED PRIVATE KEY-----\|^Proc-Type: 4,ENCRYPTED' "$TLS_KEY_FILE"; then
    die "TLS_KEY_FILE is encrypted with a passphrase; the front needs it unencrypted (openssl pkey -in <file> -out <new file>)"
  fi
  [[ "$(openssl x509 -in "$TLS_CERT_FILE" -noout -pubkey 2>/dev/null)" == "$(openssl pkey -in "$TLS_KEY_FILE" -pubout 2>/dev/null)" ]] \
    || die "TLS_KEY_FILE does not belong to the certificate in TLS_CERT_FILE"
  openssl x509 -in "$TLS_CERT_FILE" -noout -checkend 86400 >/dev/null || die "the certificate in TLS_CERT_FILE expires within a day"
  while read -r h; do
    openssl x509 -in "$TLS_CERT_FILE" -noout -checkhost "$h" 2>/dev/null | grep -q ' does match' \
      || die "the certificate in TLS_CERT_FILE does not cover $h (a wildcard *.$DOMAIN does)"
  done < <(front_hosts)
  if [[ -n "$TLS_CA_FILE" ]]; then
    # Only certificates reach the chart (a ConfigMap): never a key.
    ! grep -q -- 'PRIVATE KEY-----' "$TLS_CA_FILE" \
      || die "TLS_CA_FILE $TLS_CA_FILE contains a private key; give only the root certificate"
    openssl x509 -in "$TLS_CA_FILE" -noout 2>/dev/null || die "TLS_CA_FILE $TLS_CA_FILE is not a PEM certificate"
    openssl verify -no-CApath -no-CAstore -CAfile "$TLS_CA_FILE" -untrusted "$TLS_CERT_FILE" "$TLS_CERT_FILE" >/dev/null 2>&1 \
      || die "the certificate in TLS_CERT_FILE does not chain to TLS_CA_FILE"
  else
    # Without TLS_CA_FILE the chart gives the control plane no extra root,
    # so the certificate must chain to a public root the control plane
    # image trusts; a privately signed one would break every login (the
    # issuer is behind the front). Not the host's store: it may hold a
    # company root (update-ca-certificates) the image does not. -CAfile
    # alone still loads the default CApath and store, hence -no-CApath
    # -no-CAstore (OpenSSL 3, Ubuntu 22.04 and later).
    local roots rc=0
    roots=$(mktemp)
    ( public_roots "$roots" ) || { rm -f "$roots"; exit 1; }
    openssl verify -no-CApath -no-CAstore -CAfile "$roots" -untrusted "$TLS_CERT_FILE" "$TLS_CERT_FILE" >/dev/null 2>&1 || rc=$?
    rm -f "$roots"
    (( rc == 0 )) || die "the certificate in TLS_CERT_FILE is not publicly trusted (it does not chain to a public root in $PUBLIC_ROOTS_DIR, which the control plane trusts): set TLS_CA_FILE to its root"
  fi
  log "TLS: own certificate from $TLS_CERT_FILE${TLS_CA_FILE:+ (root $TLS_CA_FILE)} instead of Let's Encrypt"
}

# --- K3s, registry access, Helm -----------------------------------------

# Waits until the K3s API answers (after a start or restart).
wait_k3s_api() {
  local deadline=$((SECONDS + 300))
  until kubectl get --raw /readyz >/dev/null 2>&1; do
    (( SECONDS < deadline )) || die "the K3s API does not answer after 5 minutes (journalctl -u k3s)"
    sleep 5
  done
}

# Waits until the K3s node NODE_NAME is registered and Ready. Right after
# K3s starts, the API answers with an empty node list for a while; a
# "kubectl wait --all" then finds nothing and fails at once (issue #165).
wait_node_ready() {
  local deadline=$((SECONDS + 600)) left
  wait_k3s_api
  until kubectl get node "$NODE_NAME" >/dev/null 2>&1; do
    (( SECONDS < deadline )) || die "K3s registered no node $NODE_NAME within 10 minutes (kubectl get nodes; journalctl -u k3s)"
    sleep 5
  done
  left=$((deadline - SECONDS))
  (( left > 60 )) || left=60
  kubectl wait --for=condition=Ready "node/$NODE_NAME" --timeout="${left}s" >/dev/null \
    || die "K3s node $NODE_NAME not ready (kubectl describe node $NODE_NAME; journalctl -u k3s)"
}

# Other nodes that are not Ready: what an earlier K3s left when it
# registered under a changed host name. Pods bound to them do not move, so
# the installer only names them; the guide says how to delete them.
stale_nodes_hint() {
  local stale
  stale=$(kubectl get nodes --no-headers 2>/dev/null | awk -v me="$NODE_NAME" '$1 != me && $2 !~ /^Ready/ {print $1}' | tr '\n' ' ')
  [[ -z "$stale" ]] || log "warning: K3s also lists the nodes ${stale}(not Ready): if they are this host under an earlier name, delete them with kubectl delete node <name> (guide: \"Host name changes\")"
}

# node_name_elsewhere: whether the K3s configuration outside this
# installer's drop-in already sets the node name.
node_name_elsewhere() {
  local f
  for f in "$K3S_DIR/config.yaml" "$K3S_DIR"/config.yaml.d/*; do
    [[ -f "$f" && "$f" != "$K3S_NODE_DROPIN" ]] || continue
    if grep -qE '^[[:space:]]*"?node-name"?[[:space:]]*:' "$f"; then return 0; fi
  done
  grep -qsE '^[[:space:]]*K3S_NODE_NAME=' /etc/systemd/system/k3s.service.env && return 0
  grep -qsE -- '--node-name' /etc/systemd/system/k3s.service && return 0
  return 1
}

# pinned_node_name: the name K3S_NODE_DROPIN pins, if any.
pinned_node_name() {
  sed -n 's/^node-name:[[:space:]]*"\{0,1\}\([^"]*\)"\{0,1\}[[:space:]]*$/\1/p' "$K3S_NODE_DROPIN" 2>/dev/null | head -n1
}

# Decides NODE_NAME and pins it in K3S_NODE_DROPIN (issue #165): NODE_NAME
# when set; else the name the drop-in already pins; else the node of the
# running K3s (with several nodes, the one the control plane runs on);
# else the host name, which a new K3s would take. Returns 1 when an
# installed K3s must restart to take the pinned name.
pin_node_name() {
  local nodes was want
  was=$(pinned_node_name)
  [[ -n "$NODE_NAME" ]] || NODE_NAME=$was
  if [[ -z "$NODE_NAME" ]] && command -v k3s >/dev/null && kubectl get --raw /readyz >/dev/null 2>&1; then
    nodes=$(kubectl get nodes -o name 2>/dev/null | sed 's|^node/||')
    if [[ -n "$nodes" && "$(wc -l <<<"$nodes")" -eq 1 ]]; then
      NODE_NAME=$nodes
    elif [[ -n "$nodes" ]]; then
      # An earlier K3s registered a second node after a host name change:
      # the installation is on the node its control plane pods run on.
      NODE_NAME=$(kubectl -n "$CP_NS" get pods -o jsonpath='{range .items[*]}{.spec.nodeName}{"\n"}{end}' 2>/dev/null | sed '/^$/d' | sort -u)
      [[ -n "$NODE_NAME" && "$(wc -l <<<"$NODE_NAME")" -eq 1 ]] \
        || die "K3s has several nodes ($(tr '\n' ' ' <<<"$nodes")) and the installation is not on exactly one of them: set NODE_NAME to this host's node"
      log "K3s: several nodes; the installation runs on $NODE_NAME"
    fi
  fi
  if node_name_elsewhere; then
    # The user's own setting wins; this installer writes none.
    if [[ -e "$K3S_NODE_DROPIN" ]]; then
      log "K3s: node-name is set in the K3s configuration; removing $K3S_NODE_DROPIN"
      rm -f "$K3S_NODE_DROPIN"
    fi
    if [[ -z "$NODE_NAME" ]]; then
      NODE_NAME=$(sed -n 's/^[[:space:]]*"\{0,1\}node-name"\{0,1\}[[:space:]]*:[[:space:]]*["'\'']\{0,1\}\([^"'\'' #]*\).*/\1/p' \
        "$K3S_DIR/config.yaml" "$K3S_DIR"/config.yaml.d/* 2>/dev/null | tail -n1)
    fi
    [[ -n "$NODE_NAME" ]] || die "the K3s configuration sets node-name, but the installer cannot read it: set NODE_NAME to the same name"
    return 0
  fi
  [[ -n "$NODE_NAME" ]] || NODE_NAME=$(hostname | tr '[:upper:]' '[:lower:]')
  [[ "$NODE_NAME" =~ ^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$ ]] || die "NODE_NAME \"$NODE_NAME\" is not a lowercase DNS name (set NODE_NAME)"
  want=$(printf '# Written by the ZeroRay single-node installer: K3s keeps this node name\n# when the host name changes (removed by UNINSTALL=1).\nnode-name: "%s"' "$NODE_NAME")
  [[ "$(cat "$K3S_NODE_DROPIN" 2>/dev/null)" != "$want" ]] || return 0
  mkdir -p "$(dirname "$K3S_NODE_DROPIN")"
  printf '%s\n' "$want" > "$K3S_NODE_DROPIN"
  chmod 644 "$K3S_NODE_DROPIN"
  log "K3s: node name $NODE_NAME pinned in $K3S_NODE_DROPIN"
  command -v k3s >/dev/null || return 0
  # A running K3s whose node is Ready under this name takes the pin at its
  # next start. A node that is missing or not Ready under it (K3s runs
  # under another name now) needs a restart.
  [[ "$(kubectl get node "$NODE_NAME" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" == True ]] || return 1
  return 0
}

# fetch <url> <file>: HTTPS only, also after a redirect, TLS 1.2 or later.
fetch() {
  curl -sfL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 --max-time 600 -o "$2" "$1"
}

# check_sha256 <file> <pinned sha256>: whether the file has that checksum.
# An empty or malformed pin never matches.
check_sha256() {
  [[ "$2" =~ ^[0-9a-f]{64}$ && "$(sha256sum < "$1" | cut -d' ' -f1)" == "$2" ]]
}

# host_arch: amd64 or arm64.
host_arch() {
  case "$(uname -m)" in aarch64|arm64) echo arm64 ;; *) echo amd64 ;; esac
}

# download_k3s: the K3s install script of K3S_VERSION to
# $STATE_DIR/k3s-install.sh and the k3s binary to /usr/local/bin/k3s, both
# checked against the pinned sha256 values before anything runs or is
# placed (K3S_BINARY overrides the target path in tests).
download_k3s() {
  local arch tag bin_sha=$K3S_SHA256_amd64 asset=k3s target=${K3S_BINARY:-/usr/local/bin/k3s}
  arch=$(host_arch)
  tag=${K3S_VERSION/+/%2B}
  if [[ "$arch" == arm64 ]]; then bin_sha=$K3S_SHA256_arm64 asset=k3s-arm64; fi
  if [[ -z "$K3S_INSTALL_SH_SHA256" || -z "$bin_sha" ]]; then
    die "K3S_VERSION $K3S_VERSION is not the pinned $K3S_PINNED_VERSION: set K3S_INSTALL_SH_SHA256 (sha256 of install.sh at that tag) and K3S_SHA256 (sha256 of the k3s binary for linux-$arch, from the release's sha256sum-$arch.txt)"
  fi
  fetch "https://raw.githubusercontent.com/k3s-io/k3s/$tag/install.sh" "$STATE_DIR/k3s-install.sh" \
    || { rm -f "$STATE_DIR/k3s-install.sh"; die "cannot download the K3s $K3S_VERSION install script"; }
  if ! check_sha256 "$STATE_DIR/k3s-install.sh" "$K3S_INSTALL_SH_SHA256"; then
    rm -f "$STATE_DIR/k3s-install.sh"
    die "the K3s $K3S_VERSION install script does not match its pinned sha256"
  fi
  fetch "https://github.com/k3s-io/k3s/releases/download/$tag/$asset" "$STATE_DIR/k3s.download" \
    || { rm -f "$STATE_DIR/k3s-install.sh" "$STATE_DIR/k3s.download"; die "cannot download the K3s $K3S_VERSION binary"; }
  if ! check_sha256 "$STATE_DIR/k3s.download" "$bin_sha"; then
    rm -f "$STATE_DIR/k3s-install.sh" "$STATE_DIR/k3s.download"
    die "the K3s $K3S_VERSION binary (linux-$arch) does not match its pinned sha256"
  fi
  install -d -m 755 "$(dirname "$target")"
  install -m 755 "$STATE_DIR/k3s.download" "$target.tmp"
  mv -f -- "$target.tmp" "$target"
  rm -f "$STATE_DIR/k3s.download"
}

# k3s_install_unfinished: an earlier run of this installer placed the k3s
# binary, but the K3s install script then failed or was interrupted
# (issue #238): the script it downloaded is still in STATE_DIR, no K3s
# marker was written, the k3s on the PATH is exactly the pinned binary
# download_k3s places, and no k3s service runs. A K3s that the first run
# found on the host ($MARK_FOUND_K3S), any other k3s binary (one the user
# installed after the failed run) and a running k3s service are the
# user's and never count as unfinished.
k3s_install_unfinished() {
  local bin_sha=$K3S_SHA256_amd64 k3s_bin
  [[ "$(host_arch)" != arm64 ]] || bin_sha=$K3S_SHA256_arm64
  [[ -e "$STATE_DIR/k3s-install.sh" && ! -e "$STATE_DIR/$MARK_K3S" && ! -e "$STATE_DIR/$MARK_FOUND_K3S" ]] || return 1
  k3s_bin=$(command -v k3s) || return 1
  check_sha256 "$k3s_bin" "$bin_sha" || return 1
  ! systemctl is-active --quiet k3s
}

# K3s without its Traefik: ports 80 and 443 go to ZeroRay's front. The
# install runs when k3s is missing or when an earlier run's install did not
# finish; an installed K3s is started when it is not running.
install_k3s() {
  mkdir -p "$(dirname "$K3S_DROPIN")"
  local cfg=$K3S_DROPIN restart=""
  if [[ ! -s "$cfg" ]]; then
    printf 'disable:\n  - traefik\nwrite-kubeconfig-mode: "0600"\n' > "$cfg"
    log "K3s: disabling the bundled Traefik"
    restart=1
  fi
  local install=""
  if ! command -v k3s >/dev/null; then
    install=1
  elif k3s_install_unfinished; then
    log "K3s: the install of an earlier run did not finish; installing again"
    install=1
  else
    # The running K3s tells the name of its node (pin_node_name).
    if ! systemctl is-active --quiet k3s; then
      systemctl cat k3s >/dev/null 2>&1 \
        || die "k3s is on the PATH ($(command -v k3s)) but there is no k3s systemd service (or systemd is not running). If it is left over from a failed K3s install, remove $(command -v k3s) and rerun the installer, which installs K3s; otherwise set up and start your K3s service, then rerun"
      log "K3s: starting"
      systemctl start k3s || die "cannot start K3s (systemctl status k3s; journalctl -u k3s); fix the cause and rerun the installer"
    fi
    wait_k3s_api
  fi
  pin_node_name || restart=1
  if [[ -n "$install" ]]; then
    log "K3s: installing $K3S_VERSION (node $NODE_NAME; output in $STATE_DIR/$K3S_INSTALL_LOG)"
    # A K3s the first run found is gone: this install is the installer's,
    # and a failed one stays resumable (k3s_install_unfinished).
    rm -f "$STATE_DIR/$MARK_FOUND_K3S"
    download_k3s
    # The install script of the same release sets up the service around the
    # binary placed (and checked) above; it downloads no binary itself. Its
    # output goes to a log, shown only on failure (issue #230).
    run_logged "$STATE_DIR/$K3S_INSTALL_LOG" env INSTALL_K3S_VERSION="$K3S_VERSION" INSTALL_K3S_SKIP_DOWNLOAD=binary \
      INSTALL_K3S_BIN_DIR=/usr/local/bin sh "$STATE_DIR/k3s-install.sh" \
      || die "the K3s $K3S_VERSION install script failed; its output: $STATE_DIR/$K3S_INSTALL_LOG. Fix the cause shown there and rerun the installer: it runs the K3s install again"
    rm -f "$STATE_DIR/k3s-install.sh"
    : > "$STATE_DIR/$MARK_K3S"
  elif [[ -n "$restart" ]]; then
    log "K3s: restarting to apply its configuration"
    systemctl restart k3s
  fi
  wait_node_ready
  stale_nodes_hint
  # The data plane trusts X-Forwarded-For from the pod network because a
  # NetworkPolicy lets only the front reach its public port (ADR-0059): an
  # existing K3s must enforce policies with its embedded controller.
  if grep -rqsE 'disable-network-policy|flannel-backend[":= ]+["]?none' \
      /etc/rancher/k3s/config.yaml /etc/rancher/k3s/config.yaml.d /etc/systemd/system/k3s.service /etc/systemd/system/k3s.service.env; then
    die "this K3s runs without its network policy controller or with another CNI (disable-network-policy or flannel-backend none); the installation needs NetworkPolicy enforcement (ADR-0059)"
  fi
  local i
  for (( i = 0; i < 60; i++ )); do
    kubectl -n kube-system get deploy traefik >/dev/null 2>&1 || break
    kubectl -n kube-system delete helmchart traefik traefik-crd --ignore-not-found >/dev/null 2>&1 || true
    sleep 5
  done
}

# K3s pulls the private images itself with these credentials.
registry_access() {
  if [[ -n "$BUNDLE" ]]; then
    import_bundle_images
    return 0
  fi
  if [[ -n "$IMAGES_DIR" ]]; then
    local f
    for f in "$IMAGES_DIR"/*.tar; do
      [[ -e "$f" ]] || die "no *.tar in $IMAGES_DIR"
      log "importing image $(basename "$f" .tar)"
      k3s ctr -n k8s.io images import "$f" >/dev/null || die "cannot import $f"
    done
    return 0
  fi
  # Public images: K3s pulls them without credentials. Credentials an
  # earlier run wrote would only get in the way once their token expires.
  if [[ -z "$REGISTRY_TOKEN_FILE" ]]; then
    if [[ -e "$STATE_DIR/$MARK_REGISTRIES" ]]; then
      log "K3s: removing the registry credentials of an earlier run (REGISTRY_TOKEN_FILE not set)"
      rm -f -- "$K3S_REGISTRIES" "$STATE_DIR/$MARK_REGISTRIES"
      systemctl restart k3s
      wait_node_ready
    fi
    return 0
  fi
  local want=$K3S_REGISTRIES
  # The token file is read by python itself, never put on a command line.
  ( umask 077
    REG=${REGISTRY%%/*} python3 - "$REGISTRY_TOKEN_FILE" > "$STATE_DIR/registries.tmp" <<'PY'
import json, os, sys
user, token = open(sys.argv[1]).read().strip().split(":", 1)
print("configs:\n  %s:\n    auth:\n      username: %s\n      password: %s"
      % (json.dumps(os.environ["REG"]), json.dumps(user), json.dumps(token)))
PY
  )
  if ! cmp -s "$STATE_DIR/registries.tmp" "$want"; then
    log "K3s: credentials for ${REGISTRY%%/*}"
    install -m 600 "$STATE_DIR/registries.tmp" "$want"
    : > "$STATE_DIR/$MARK_REGISTRIES"
    systemctl restart k3s
    wait_node_ready
  fi
  rm -f "$STATE_DIR/registries.tmp"
}

# Imports the bundle's images and checks that each reference the chart and
# the front use is present with the config digest build-bundle.sh recorded.
# Imported images are pinned, so the kubelet's image garbage collection
# keeps them.
image_id() { k3s crictl inspecti -o json "$1" 2>/dev/null | json 'd["status"]["id"]' 2>/dev/null; }
import_bundle_images() {
  local list=$IMAGES_DIR/images.txt file ref digest config got
  [[ -s "$list" ]] || die "$list missing: not a bundle from build-bundle.sh"
  while read -r file ref digest config; do
    [[ -n "$file" && "$file" != \#* ]] || continue
    if [[ "$(image_id "$ref")" != "$config" ]]; then
      log "importing image $ref"
      k3s ctr -n k8s.io images import "$IMAGES_DIR/$file.tar" >/dev/null || die "cannot import $file.tar"
    fi
    got=$(image_id "$ref") || got=""
    [[ "$got" == "$config" ]] || die "image $ref: expected config $config after the import, found ${got:-nothing} (bundle damaged?)"
    k3s ctr -n k8s.io images label "$ref" io.cri-containerd.pinned=pinned >/dev/null 2>&1 \
      || log "warning: cannot pin $ref against image garbage collection"
    log "image $ref ($digest)"
  done < "$list"
}

pull_images() {
  local c img components=(controlplane dataplane ray acme-ca)
  [[ -z "$OPERATOR_ON" ]] || components+=(operator)
  for c in "${components[@]}"; do
    img=$REGISTRY/$c:$TAG
    k3s crictl inspecti "$img" >/dev/null 2>&1 && continue
    [[ -z "$IMAGES_DIR" ]] || die "image $img is not in $IMAGES_DIR"
    log "pulling $c:$TAG"
    k3s crictl pull "$img" >/dev/null 2>&1 || die "cannot pull $img: wrong TAG (no published images for this commit?) or registry credentials"
  done
}

# place_helm <binary>: installs it as $HELM, replaced in one rename so that
# a helm still running is never half written.
place_helm() {
  install -d -m 755 "$HELM_DIR"
  install -m 755 "$1" "$HELM.tmp"
  mv -f -- "$HELM.tmp" "$HELM"
}

# helm_is_pinned <binary>: whether it runs and reports HELM_VERSION.
helm_is_pinned() {
  [[ "$("$1" version --short 2>/dev/null)" == "$HELM_VERSION"+* ]]
}

# Installs the pinned Helm as $HELM, from the bundle (its version checked)
# or from get.helm.sh (checked against the pinned sha256), unless that
# version is already there. Never touches a helm on the PATH (issue #175).
install_helm() {
  local arch f sha
  if [[ -n "$BUNDLE" && -x "$HERE/bin/helm" ]]; then
    helm_is_pinned "$HERE/bin/helm" \
      || die "the bundle's Helm is $("$HERE/bin/helm" version --short 2>/dev/null || echo "not runnable here"), not $HELM_VERSION: unpack a bundle of this release built for this architecture"
    if [[ -x "$HELM" ]] && cmp -s "$HERE/bin/helm" "$HELM"; then return 0; fi
    log "Helm from the bundle as $HELM"
    place_helm "$HERE/bin/helm"
    return 0
  fi
  if [[ -x "$HELM" ]] && helm_is_pinned "$HELM"; then return 0; fi
  arch=$(host_arch)
  sha=$HELM_SHA256_amd64
  [[ "$arch" == amd64 ]] || sha=$HELM_SHA256_arm64
  f=helm-$HELM_VERSION-linux-$arch.tar.gz
  log "Helm $HELM_VERSION as $HELM"
  fetch "https://get.helm.sh/$f" "$STATE_DIR/$f" || { rm -f "${STATE_DIR:?}/$f"; die "cannot download Helm $HELM_VERSION from get.helm.sh"; }
  if ! check_sha256 "$STATE_DIR/$f" "$sha"; then
    rm -f "${STATE_DIR:?}/$f"
    die "Helm download checksum mismatch: $f does not match its pinned sha256"
  fi
  tar -xzf "$STATE_DIR/$f" -C "$STATE_DIR" "linux-$arch/helm"
  place_helm "$STATE_DIR/linux-$arch/helm"
  rm -rf "${STATE_DIR:?}/linux-$arch" "${STATE_DIR:?}/$f"
}

# A run without TLS_CA_FILE would drop the root an earlier run gave the
# control plane (controlplane.extraRootCAs.pem) and break every login if
# the front's certificate still needs it: refuse unless TLS_CA_DROP=1.
check_extra_roots() {
  # RESET=1 deletes the release with its values first.
  [[ -z "$TLS_CA_FILE" && -z "$TLS_CA_DROP" && -z "$RESET" ]] || return 0
  local had
  had=$("$HELM" get values "$RELEASE" --namespace "$RELEASE_NS" -o json 2>/dev/null \
    | python3 -c 'import json,sys; d=json.load(sys.stdin) or {}; print("yes" if ((d.get("controlplane") or {}).get("extraRootCAs") or {}).get("pem") else "")' 2>/dev/null) || had=""
  [[ -z "$had" ]] || die "the installation trusts a root from an earlier TLS_CA_FILE; give TLS_CA_FILE again (also when renewing the certificate), or set TLS_CA_DROP=1 to drop it"
}

# Removes an earlier installation so that a new DOMAIN or issuer starts
# clean (realm import and identity provider registration happen once).
reset_install() {
  [[ -n "$RESET" ]] || return 0
  log "RESET: removing the earlier installation and its data"
  "$HELM" uninstall "$RELEASE" --namespace "$RELEASE_NS" --wait --timeout "$TIMEOUT" >/dev/null 2>&1 || true
  kubectl delete namespace "${ZERORAY_NAMESPACES[@]}" --ignore-not-found --wait --timeout=10m >/dev/null
  drop_coredns_key
  rm -f "${STATE_DIR:?}/join-ca-fingerprint" "${STATE_DIR:?}/ray-group" "${STATE_DIR:?}/restore-done" "${STATE_DIR:?}/restore-incomplete"
}

# --- GeoIP country database ----------------------------------------------

# Country rules in policies need a MaxMind DB country file (ADR-0032); none
# ships with ZeroRay. The host keeps it in GEOIP_DIR, a systemd timer
# refreshes it, and the control plane reloads a replaced file within a
# minute. The chart mounts it through a PersistentVolumeClaim bound to a
# hostPath PersistentVolume, which the restricted Pod Security level of the
# control plane namespace allows (a pod hostPath volume it does not).
install_geoip() {
  if [[ "$GEOIP" != maxmind ]]; then rm -f "$STATE_DIR/maxmind-account"; fi
  if [[ "$GEOIP" == off || "$GEOIP" == /* ]]; then
    # No downloads: remove an earlier refresh (and its MaxMind key).
    systemctl disable --now "$GEOIP_UNIT.timer" >/dev/null 2>&1 || true
    rm -f "/etc/systemd/system/$GEOIP_UNIT.timer" "/etc/systemd/system/$GEOIP_UNIT.service" "$GEOIP_SCRIPT"
    systemctl daemon-reload
  fi
  if [[ "$GEOIP" == off ]]; then rm -f "$STATE_DIR/geoip-source"; return 0; fi
  mkdir -p "$GEOIP_DIR"
  chmod 755 "$DATA_DIR"
  if [[ "$GEOIP" == /* ]]; then
    chown root:root "$GEOIP_DIR"; chmod 755 "$GEOIP_DIR"
    geoip_valid "$GEOIP" || die "GEOIP file $GEOIP is not a MaxMind DB file"
    install -m 0644 "$GEOIP" "$GEOIP_DIR/.country.mmdb.new"
    mv -f "$GEOIP_DIR/.country.mmdb.new" "$GEOIP_DIR/country.mmdb"
    echo "$GEOIP" > "$STATE_DIR/geoip-source"
    return 0
  fi
  # The refresh runs as an unprivileged system user in a systemd sandbox: it
  # handles data from the internet. It may write only GEOIP_DIR; the MaxMind
  # key reaches it as a systemd credential and stays root-only on disk.
  id "$GEOIP_USER" >/dev/null 2>&1 \
    || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$GEOIP_USER"
  chown "$GEOIP_USER:$GEOIP_USER" "$GEOIP_DIR"
  chmod 755 "$GEOIP_DIR"
  local cred=""
  if [[ "$GEOIP" == maxmind ]]; then
    install -m 0600 "$MAXMIND_ACCOUNT_FILE" "$STATE_DIR/maxmind-account"
    cred="LoadCredential=maxmind:$STATE_DIR/maxmind-account"
  fi
  cat > "$GEOIP_SCRIPT" <<'SH'
#!/usr/bin/env bash
# Refreshes the ZeroRay GeoIP country database (written by install.sh;
# run by zeroray-geoip-update.service). Usage: zeroray-geoip-update dbip|maxmind DIR
set -euo pipefail
SOURCE=$1 DIR=$2
umask 022
# HTTPS only, also after redirects.
get() { curl -sf --proto '=https' --proto-redir '=https' -L --max-time 300 "$@"; }
# Leftovers of an interrupted run (visible to the control plane's mount).
find "$DIR" -mindepth 1 -maxdepth 1 -name '.update.*' -type d -mmin +60 -exec rm -rf {} +
tmp=$(mktemp -d "$DIR/.update.XXXXXX"); trap 'rm -rf "$tmp"' EXIT
case "$SOURCE" in
  dbip)
    # A month's file appears during that month: try this month, then the
    # last. DB-IP publishes no checksum or signature (ADR-0058 decision 9).
    for m in "$(date -u +%Y-%m)" "$(date -u -d "$(date -u +%Y-%m-15) -1 month" +%Y-%m)"; do
      get "https://download.db-ip.com/free/dbip-country-lite-$m.mmdb.gz" -o "$tmp/db.gz" && break
    done
    [[ -s "$tmp/db.gz" ]] || { echo "DB-IP download failed" >&2; exit 1; }
    gunzip -c "$tmp/db.gz" > "$tmp/country.mmdb"
    printf 'IP Geolocation by DB-IP (https://db-ip.com), licensed under CC BY 4.0.\n' > "$tmp/ATTRIBUTION" ;;
  maxmind)
    url="https://download.maxmind.com/geoip/databases/GeoLite2-Country/download?suffix=tar.gz"
    auth() { printf 'user = "%s"\n' "$(cat "$CREDENTIALS_DIRECTORY/maxmind")"; }
    get -K - "$url" -o "$tmp/db.tgz" < <(auth) || { echo "MaxMind download failed" >&2; exit 1; }
    get -K - "$url.sha256" -o "$tmp/db.sha256" < <(auth) || { echo "MaxMind checksum download failed" >&2; exit 1; }
    [[ "$(sha256sum < "$tmp/db.tgz" | cut -d' ' -f1)" == "$(cut -d' ' -f1 "$tmp/db.sha256")" ]] \
      || { echo "MaxMind archive does not match its SHA-256" >&2; exit 1; }
    mkdir "$tmp/x"
    tar -xzf "$tmp/db.tgz" -C "$tmp/x" --no-same-owner --no-same-permissions --wildcards --no-anchored '*/GeoLite2-Country.mmdb'
    f=$(find "$tmp/x" -mindepth 2 -maxdepth 2 -name GeoLite2-Country.mmdb -type f)
    [[ -n "$f" && -f "$f" && ! -L "$f" ]] || { echo "archive member is not a regular file" >&2; exit 1; }
    mv "$f" "$tmp/country.mmdb"
    printf 'GeoLite2 data created by MaxMind (https://www.maxmind.com), GeoLite2 End User License Agreement.\n' > "$tmp/ATTRIBUTION" ;;
  *) echo "unknown source $SOURCE" >&2; exit 2 ;;
esac
# A MaxMind DB file ends with its metadata, which starts with this marker;
# a truncated download lacks it.
[[ -f "$tmp/country.mmdb" && ! -L "$tmp/country.mmdb" ]] || exit 1
tail -c 131072 "$tmp/country.mmdb" | LC_ALL=C grep -aq $'\xab\xcd\xefMaxMind.com' \
  || { echo "downloaded file is not a MaxMind DB country database" >&2; exit 1; }
chmod 0644 "$tmp/country.mmdb" "$tmp/ATTRIBUTION"
mv -f "$tmp/ATTRIBUTION" "$DIR/ATTRIBUTION"
mv -f "$tmp/country.mmdb" "$DIR/country.mmdb"
SH
  chmod 0755 "$GEOIP_SCRIPT"
  cat > "/etc/systemd/system/$GEOIP_UNIT.service" <<UNIT
[Unit]
Description=Refresh the ZeroRay GeoIP country database
Wants=network-online.target
After=network-online.target
[Service]
Type=oneshot
ExecStart=$GEOIP_SCRIPT $GEOIP $GEOIP_DIR
User=$GEOIP_USER
Group=$GEOIP_USER
$cred
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=$GEOIP_DIR
PrivateTmp=yes
PrivateDevices=yes
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
CapabilityBoundingSet=
AmbientCapabilities=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
UNIT
  cat > "/etc/systemd/system/$GEOIP_UNIT.timer" <<'UNIT'
[Unit]
Description=Refresh the ZeroRay GeoIP country database monthly
[Timer]
OnCalendar=*-*-04 03:00:00
RandomizedDelaySec=6h
Persistent=true
[Install]
WantedBy=timers.target
UNIT
  systemctl daemon-reload
  systemctl enable --now "$GEOIP_UNIT.timer" >/dev/null
  # A fresh download when there is no file yet or the source changed.
  if [[ ! -s "$GEOIP_DIR/country.mmdb" || "$(cat "$STATE_DIR/geoip-source" 2>/dev/null)" != "$GEOIP" ]]; then
    log "GeoIP: downloading the $GEOIP country database"
    if systemctl start "$GEOIP_UNIT.service"; then echo "$GEOIP" > "$STATE_DIR/geoip-source"
    else log "warning: GeoIP download failed (journalctl -u zeroray-geoip-update); country rules stay unknown until the timer succeeds and the installer runs again"; fi
  fi
}
geoip_valid() { tail -c 131072 "$1" | LC_ALL=C grep -aq $'\xab\xcd\xefMaxMind.com'; }

# Chart arguments for the database: only once the file and the control
# plane namespace exist (the first chart run creates the namespace, the
# installer's later chart runs mount the file). A configured but unreadable
# file would stop the control plane.
geoip_args() {
  [[ "$GEOIP" != off && -s "$GEOIP_DIR/country.mmdb" ]] || return 0
  kubectl get namespace "$CP_NS" >/dev/null 2>&1 || return 0
  # A volume released by an earlier claim (RESET) keeps the old claim's id.
  [[ "$(kubectl get pv "$GEOIP_PV" -o jsonpath='{.status.phase}' 2>/dev/null)" != Released ]] \
    || kubectl delete pv "$GEOIP_PV" --wait >/dev/null
  kubectl apply -f - >/dev/null <<YAML
apiVersion: v1
kind: PersistentVolume
metadata:
  name: $GEOIP_PV
spec:
  capacity: {storage: 1Gi}
  accessModes: [ReadOnlyMany]
  persistentVolumeReclaimPolicy: Retain
  storageClassName: ""
  claimRef: {namespace: $CP_NS, name: $GEOIP_PV}
  hostPath: {path: $GEOIP_DIR, type: Directory}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: $GEOIP_PV
  namespace: $CP_NS
spec:
  accessModes: [ReadOnlyMany]
  storageClassName: ""
  volumeName: $GEOIP_PV
  resources: {requests: {storage: 1Gi}}
YAML
  GEOIP_ARGS=(--set-json 'controlplane.geoip.volume={"persistentVolumeClaim":{"claimName":"'"$GEOIP_PV"'","readOnly":true}}'
    --set controlplane.geoip.file=country.mmdb)
}

# operator_args: the values of the operator subchart into OPERATOR_ARGS
# (none while it is off: the chart's default operator.enabled=false, which
# EXTRA_VALUES may still override). Its image and the image of in-cluster
# rays come from REGISTRY with TAG like the other components; the watched
# namespaces must exist before the release creates a Role in each. The
# Admin API CA ConfigMap and the token Secrets follow in configure_operator.
operator_args() {
  OPERATOR_ARGS=()
  [[ -n "$OPERATOR_ON" ]] || return 0
  local ns
  for ns in "${OP_WATCH[@]}"; do
    kubectl create namespace "$ns" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  done
  OPERATOR_ARGS=(--set operator.enabled=true --set "operator.instance=$OP_INSTANCE"
    --set-json "operator.watchNamespaces=$(python3 -c 'import json,sys; print(json.dumps(sys.argv[1:]))' "${OP_WATCH[@]}")"
    --set "operator.image.repository=$REGISTRY/operator" --set "operator.image.tag=$TAG"
    --set "operator.adminApi.ca.configMap=$OP_ADMIN_CA"
    --set "operator.rays.image.repository=$REGISTRY/ray" --set "operator.rays.image.tag=$TAG"
    --set "operator.rays.dataPlaneURL=https://tunnel.$DOMAIN")
  # Imported images, never pulled (ADR-0058), as for the chart's own.
  [[ -z "$BUNDLE" ]] || OPERATOR_ARGS+=(--set operator.image.pullPolicy=Never)
}

# --- chart ---------------------------------------------------------------

install_chart() {
  # The test realm (users alice, bob, carol; groups zeroray-admins,
  # engineering, contractors) with this installation's host names.
  sed "s/zeroray\\.localhost/$DOMAIN/g" "$REALM_TEMPLATE" > "$STATE_DIR/realm.json.tmpl"
  # The front owns ports 80 and 443 and terminates TLS for the portal, the
  # applications, the admin UI and Keycloak (https issuer); the control
  # plane reaches the issuer through the front's pod port 8443.
  local args=(-f "$CHART/values-single-node.yaml"
    --set "baseDomain=$DOMAIN"
    --set "images.controlplane.repository=$REGISTRY/controlplane" --set "images.controlplane.tag=$TAG"
    --set "images.dataplane.repository=$REGISTRY/dataplane" --set "images.dataplane.tag=$TAG"
    --set "images.acmeCA.repository=$REGISTRY/acme-ca" --set "images.acmeCA.tag=$TAG"
    --set "keycloak.bundled.hostname=$KEYCLOAK_URL"
    --set "controlplane.identity.adminURL=https://$ADMIN_HOST"
    --set "controlplane.breakGlassToken.generate=$BREAK_GLASS"
    --set "keycloak.bundled.secondFactor=$SECOND_FACTOR"
    --set-string "keycloak.bundled.realmDisplayName=$REALM_DISPLAY_NAME"
    --set-file "keycloak.bundled.realmTemplate=$STATE_DIR/realm.json.tmpl")
  # The data plane takes the client address from the front's
  # X-Forwarded-For (ADR-0059); only the front reaches its public port
  # (dataplane.networkPolicy.publicIngressFrom in the profile).
  # The bridge address of each pod CIDR (cni0, the first host address) is
  # left out: traffic from the node itself, and connections that the host
  # ports receive locally (an SSH reverse tunnel or other local forwarder),
  # arrive from it after the portmap masquerade. Untrusted, it becomes the
  # client address (the node) instead of a trusted hop that leaves no
  # client address and a 400; node processes cannot choose an address.
  args+=(--set-json "dataplane.forwarded.trustedCIDRs=$(kubectl get nodes -o json | python3 -c '
import ipaddress, json, sys
out = set()
for n in json.load(sys.stdin)["items"]:
    cidr = n["spec"].get("podCIDR")
    if not cidr:
        continue
    net = ipaddress.ip_network(cidr)
    out.update(str(x) for x in net.address_exclude(ipaddress.ip_network(net[1])))
print(json.dumps(sorted(out, key=lambda c: (ipaddress.ip_network(c).version, ipaddress.ip_network(c)))))')")
  if [[ -n "$BUNDLE" ]]; then
    # Imported images, referenced by tag and never pulled (ADR-0058).
    args+=(--set images.postgresql.digest= --set images.keycloak.digest= --set images.minio.digest=
      --set images.pullPolicy=Never)
  fi
  if [[ -s "$STATE_DIR/join-ca-fingerprint" ]] && kubectl -n "$DP_NS" get secret zeroray-dataplane-join >/dev/null 2>&1; then
    args+=(--set dataplane.edge.enabled=true --set dataplane.edge.joinTokenSecret=zeroray-dataplane-join
      --set "dataplane.edge.joinCAFingerprint=$(cat "$STATE_DIR/join-ca-fingerprint")")
  fi
  GEOIP_ARGS=()
  geoip_args
  args+=("${GEOIP_ARGS[@]}")
  operator_args
  args+=("${OPERATOR_ARGS[@]}")
  # A private CA's root: the control plane reaches the issuer
  # https://keycloak.<domain> through the front, which serves the own
  # certificate (TLS_CA_FILE).
  if [[ -n "$TLS_CA_FILE" ]]; then
    # Only the CERTIFICATE blocks of the file (check_tls_files refused keys).
    awk '/-----BEGIN CERTIFICATE-----/{p=1} p{print} /-----END CERTIFICATE-----/{p=0}' "$TLS_CA_FILE" > "$STATE_DIR/front-root-ca.crt"
    args+=(--set-file "controlplane.extraRootCAs.pem=$STATE_DIR/front-root-ca.crt")
  fi
  [[ -z "$EXTRA_VALUES" ]] || args+=(-f "$EXTRA_VALUES")
  if [[ -n "$RESTORE_DATA_DIR" && -z "$RESTORED" ]]; then restore_backup "${args[@]}"; fi
  log "helm upgrade --install (break-glass token $([[ "$BREAK_GLASS" == true ]] && echo on || echo off))"
  "$HELM" upgrade --install "$RELEASE" "$CHART" --namespace "$RELEASE_NS" --create-namespace "${args[@]}" --timeout "$TIMEOUT" >/dev/null
  kubectl -n "$CP_NS" rollout status statefulset/zeroray-postgresql --timeout "$TIMEOUT" >/dev/null
  kubectl -n "$IDP_NS" rollout status deployment/zeroray-keycloak --timeout "$TIMEOUT" >/dev/null
  kubectl -n "$CP_NS" rollout status deployment/zeroray-controlplane --timeout "$TIMEOUT" >/dev/null
}

# restore_backup <helm args...>: the first install of a restore
# (RESTORE_DATA_DIR, RESTORE_SECRETS_DIR; ADR-0055, issue #261). The saved
# Secrets go in before the release, so it reuses the old passwords and token
# PINs; the release starts without the control plane and the private ACME CA;
# restore.sh then loads the database, both tokens, the recordings and the
# Keycloak data. install_chart's own upgrade afterwards starts everything.
restore_backup() {
  # A rerun after a restore that finished goes on as a normal run.
  if [[ -f "$STATE_DIR/restore-done" ]]; then RESTORED=1; return 0; fi
  "$HELM" status "$RELEASE" --namespace "$RELEASE_NS" >/dev/null 2>&1 \
    && die "RESTORE_DATA_DIR: this host already has an installation; restore only into a new host or after UNINSTALL=1 UNINSTALL_DATA=1"
  # Marks a restore in progress: a rerun without RESTORE_* must not start
  # the control plane on the empty database a failed restore leaves.
  : > "$STATE_DIR/restore-incomplete"
  local env=(RELEASE="$RELEASE" RELEASE_NS="$RELEASE_NS" CP_NS="$CP_NS" DP_NS="$DP_NS" IDP_NS="$IDP_NS" KUBECTL=kubectl)
  log "restore: Secrets from $RESTORE_SECRETS_DIR"
  env "${env[@]}" "$BACKUP_DIR/restore.sh" secrets "$RESTORE_SECRETS_DIR" \
    || die "restore of the Secrets failed; remove the partial installation with UNINSTALL=1 UNINSTALL_DATA=1 and run the restore again"
  log "restore: installing the release with the control plane and the private ACME CA stopped"
  "$HELM" upgrade --install "$RELEASE" "$CHART" --namespace "$RELEASE_NS" --create-namespace "$@" \
    --set controlplane.replicas=0 --set acmeCA.replicas=0 --timeout "$TIMEOUT" >/dev/null
  kubectl -n "$CP_NS" rollout status statefulset/zeroray-postgresql --timeout "$TIMEOUT" >/dev/null
  log "restore: database, keys, recordings and Keycloak data from $RESTORE_DATA_DIR"
  env "${env[@]}" "$BACKUP_DIR/restore.sh" data "$RESTORE_DATA_DIR" \
    || die "restore of the data failed; remove the partial installation with UNINSTALL=1 UNINSTALL_DATA=1 and run the restore again"
  : > "$STATE_DIR/restore-done"
  rm -f "$STATE_DIR/restore-incomplete"
  RESTORED=1
}

# The break-glass token is a System Administrator credential without MFA:
# it exists only while this script configures the installation (ADR-0058).
# The chart carries generated keys forward even when they are switched off,
# so the key is deleted from the Secret before each run (a fresh token every
# run) and after it.
drop_break_glass_key() {
  kubectl -n "$CP_NS" patch secret zeroray-generated --type=json \
    -p '[{"op":"remove","path":"/data/break-glass-token"}]' >/dev/null 2>&1 || true
}
enable_break_glass() {
  drop_break_glass_key
  BREAK_GLASS=true
  BREAK_GLASS_LIVE=1
  install_chart
}
disable_break_glass() {
  rm -f "${STATE_DIR:?}/admin-auth.header"
  BREAK_GLASS=false
  install_chart
  drop_break_glass_key
  BREAK_GLASS_LIVE=""
}

# --- Admin API over a port-forward ---------------------------------------

secret_value() { kubectl -n "$CP_NS" get secret zeroray-generated -o jsonpath="{.data.$1}" | base64 -d; }

start_admin_api() {
  kubectl -n "$CP_NS" get secret zeroray-controlplane-api-tls -o jsonpath='{.data.tls\.crt}' | base64 -d > "$STATE_DIR/controlplane-ca.crt"
  kubectl -n "$CP_NS" port-forward svc/zeroray-controlplane :443 </dev/null >"$STATE_DIR/pf.log" 2>&1 &
  PORT_FORWARD_PID=$!
  local i
  ADMIN_LOCAL_PORT=""
  for (( i = 0; i < 30; i++ )); do
    ADMIN_LOCAL_PORT=$(sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9]*\) .*/\1/p' "$STATE_DIR/pf.log" | head -n1)
    [[ -n "$ADMIN_LOCAL_PORT" ]] && break
    sleep 1
  done
  [[ -n "$ADMIN_LOCAL_PORT" ]] || die "no port-forward to the Admin API"
  if [[ ! -s "$STATE_DIR/admin-auth.header" ]]; then
    ( umask 077; printf 'Authorization: Bearer %s\n' "$(secret_value break-glass-token)" > "$STATE_DIR/admin-auth.header" )
    grep -q 'Bearer .\{20,\}' "$STATE_DIR/admin-auth.header" || die "no break-glass token in Secret $CP_NS/zeroray-generated"
  fi
}
stop_admin_api() {
  if [[ -n "$PORT_FORWARD_PID" ]]; then kill "$PORT_FORWARD_PID" 2>/dev/null || true; PORT_FORWARD_PID=""; fi
}

# call <header file> <method> <path> [body [content type [if-match]]]:
# prints the response body; on an HTTP error it logs the status and the
# problem document (error bodies carry no token) and fails.
call() {
  local out code
  out=$(mktemp "${STATE_DIR:?}/resp.XXXXXX")
  local args=(-sS -o "$out" -w '%{http_code}' --max-time 30 --cacert "$STATE_DIR/controlplane-ca.crt" -H "@$1" -X "$2")
  [[ $# -ge 4 ]] && args+=(-H "Content-Type: ${5:-application/json}" --data-binary "$4")
  [[ $# -ge 6 ]] && args+=(-H "If-Match: $6")
  code=$(curl "${args[@]}" "https://localhost:$ADMIN_LOCAL_PORT/api/admin/v1$3") || code=000
  if [[ "$code" != 2* ]]; then
    log "$2 $3 -> HTTP $code: $(head -c 600 "$out")"
    rm -f "$out"
    return 1
  fi
  cat "$out"
  rm -f "$out"
}
admin() { call "$STATE_DIR/admin-auth.header" "$@"; }
etag_of() {
  curl -sS -D - -o /dev/null --max-time 30 --cacert "$STATE_DIR/controlplane-ca.crt" -H "@$STATE_DIR/admin-auth.header" \
    "https://localhost:$ADMIN_LOCAL_PORT/api/admin/v1$1" | tr -d '\r' | sed -n 's/^[Ee][Tt][Aa][Gg]: //p'
}

# --- configuration through the Admin API ----------------------------------

register_idp() {
  start_admin_api
  IDP_ID=$(admin GET /identity-providers | python3 -c 'import json,sys; print(next((p["id"] for p in json.load(sys.stdin)["items"] if p["issuer"] == sys.argv[1]), ""))' "$OIDC_ISSUER")
  if [[ -z "$IDP_ID" ]]; then
    log "identity provider: bundled Keycloak ($OIDC_ISSUER)"
    ( umask 077
      kubectl -n "$CP_NS" get secret zeroray-controlplane-oidc -o json | python3 -c '
import base64, json, sys
d = {k: base64.b64decode(v).decode() for k, v in json.load(sys.stdin)["data"].items()}
json.dump({"display_name": "Keycloak", "type": "keycloak", "issuer": sys.argv[1],
           "client_id": d["client-id"], "client_secret": d["client-secret"]}, sys.stdout)' "$OIDC_ISSUER" > "$STATE_DIR/idp.tmp" )
    IDP_ID=$(admin POST /identity-providers "@$STATE_DIR/idp.tmp" | json 'd["id"]') || die "identity provider refused"
    rm -f "$STATE_DIR/idp.tmp"
  fi
  stop_admin_api
}

# Admin login (ADR-0044): the realm client is also the provider's admin
# client (its redirect URIs include the admin callback), the realm group
# zeroray-admins maps to System Administrator and the group
# zeroray-policy-admins to Policy Administrator. The roles stay apart
# (separation of duties, section 5.9): a System Administrator cannot edit
# policies, so put the people who write policies in the second group.
enable_admin_login() {
  start_admin_api
  local idp
  idp=$(admin GET "/identity-providers/$IDP_ID") || die "cannot read the identity provider"
  if [[ "$(json 'd.get("admin_client") and "yes" or ""' <<<"$idp")" != "yes" ]]; then
    log "admin login: admin client on the identity provider"
    ( umask 077
      kubectl -n "$CP_NS" get secret zeroray-controlplane-oidc -o json | python3 -c '
import base64, json, sys
d = {k: base64.b64decode(v).decode() for k, v in json.load(sys.stdin)["data"].items()}
json.dump({"admin_client": {"client_id": d["client-id"], "client_secret": d["client-secret"]}}, sys.stdout)' > "$STATE_DIR/idp.tmp" )
    admin PATCH "/identity-providers/$IDP_ID" "@$STATE_DIR/idp.tmp" application/merge-patch+json "$(json 'd["etag"]' <<<"$idp")" >/dev/null \
      || die "admin client refused"
    rm -f "$STATE_DIR/idp.tmp"
  fi
  if [[ -z "$(admin GET /admin-role-mappings | python3 -c 'import json,sys; print("".join(m["id"] for m in json.load(sys.stdin).get("items", []) if m.get("group_id") == "zeroray-admins" and m.get("idp_id") == sys.argv[1]))' "$IDP_ID")" ]]; then
    log "admin login: realm group zeroray-admins -> System Administrator"
    admin POST /admin-role-mappings \
      "$(printf '{"idp_id":"%s","group_id":"zeroray-admins","group_display_name":"zeroray-admins","role":"System Administrator"}' "$IDP_ID")" >/dev/null \
      || die "admin role mapping refused"
  fi
  if [[ -z "$(admin GET /admin-role-mappings | python3 -c 'import json,sys; print("".join(m["id"] for m in json.load(sys.stdin).get("items", []) if m.get("group_id") == "zeroray-policy-admins" and m.get("idp_id") == sys.argv[1]))' "$IDP_ID")" ]]; then
    log "admin login: realm group zeroray-policy-admins -> Policy Administrator"
    admin POST /admin-role-mappings \
      "$(printf '{"idp_id":"%s","group_id":"zeroray-policy-admins","group_display_name":"zeroray-policy-admins","role":"Policy Administrator"}' "$IDP_ID")" >/dev/null \
      || die "admin role mapping refused"
  fi
  stop_admin_api
}

# Second step of the install (install.md step 2): data plane join token and
# edge link.
enable_edge() {
  if [[ -s "$STATE_DIR/join-ca-fingerprint" ]] && kubectl -n "$DP_NS" get secret zeroray-dataplane-join >/dev/null 2>&1; then return 0; fi
  log "edge: data plane join token and edge link"
  kubectl -n "$CP_NS" exec deploy/zeroray-controlplane -c controlplane -- \
    /usr/local/bin/controlplane pki trust-bundle -fingerprint > "$STATE_DIR/join-ca-fingerprint"
  [[ "$(cat "$STATE_DIR/join-ca-fingerprint")" =~ ^[0-9a-f]{64}$ ]] || die "unexpected CA fingerprint output"
  start_admin_api
  ( umask 077; admin POST /enrollment-tokens '{"kind":"dataplane","description":"single-node install","expires_in_seconds":31536000}' \
      | json 'd["token"]' > "$STATE_DIR/join.tmp" )
  stop_admin_api
  kubectl -n "$DP_NS" create secret generic zeroray-dataplane-join --from-file=token="$STATE_DIR/join.tmp" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  rm -f "$STATE_DIR/join.tmp"
  install_chart
}

wait_dataplane() {
  kubectl -n "$DP_NS" rollout status deployment/zeroray-dataplane --timeout "$TIMEOUT" >/dev/null
  kubectl -n "$DP_NS" get secret zeroray-dataplane-tls -o jsonpath='{.data.tls\.crt}' | base64 -d > "$STATE_DIR/dataplane-ca.crt"
  [[ -s "$STATE_DIR/dataplane-ca.crt" ]] || die "no data plane certificate in Secret zeroray-dataplane-tls"
}

# --- Keycloak --------------------------------------------------------------

# The admin console is not published; it runs on a port-forward
# (http://localhost:8080/admin/). Its master realm login must stay there too.
keycloak_admin_console() {
  # shellcheck disable=SC2016 # expanded inside the pod
  kubectl -n "$IDP_NS" exec deploy/zeroray-keycloak -- /bin/sh -ec '
    c=$(mktemp); trap "rm -f $c" EXIT
    kc=/opt/keycloak/bin/kcadm.sh
    $kc config credentials --config "$c" --server http://localhost:8080 --realm master \
      --user "$KC_BOOTSTRAP_ADMIN_USERNAME" --password "$KC_BOOTSTRAP_ADMIN_PASSWORD" >/dev/null
    $kc update realms/master --config "$c" -s attributes.frontendUrl=http://localhost:8080' >/dev/null \
    || log "warning: could not set the master realm frontend URL (Keycloak admin console login may go to the public host)"
}

# The realm's second step accepts a TOTP code or a security key (WebAuthn,
# amr "hwk"); UPDATE_PASSWORD makes temporary passwords work. Idempotent.
# A fresh realm already comes this way from the chart
# (keycloak.bundled.secondFactor, zeroray.kc.withSecondFactor); this keeps
# realms imported by an older installation and a changed SECOND_FACTOR in
# line. Keep the two aligned.
keycloak_realm_mfa() {
  kubectl -n "$IDP_NS" exec -i deploy/zeroray-keycloak -- env REALM="$REALM" FIRST="$SECOND_FACTOR" DISPLAY_NAME="$REALM_DISPLAY_NAME" DISPLAY_NAME_SET="$REALM_DISPLAY_NAME_SET" /bin/bash -e >"$STATE_DIR/keycloak-realm.log" 2>&1 <<'SH' \
    || { tail -n 20 "$STATE_DIR/keycloak-realm.log" >&2; die "could not configure the second factor and the password-grant block in realm $REALM (Keycloak, output above and in $STATE_DIR/keycloak-realm.log); MFA is not enforced until a rerun succeeds"; }
c=$(mktemp); trap 'rm -f "$c"' EXIT
k() { /opt/keycloak/bin/kcadm.sh "$@" --config "$c"; }
k config credentials --server http://localhost:8080 --realm master \
  --user "$KC_BOOTSTRAP_ADMIN_USERNAME" --password "$KC_BOOTSTRAP_ADMIN_PASSWORD"
R="-r $REALM"
# Second-factor enrolment is driven by the browser flow (setup subflow
# below), not by default required actions: a default action is set only on
# user creation, while the flow also catches a user who has removed every
# second factor.
for a in "webauthn-register:Webauthn Register" "CONFIGURE_TOTP:Configure OTP" "UPDATE_PASSWORD:Update Password" "delete_credential:Delete Credential"; do
  id=${a%%:*} name=${a#*:} default=false
  k get "authentication/required-actions/$id" $R >/dev/null 2>&1 \
    || k create authentication/register-required-action $R -s providerId="$id" -s name="$name"
  k update "authentication/required-actions/$id" $R -s alias="$id" -s providerId="$id" -s name="$name" \
    -s enabled=true -s defaultAction="$default"
done
F="authentication/flows/zeroray%20browser%20otp/executions"
ex() { k get "$F" $R --fields id,providerId --format csv --noquotes | grep ",$1\$" | cut -d, -f1; }
[[ -n "$(ex webauthn-authenticator)" ]] || k create "$F/execution" $R -s provider=webauthn-authenticator
wid=$(ex webauthn-authenticator)
k get "$F" $R --fields providerId,authenticationConfig --format csv --noquotes \
  | grep -q '^webauthn-authenticator,.\+' \
  || k create "authentication/executions/$wid/config" $R -s alias="amr hwk" \
       -s 'config."default.reference.value"=hwk' -s 'config."default.reference.maxAge"=36000'
# The alternative with the lower priority is the one a user with a single
# second factor is guided to; a user with both may be asked for the one
# registered first, and "Try another way" offers the other. Updating a
# requirement without a priority reorders the flow.
otp_prio=10 webauthn_prio=20
[[ "$FIRST" != webauthn ]] || { otp_prio=20 webauthn_prio=10; }
k update "$F" $R -b "{\"id\":\"$(ex conditional-user-configured)\",\"requirement\":\"REQUIRED\",\"priority\":0}"
k update "$F" $R -b "{\"id\":\"$(ex auth-otp-form)\",\"requirement\":\"ALTERNATIVE\",\"priority\":$otp_prio}"
k update "$F" $R -b "{\"id\":\"$wid\",\"requirement\":\"ALTERNATIVE\",\"priority\":$webauthn_prio}"
# The subflow above runs only for users who have a second factor
# (conditional-user-configured), so a user without one, a new user or one who
# deleted their only key, would finish the login with the password alone.
# The setup subflow runs when no second factor was used in this login and
# makes the user set one up before the login completes: a REQUIRED
# authenticator the user has not configured adds its required action. The
# default factor is FIRST; users with the alternative role (zeroray-totp
# when FIRST is webauthn, zeroray-security-key when it is totp) set up the
# other one, for example a user without a security key.
P="authentication/flows/zeroray%20browser%20forms/executions"
pex() { k get "$P" $R --fields id,displayName,level --format csv --noquotes | grep ",$1,$2\$" | cut -d, -f1; }
k update "$P" $R -b "{\"id\":\"$(pex 'zeroray browser otp' 0)\",\"requirement\":\"CONDITIONAL\",\"priority\":20}"
k get roles/zeroray-totp $R >/dev/null 2>&1 || k create roles $R -s name=zeroray-totp \
  -s 'description=Sets up an authenticator app (TOTP) instead of a security key when security keys are the default.'
k get roles/zeroray-security-key $R >/dev/null 2>&1 || k create roles $R -s name=zeroray-security-key \
  -s 'description=Sets up a security key instead of an authenticator app when TOTP is the default.'
alt_role=zeroray-totp default_auth=webauthn-authenticator alt_auth=auth-otp-form default_ref=hwk alt_ref=otp
[[ "$FIRST" == webauthn ]] || { alt_role=zeroray-security-key default_auth=auth-otp-form alt_auth=webauthn-authenticator default_ref=otp alt_ref=hwk; }
# subflow PARENT_URL ALIAS PRIORITY: a CONDITIONAL basic subflow.
subflow() {
  local id; id=$(k get "$1" $R --fields id,displayName --format csv --noquotes | grep ",$2\$" | cut -d, -f1)
  [[ -n "$id" ]] || { k create "$1/flow" $R -s alias="$2" -s type=basic-flow -s provider=registration-page-form >/dev/null
    id=$(k get "$1" $R --fields id,displayName --format csv --noquotes | grep ",$2\$" | cut -d, -f1); }
  k update "$1" $R -b "{\"id\":\"$id\",\"requirement\":\"CONDITIONAL\",\"priority\":$3}"
}
# step FLOW_URL PROVIDER PRIORITY [CONFIG_ALIAS CONFIG_JSON]: a REQUIRED execution,
# other authenticators in the flow removed, its config kept up to date.
step() {
  local id cfg
  id=$(k get "$1" $R --fields id,providerId --format csv --noquotes | grep ",$2\$" | cut -d, -f1)
  [[ -n "$id" ]] || { k create "$1/execution" $R -s provider="$2" >/dev/null
    id=$(k get "$1" $R --fields id,providerId --format csv --noquotes | grep ",$2\$" | cut -d, -f1); }
  k update "$1" $R -b "{\"id\":\"$id\",\"requirement\":\"REQUIRED\",\"priority\":$3}"
  [[ -n "${4:-}" ]] || return 0
  cfg=$(k get "$1" $R --fields providerId,authenticationConfig --format csv --noquotes | grep "^$2," | cut -d, -f2)
  if [[ -n "$cfg" ]]; then k update "authentication/config/$cfg" $R -b "{\"id\":\"$cfg\",\"alias\":\"$4\",\"config\":$5}"
  else k create "authentication/executions/$id/config" $R -b "{\"alias\":\"$4\",\"config\":$5}" >/dev/null; fi
}
# auth FLOW_URL PROVIDER: the flow's one authenticator.
auth() {
  local x others
  # The wanted factor first: deleting the other one first would leave the
  # subflow as condition plus Allow access for a moment, and a password-only
  # login then would get the factor's amr value (fail open).
  step "$1" "$2" 10
  others=$(k get "$1" $R --fields id,providerId --format csv --noquotes | grep -E ',(webauthn-authenticator|auth-otp-form)$' | grep -v ",$2\$" | cut -d, -f1 || true)
  [[ -n "$others" ]] || return 0
  # A factor swap: Allow access goes before the old factor, so it never
  # follows the wrong factor or stands alone; the allow-access step below
  # adds it again with the new factor's amr value (issue #169).
  for x in $(k get "$1" $R --fields id,providerId --format csv --noquotes | grep ',allow-access-authenticator$' | cut -d, -f1 || true); do
    k delete "authentication/executions/$x" $R
  done
  for x in $others; do
    k delete "authentication/executions/$x" $R
  done
}
S="zeroray browser second factor setup"
subflow "$P" "$S" 30
FS="authentication/flows/zeroray%20browser%20second%20factor%20setup/executions"
step "$FS" conditional-credential 0 "no second factor used" '{"credentials":"otp##webauthn","included":"false"}'
subflow "$FS" "zeroray second factor setup default" 10
subflow "$FS" "zeroray second factor setup alternative" 20
FD="authentication/flows/zeroray%20second%20factor%20setup%20default/executions"
FA="authentication/flows/zeroray%20second%20factor%20setup%20alternative/executions"
step "$FD" conditional-user-role 0 "without the alternative role" "{\"condUserRole\":\"$alt_role\",\"negate\":\"true\"}"
step "$FA" conditional-user-role 0 "with the alternative role" "{\"condUserRole\":\"$alt_role\",\"negate\":\"false\"}"
auth "$FD" "$default_auth"
auth "$FA" "$alt_auth"
# After the factor, allow access records its amr value: the login that sets
# up a key or TOTP counts as a second factor (issue #169). Keycloak issues
# the code only after the required action has registered the key or
# accepted a code from the new authenticator; a required action alone adds
# nothing to amr.
step "$FD" allow-access-authenticator 20 "amr setup default" "{\"default.reference.value\":\"$default_ref\",\"default.reference.maxAge\":\"36000\"}"
step "$FA" allow-access-authenticator 20 "amr setup alternative" "{\"default.reference.value\":\"$alt_ref\",\"default.reference.maxAge\":\"36000\"}"
# The direct grant (password grant) bypasses the browser flow: with a public
# client such as admin-cli a password alone yields a token, and with
# manage-account that token can delete the user's security key. No component
# uses it in this realm, so the realm's direct grant flow only denies access
# and no client allows direct access grants.
DG="zeroray direct grant denied"
k get "authentication/flows/zeroray%20direct%20grant%20denied/executions" $R >/dev/null 2>&1 \
  || k create authentication/flows $R -s alias="$DG" -s providerId=basic-flow -s topLevel=true -s builtIn=false \
       -s description="Password grants are refused; users log in through the browser with a second factor." >/dev/null
step "authentication/flows/zeroray%20direct%20grant%20denied/executions" deny-access-authenticator 0
k update "realms/$REALM" -s directGrantFlow="$DG"
for cid in $(k get clients $R --fields id,directAccessGrantsEnabled --format csv --noquotes | grep ',true$' | cut -d, -f1); do
  k update "clients/$cid" $R -s directAccessGrantsEnabled=false
done
# Security keys as the second factor: an external authenticator
# (cross-platform), so browsers do not offer to save a platform passkey
# (Apple Passwords) instead, and a touch without the key's PIN, since the
# password is the first factor.
k update "realms/$REALM" -s webAuthnPolicyRpEntityName="ZeroRay" -s webAuthnPolicyRpId="" \
  -s webAuthnPolicyAuthenticatorAttachment=cross-platform -s webAuthnPolicyUserVerificationRequirement=discouraged
# The name the login pages show (issue #167): the chart sets it on a new
# realm (keycloak.bundled.realmDisplayName); a realm imported by an earlier
# installation still carries the test fixture's wording. A name an operator
# gave the realm in the console stays unless REALM_DISPLAY_NAME is set.
current=$(k get "realms/$REALM" --fields displayName --format csv --noquotes 2>/dev/null || true)
if [[ -n "$DISPLAY_NAME_SET" || -z "$current" || "$current" == *"fixture data only"* ]]; then
  k update "realms/$REALM" -s "displayName=$DISPLAY_NAME"
fi
# A first login with a new password and a key registration takes longer
# than Keycloak's default 5 minutes per step (expired_code, flow restarted).
k update "realms/$REALM" -s accessCodeLifespanUserAction=900
# The group whose members get Policy Administrator (enable_admin_login);
# the test realm has none.
k get groups $R --fields name --format csv --noquotes | grep -qx zeroray-policy-admins \
  || k create groups $R -s name=zeroray-policy-admins >/dev/null
# The realm's users need the default roles (account console: view-profile,
# manage-account); users imported from the test realm have none.
first=0
while :; do
  page=$(k get users $R -o "$first" -l 100 --fields id --format csv --noquotes)
  [[ -n "$page" ]] || break
  for uid in $page; do k add-roles $R --uid "$uid" --rolename "default-roles-$REALM"; done
  first=$((first + 100))
done
# Users who have not set up a second factor yet lose a pending
# second-factor required action (the realm's test users carry CONFIGURE_TOTP
# from the import), so the setup subflow picks the factor at their next
# login. Only when the setting is new or changed (realm attribute).
done_for=$(k get "realms/$REALM" --fields 'attributes(zeroraySecondFactor)' --format csv --noquotes 2>/dev/null || true)
if [[ "$done_for" != "$FIRST" ]]; then
  first=0
  while :; do
    page=$(k get users $R -o "$first" -l 100 --fields id --format csv --noquotes)
    [[ -n "$page" ]] || break
    for uid in $page; do
      ! k get "users/$uid/credentials" $R --fields type --format csv --noquotes | grep -qE '^(otp|webauthn)$' || continue
      actions=$(k get "users/$uid" $R --fields requiredActions --format csv --noquotes)
      [[ ",$actions," == *,CONFIGURE_TOTP,* || ",$actions," == *,webauthn-register,* ]] || continue
      # The other actions (for example UPDATE_PASSWORD) stay.
      list=""
      IFS=, read -ra have <<<"$actions"
      for x in "${have[@]}"; do [[ "$x" == CONFIGURE_TOTP || "$x" == webauthn-register ]] || list="$list${list:+,}\"$x\""; done
      k update "users/$uid" $R -s "requiredActions=[$list]"
    done
    first=$((first + 100))
  done
  k update "realms/$REALM" -s "attributes.\"zeroraySecondFactor\"=$FIRST"
fi
SH
}

# --- front ------------------------------------------------------------------

# Traefik on ports 80 and 443 with Let's Encrypt (HTTP-01). It terminates
# TLS for the portal, the web applications, the admin UI and Keycloak, and
# passes tunnel.<DOMAIN> through unchanged so rays keep mutual TLS
# with the data plane. In-cluster DNS sends keycloak.<DOMAIN> and
# tunnel.<DOMAIN> to the front too, so the front is the only peer of the
# data plane's public port. The in-cluster hops are verified against the
# component certificates (ConfigMap front-backend-ca); the data plane takes
# the client address from the front's X-Forwarded-For (ADR-0059).
install_front() {
  # Routers take the own certificate (the default certificate of the TLS
  # store) or one from Let's Encrypt over HTTP-01.
  local tls_router='{certResolver: le}' acme_args
  acme_args=$'            - --certificatesresolvers.le.acme.storage=/data/acme.json\n            - --certificatesresolvers.le.acme.httpchallenge.entrypoint=web'
  if [[ -n "$TLS_CERT_FILE" ]]; then
    tls_router='{}'
    acme_args=""
    log "front: Traefik with the own certificate on ports 80 and 443"
  else
    log "front: Traefik with Let's Encrypt on ports 80 and 443"
  fi
  ( umask 077
    kubectl -n "$DP_NS" get secret zeroray-dataplane-tls -o jsonpath='{.data.tls\.crt}' | base64 -d > "$STATE_DIR/dataplane-ca.crt"
    kubectl -n "$CP_NS" get secret zeroray-controlplane-api-tls -o jsonpath='{.data.tls\.crt}' | base64 -d > "$STATE_DIR/controlplane-ca.crt" )
  [[ -s "$STATE_DIR/dataplane-ca.crt" && -s "$STATE_DIR/controlplane-ca.crt" ]] || die "component certificates missing (Secrets zeroray-dataplane-tls, zeroray-controlplane-api-tls)"
  local hosts=("portal.$DOMAIN") h r a
  for a in $APPS; do
    case "${a#*=}" in http://*|https://*|https+noverify://*) hosts+=("${a%%=*}.$DOMAIN") ;; esac
  done
  local dyn="$STATE_DIR/front-dynamic.yaml"
  {
    echo "tcp:"
    echo "  routers:"
    echo "    tunnel:"
    echo "      rule: \"HostSNI(\`tunnel.$DOMAIN\`)\""
    echo "      entryPoints: [websecure]"
    echo "      service: tunnel"
    echo "      tls: {passthrough: true}"
    echo "  services:"
    echo "    tunnel:"
    echo "      loadBalancer:"
    echo "        servers: [{address: \"zeroray-dataplane.$DP_NS.svc:443\"}]"
    echo "http:"
    echo "  routers:"
    echo "    keycloak:"
    # The Keycloak admin console stays off the internet (port-forward).
    echo "      rule: \"Host(\`keycloak.$DOMAIN\`) && !PathPrefix(\`/admin\`)\""
    echo "      entryPoints: [websecure]"
    echo "      service: keycloak"
    echo "      tls: $tls_router"
    # Keycloak sends its root to the admin console on its admin URL (the
    # port-forward, http://localhost:8080/admin/; issue #166): the root goes
    # to the realm's account page on the public host instead.
    echo "    keycloak-root:"
    echo "      rule: \"Host(\`keycloak.$DOMAIN\`) && Path(\`/\`)\""
    echo "      priority: 10000"
    echo "      entryPoints: [websecure]"
    echo "      service: keycloak"
    echo "      middlewares: [keycloak-root]"
    echo "      tls: $tls_router"
    echo "    admin:"
    echo "      rule: \"Host(\`$ADMIN_HOST\`)\""
    echo "      entryPoints: [websecure]"
    echo "      service: admin"
    [[ -z "$ADMIN_ALLOW" ]] || echo "      middlewares: [admin-allow]"
    echo "      tls: $tls_router"
    for h in "${hosts[@]}"; do
      r=${h%%.*}
      echo "    dp-$r:"
      echo "      rule: \"Host(\`$h\`)\""
      echo "      entryPoints: [websecure]"
      echo "      service: dp-$r"
      echo "      middlewares: [no-front-headers]"
      echo "      tls: $tls_router"
    done
    # Traefik adds X-Forwarded-Server (its pod name) and friends, which the
    # data plane would pass on; some targets refuse an unknown host there.
    echo "  middlewares:"
    echo "    keycloak-root:"
    echo "      redirectRegex:"
    echo "        regex: \"^https?://[^/]+/?([?].*)?\$\""
    echo "        replacement: \"$KEYCLOAK_ACCOUNT_URL\""
    echo "    no-front-headers:"
    echo "      headers:"
    echo "        customRequestHeaders:"
    echo "          X-Forwarded-Server: \"\""
    echo "          X-Forwarded-Port: \"\""
    echo "          X-Real-Ip: \"\""
    if [[ -n "$ADMIN_ALLOW" ]]; then
      echo "    admin-allow:"
      echo "      ipAllowList:"
      echo "        sourceRange: [$(sed 's/[^,]*/"&"/g; s/,/, /g' <<<"$ADMIN_ALLOW")]"
    fi
    echo "  services:"
    echo "    keycloak:"
    echo "      loadBalancer:"
    echo "        servers: [{url: \"http://zeroray-keycloak.$IDP_NS.svc:8080\"}]"
    echo "    admin:"
    echo "      loadBalancer:"
    echo "        serversTransport: admin"
    echo "        servers: [{url: \"https://zeroray-controlplane.$CP_NS.svc:443\"}]"
    for h in "${hosts[@]}"; do
      r=${h%%.*}
      echo "    dp-$r:"
      echo "      loadBalancer:"
      echo "        serversTransport: dp-$r"
      echo "        servers: [{url: \"https://zeroray-dataplane.$DP_NS.svc:443\"}]"
    done
      echo "  serversTransports:"
    echo "    admin:"
    echo "      serverName: \"zeroray-controlplane.$CP_NS.svc\""
    echo "      rootCAs: [/backend-ca/controlplane.crt]"
    for h in "${hosts[@]}"; do
      r=${h%%.*}
      echo "    dp-$r:"
      echo "      serverName: \"$h\""
      echo "      rootCAs: [/backend-ca/dataplane.crt]"
    done
    if [[ -n "$TLS_CERT_FILE" ]]; then
      echo "tls:"
      echo "  certificates:"
      echo "    - {certFile: /tls/tls.crt, keyFile: /tls/tls.key}"
      echo "  stores:"
      echo "    default:"
      echo "      defaultCertificate: {certFile: /tls/tls.crt, keyFile: /tls/tls.key}"
    fi
  } > "$dyn"
  kubectl create namespace "$FRONT_NS" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  # The front binds the node's ports 80 and 443 with hostPort, which the
  # restricted and baseline Pod Security levels forbid; everything else in
  # the pod meets restricted, which warn and audit still report (ADR-0058).
  kubectl label namespace "$FRONT_NS" pod-security.kubernetes.io/enforce=privileged \
    pod-security.kubernetes.io/warn=restricted pod-security.kubernetes.io/audit=restricted --overwrite >/dev/null
  kubectl -n "$FRONT_NS" create configmap front-dynamic --from-file=dynamic.yaml="$dyn" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  if [[ -n "$TLS_CERT_FILE" ]]; then
    kubectl -n "$FRONT_NS" create secret tls front-tls --cert="$TLS_CERT_FILE" --key="$TLS_KEY_FILE" \
      --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  else
    kubectl -n "$FRONT_NS" delete secret front-tls --ignore-not-found >/dev/null
  fi
  kubectl -n "$FRONT_NS" create configmap front-backend-ca --from-file=dataplane.crt="$STATE_DIR/dataplane-ca.crt" \
    --from-file=controlplane.crt="$STATE_DIR/controlplane-ca.crt" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  # Traefik's file watcher misses ConfigMap updates (the kubelet swaps a
  # symlink): a checksum annotation rolls the pod when the routes change.
  local dyn_sum
  dyn_sum=$(cat "$dyn" "$STATE_DIR/dataplane-ca.crt" "$STATE_DIR/controlplane-ca.crt" ${TLS_CERT_FILE:+"$TLS_CERT_FILE"} | sha256sum | cut -d' ' -f1)
  # Nothing else may own the node's ports 80 and 443.
  local taken
  taken=$(kubectl get services -A -o json | python3 -c '
import json, sys
for s in json.load(sys.stdin)["items"]:
    if s["spec"].get("type") == "LoadBalancer" and s["metadata"]["namespace"] != sys.argv[1] \
            and any(p.get("port") in (80, 443) for p in s["spec"].get("ports", [])):
        print("%s/%s" % (s["metadata"]["namespace"], s["metadata"]["name"]))' "$FRONT_NS")
  [[ -z "$taken" ]] || die "LoadBalancer Services already use ports 80 or 443: $taken (remove them; the front needs both ports)"
  # A LoadBalancer Service of an earlier version: K3s ServiceLB masquerades
  # (its svclb pod is the peer), and it holds the host ports.
  if [[ "$(kubectl -n "$FRONT_NS" get service front -o jsonpath='{.spec.type}' 2>/dev/null)" == LoadBalancer ]]; then
    kubectl -n "$FRONT_NS" delete service front --wait >/dev/null
  fi
  # hostPort: the CNI portmap plugin DNATs ports 80 and 443 to the pod and
  # keeps the source address, so the front (admin allowlist, the
  # X-Forwarded-For it sends to the data plane) sees the real client. K3s
  # ServiceLB would hand it the address of its svclb pod instead.
  kubectl -n "$FRONT_NS" apply -f - >/dev/null <<YAML
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: front-acme
spec:
  accessModes: ["ReadWriteOnce"]
  resources:
    requests:
      storage: 64Mi
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: front
spec:
  replicas: 1
  strategy:
    type: Recreate
  selector:
    matchLabels:
      app: zeroray-front
  template:
    metadata:
      labels:
        app: zeroray-front
      annotations:
        zeroray.io/front-dynamic-sha256: "$dyn_sum"
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
        fsGroup: 65532
        fsGroupChangePolicy: OnRootMismatch
        seccompProfile:
          type: RuntimeDefault
      # Traefik ignores an ACME store that is group-readable, and fsGroup
      # leaves files on the volume group-writable.
      initContainers:
        - name: acme-store-mode
          image: $FRONT_IMAGE
          imagePullPolicy: $PULL_POLICY
          command: ["/bin/sh", "-c", "touch /data/acme.json && chmod 600 /data/acme.json"]
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          volumeMounts:
            - name: acme
              mountPath: /data
      containers:
        - name: traefik
          image: $FRONT_IMAGE
          imagePullPolicy: $PULL_POLICY
          args:
            - --entrypoints.web.address=:8000
            - --entrypoints.web.http.redirections.entrypoint.to=:443
            - --entrypoints.web.http.redirections.entrypoint.scheme=https
            - --entrypoints.websecure.address=:8443
$acme_args
            - --providers.file.filename=/config/dynamic.yaml
            - --providers.file.watch=true
            - --ping=true
            - --ping.entrypoint=web
            - --log.level=INFO
            - --global.sendanonymoususage=false
            - --global.checknewversion=false
          ports:
            - name: web
              containerPort: 8000
              hostPort: 80
            - name: websecure
              containerPort: 8443
              hostPort: 443
          readinessProbe:
            httpGet:
              path: /ping
              port: 8000
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          volumeMounts:
            - name: acme
              mountPath: /data
            - name: config
              mountPath: /config
              readOnly: true
            - name: backend-ca
              mountPath: /backend-ca
              readOnly: true
            - name: tls
              mountPath: /tls
              readOnly: true
      volumes:
        - name: acme
          persistentVolumeClaim:
            claimName: front-acme
        - name: config
          configMap:
            name: front-dynamic
        - name: backend-ca
          configMap:
            name: front-backend-ca
        # The own certificate (TLS_CERT_FILE); absent with Let's Encrypt.
        - name: tls
          secret:
            secretName: front-tls
            optional: true
---
apiVersion: v1
kind: Service
metadata:
  name: front
spec:
  # In-cluster only: CoreDNS sends keycloak.<domain> and tunnel.<domain>
  # here. Browsers and rays arrive on the pod's host ports.
  type: ClusterIP
  selector:
    app: zeroray-front
  ports:
    - name: web
      port: 80
      targetPort: 8000
    - name: websecure
      port: 443
      targetPort: 8443
YAML
  # K3s's CoreDNS reads *.override from ConfigMap kube-system/coredns-custom;
  # only this installation's key is set, other keys stay.
  local rules
  rules=$(printf 'rewrite stop name exact keycloak.%s front.%s.svc.cluster.local answer auto\nrewrite stop name exact tunnel.%s front.%s.svc.cluster.local answer auto\n' \
    "$DOMAIN" "$FRONT_NS" "$DOMAIN" "$FRONT_NS")
  kubectl -n kube-system get configmap coredns-custom >/dev/null 2>&1 \
    || kubectl -n kube-system create configmap coredns-custom >/dev/null
  kubectl -n kube-system patch configmap coredns-custom --type=merge \
    -p "$(python3 -c 'import json,sys; print(json.dumps({"data": {sys.argv[2]: sys.argv[1]}}))' "$rules" "$COREDNS_KEY")" >/dev/null
  kubectl -n kube-system rollout restart deployment/coredns >/dev/null
  kubectl -n kube-system rollout status deployment/coredns --timeout "$TIMEOUT" >/dev/null
  kubectl -n "$FRONT_NS" rollout status deployment/front --timeout "$TIMEOUT" >/dev/null
  log "front: waiting for the $([[ -n "$TLS_CERT_FILE" ]] && echo own || echo "Let's Encrypt") certificate of keycloak.$DOMAIN"
  local node_ip
  node_ip=$(kubectl get nodes -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}' | awk '{print $1}')
  local deadline=$((SECONDS + 300))
  while (( SECONDS < deadline )); do
    # Through the node's own address: a host behind NAT may not reach its
    # public address (no hairpin); the certificate must be trusted either way.
    if curl -sS -o /dev/null --max-time 10 ${TLS_CA_FILE:+--cacert "$TLS_CA_FILE"} --resolve "keycloak.$DOMAIN:443:$node_ip" "$OIDC_ISSUER" 2>/dev/null; then return 0; fi
    sleep 5
  done
  [[ -z "$TLS_CERT_FILE" ]] || die "no trusted certificate on $KEYCLOAK_URL after 5 minutes: check TLS_CERT_FILE${TLS_CA_FILE:+ against TLS_CA_FILE} and kubectl -n $FRONT_NS logs deploy/front"
  die "no trusted certificate on $KEYCLOAK_URL after 5 minutes: are ports 80 and 443 of $PUBLIC_IP forwarded to this host? See kubectl -n $FRONT_NS logs deploy/front"
}

# --- ray and applications --------------------------------------------

# One ray in its own namespace (restricted Pod Security) for targets
# the host reaches, enrolled once with a single-use token; its key stays on
# a volume. Targets in other networks get their own ray (guide).
install_ray() {
  start_admin_api
  local group
  group=$(admin GET /ray-groups | python3 -c 'import json,sys; print(next((g["id"] for g in json.load(sys.stdin)["items"] if g["name"] == sys.argv[1]), ""))' "$RAY_GROUP")
  if kubectl -n "$CONN_NS" get deploy ray >/dev/null 2>&1; then
    stop_admin_api
    [[ -n "$group" ]] || die "ray group $RAY_GROUP not found (set RAY_GROUP to the group of the existing ray)"
    echo "$group" > "$STATE_DIR/ray-group"
    # Deployments of earlier installers lack the stable host name; the
    # enrolled ray keeps its name (rename it under Rays if it names an old pod).
    kubectl -n "$CONN_NS" patch deployment ray --type=merge -p "{\"spec\":{\"template\":{\"spec\":{\"hostname\":\"$RAY_HOSTNAME\"}}}}" >/dev/null
    kubectl -n "$CONN_NS" set image deployment/ray "ray=$REGISTRY/ray:$TAG" >/dev/null
    kubectl -n "$CONN_NS" rollout status deployment/ray --timeout "$TIMEOUT" >/dev/null
    return 0
  fi
  log "ray: group $RAY_GROUP, enrollment token and Deployment"
  [[ -n "$group" ]] || group=$(admin POST /ray-groups "$(printf '{"name":"%s","description":"Ray on the ZeroRay host"}' "$RAY_GROUP")" | json 'd["id"]')
  ( umask 077; admin POST /enrollment-tokens "{\"kind\":\"ray\",\"ray_group_id\":\"$group\",\"expires_in_seconds\":3600}" > "$STATE_DIR/enroll-response.tmp" )
  stop_admin_api
  # The token and its CA fingerprints (ADR-0094, public): the ray pins
  # them at enrollment. A control plane without ca_fingerprints gives none,
  # and the ray then trusts the CA bundle it receives on first use.
  local pin
  ( umask 077; json 'd["token"]' < "$STATE_DIR/enroll-response.tmp" > "$STATE_DIR/enroll.tmp" )
  pin=$(json '",".join(d.get("ca_fingerprints") or [])' < "$STATE_DIR/enroll-response.tmp")
  rm -f "$STATE_DIR/enroll-response.tmp"
  [[ -z "$pin" || "$pin" =~ ^[0-9a-f]{64}(,[0-9a-f]{64})?$ ]] || { rm -f "$STATE_DIR/enroll.tmp"; die "unexpected ca_fingerprints in the enrollment token response"; }
  echo "$group" > "$STATE_DIR/ray-group"
  kubectl create namespace "$CONN_NS" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  kubectl label namespace "$CONN_NS" pod-security.kubernetes.io/enforce=restricted --overwrite >/dev/null
  kubectl -n "$CONN_NS" create secret generic ray-enrollment --from-file=token="$STATE_DIR/enroll.tmp" \
    ${pin:+--from-literal=ca-fingerprints="$pin"} --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  rm -f "$STATE_DIR/enroll.tmp"
  kubectl -n "$CONN_NS" create configmap dataplane-ca --from-file=ca.crt="$STATE_DIR/dataplane-ca.crt" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  kubectl -n "$CONN_NS" apply -f - >/dev/null <<YAML
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: ray-state
spec:
  accessModes: ["ReadWriteOnce"]
  resources:
    requests:
      storage: 64Mi
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ray
spec:
  replicas: 1
  strategy:
    type: Recreate
  selector:
    matchLabels:
      app: zeroray-ray
  template:
    metadata:
      labels:
        app: zeroray-ray
    spec:
      # A stable host name: the ray reports it at enrollment as its initial
      # display name, which would otherwise name the first pod for good (#171).
      hostname: $RAY_HOSTNAME
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
        fsGroup: 65532
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: ray
          image: $REGISTRY/ray:$TAG
          imagePullPolicy: $PULL_POLICY
          env:
            - name: ZERORAY_ENROLLMENT_DATAPLANE_URL
              value: https://tunnel.$DOMAIN
            - name: ZERORAY_ENROLLMENT_TOKEN_FILE
              value: /etc/zeroray/enrollment/token
            # The token's CA fingerprints, unset when it has none (ADR-0094).
            - name: ZERORAY_ENROLLMENT_CA_FINGERPRINTS
              valueFrom:
                secretKeyRef:
                  name: ray-enrollment
                  key: ca-fingerprints
                  optional: true
            - name: ZERORAY_RAY_SERVER_CA_FILE
              value: /etc/zeroray/server-ca/ca.crt
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          volumeMounts:
            - name: state
              mountPath: /var/lib/zeroray/ray
            - name: tmp
              mountPath: /tmp
            - name: enrollment
              mountPath: /etc/zeroray/enrollment
              readOnly: true
            - name: server-ca
              mountPath: /etc/zeroray/server-ca
              readOnly: true
      volumes:
        - name: state
          persistentVolumeClaim:
            claimName: ray-state
        - name: tmp
          emptyDir:
            sizeLimit: 64Mi
        - name: enrollment
          secret:
            secretName: ray-enrollment
        - name: server-ca
          configMap:
            name: dataplane-ca
YAML
  log "waiting for the ray to come online"
  local i state=""
  start_admin_api
  for (( i = 0; i < 60; i++ )); do
    state=$(admin GET "/rays?ray_group_id=$group" | json '",".join(c.get("state","") for c in d.get("items",[]))' || true)
    [[ "$state" == *online* ]] && break
    sleep 5
  done
  stop_admin_api
  [[ "$state" == *online* ]] || die "ray did not come online (state: ${state:-none}); see kubectl -n $CONN_NS logs deploy/ray"
}

# publish_app <slug> <protocol> <host> <port>: creates the application once
# and gives it a policy for the realm group "engineering".
publish_app() {
  local slug=$1 proto=$2 host=$3 port=$4 group app_id policy body extra=""
  group=$(cat "$STATE_DIR/ray-group")
  app_id=$(admin GET /applications | python3 -c 'import json,sys; print(next((a["id"] for a in json.load(sys.stdin)["items"] if a.get("slug")==sys.argv[1]), ""))' "$slug")
  if [[ -z "$app_id" ]]; then
    case "$proto" in
      http|https) extra=',"http":{"preserve_host":true}' ;;
      https+noverify) proto=https; extra=',"http":{"preserve_host":true,"tls_verify":false}' ;;
      rdp+ignorecert) proto=rdp; extra=',"remote":{"rdp":{"ignore_certificate":true}}' ;;
      ssh|rdp|vnc|telnet) ;;
      *) die "application $slug: unknown protocol $proto" ;;
    esac
    log "application $slug -> $proto $host:$port"
    body=$(printf '{"name":"%s","slug":"%s","protocol":"%s","ray_group_id":"%s","enabled":true,"target":{"host":"%s","port":%s}%s}' \
      "$slug" "$slug" "$proto" "$group" "$host" "$port" "$extra")
    app_id=$(admin POST /applications "$body" | json 'd["id"]') || die "application $slug refused"
  fi
  [[ -z "$(admin GET "/applications/$app_id" | json 'd.get("policy_id") or ""')" ]] || return 0
  log "policy: realm group engineering may use $slug"
  body=$(printf '{"name":"%s-engineering","kind":"policy","enabled":true,"document":{"schema":"zeroray.policy/v1","root":{"rule":"group","idp":"%s","in":["engineering"]}}}' "$slug" "$IDP_ID")
  policy=$(call "$STATE_DIR/policy-auth.tmp" POST /policies "$body" | json 'd["id"]') || die "policy for $slug refused"
  call "$STATE_DIR/policy-auth.tmp" PUT "/applications/$app_id/policy" "$(printf '{"policy_id":"%s"}' "$policy")" \
    application/json "$(etag_of "/applications/$app_id")" >/dev/null || die "policy assignment refused for $slug"
}

publish_apps() {
  [[ -n "$APPS" ]] || return 0
  start_admin_api
  local expires body token a slug rest proto hp
  # Policies need the Policy Administrator role (separation of duties); a
  # short-lived API token of that role does the writes.
  expires=$(python3 -c 'import datetime; print((datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"))')
  body=$(printf '{"name":"install-policy-%s","role":"Policy Administrator","expires_at":"%s"}' "$(date +%s)" "$expires")
  token=$(admin POST /api-tokens "$body" | json 'd["token"]') || die "cannot create a Policy Administrator token"
  ( umask 077; printf 'Authorization: Bearer %s\n' "$token" > "$STATE_DIR/policy-auth.tmp" )
  token=""
  for a in $APPS; do
    slug=${a%%=*}; rest=${a#*=}; proto=${rest%%://*}; hp=${rest#*://}
    [[ "$slug" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ && "$hp" == *:* ]] || die "APPS entry $a: want <slug>=<protocol>://<host>:<port>"
    publish_app "$slug" "$proto" "${hp%:*}" "${hp##*:}"
  done
  rm -f "$STATE_DIR/policy-auth.tmp"
  stop_admin_api
}

# configure_operator: with the operator on, the Admin API CA (the control
# plane's self-signed certificate) as ConfigMap OP_ADMIN_CA and one API
# token per role of OP_ROLES in its Secret (ADR-0085 decision 7, the
# separation of duties of section 5.9), created with the break-glass token.
# A token is replaced when its Secret is missing, when no token of that
# name is left, or when it expires within 30 days, so a rerun rotates it in
# time; the operator re-reads the Secrets without a restart. The Secret
# records the token's ID (annotation OP_TOKEN_ID), so a token that was
# created but never stored does not count as the Secret's. With OPERATOR=0
# (or its marker left by a failed run) it revokes the installer's operator
# tokens and deletes their Secrets.
configure_operator() {
  local i id role secret ids newid tmp=$STATE_DIR/operator-token.tmp
  rm -f "$tmp"
  if [[ -z "$OPERATOR_ON" ]]; then
    [[ "$OPERATOR" == 0 || -f "$STATE_DIR/$OP_STATE.revoke" ]] || return 0
    start_admin_api
    ids=$(operator_tokens all) || die "cannot list the API tokens"
    for i in $ids; do admin DELETE "/api-tokens/$i" >/dev/null || die "cannot revoke the operator's API token $i"; done
    kubectl -n "$OP_NS" delete secret "${OP_SECRETS[@]}" --ignore-not-found >/dev/null 2>&1 || true
    kubectl -n "$OP_NS" delete configmap "$OP_ADMIN_CA" --ignore-not-found >/dev/null 2>&1 || true
    stop_admin_api
    rm -f "$STATE_DIR/$OP_STATE.revoke"
    [[ -z "$ids" ]] || log "operator off: its API tokens are revoked"
    return 0
  fi
  start_admin_api
  kubectl -n "$OP_NS" create configmap "$OP_ADMIN_CA" --from-file=ca.crt="$STATE_DIR/controlplane-ca.crt" \
    --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  for i in "${!OP_ROLES[@]}"; do
    role=${OP_ROLES[$i]} secret=${OP_SECRETS[$i]}
    if kubectl -n "$OP_NS" get secret "$secret" >/dev/null 2>&1; then
      id=$(kubectl -n "$OP_NS" get secret "$secret" -o "jsonpath={.metadata.annotations.${OP_TOKEN_ID//./\\.}}" 2>/dev/null) || id=""
      ids=$(operator_tokens renew "$secret" "$id") || die "cannot list the API tokens"
      if [[ "${ids%%$'\n'*}" == keep ]]; then
        # Other tokens of that name (one a failed run could not store or
        # revoke) are not the Secret's: they go.
        for id in ${ids#keep}; do admin DELETE "/api-tokens/$id" >/dev/null || log "warning: cannot revoke the stray API token $id"; done
        continue
      fi
    else
      ids=$(operator_tokens all "$secret") || die "cannot list the API tokens"
    fi
    log "operator: API token $secret ($role)"
    # The token goes to a file only this user reads; its ID is printed.
    newid=$( umask 077
      admin POST /api-tokens "$(printf '{"name":"%s","role":"%s","expires_at":"%s"}' "$secret" "$role" "$(python3 -c '
import datetime; print((datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=364)).strftime("%Y-%m-%dT%H:%M:%SZ"))')")" \
        | python3 -c '
import json, sys
d = json.load(sys.stdin)
with open(sys.argv[1], "w") as f:
    f.write(d["token"])
print(d["id"])' "$tmp" ) || { rm -f "$tmp"; die "cannot create the operator's $role token"; }
    [[ -s "$tmp" && -n "$newid" ]] || { rm -f "$tmp"; die "no token in the Admin API response"; }
    # A token that cannot be stored is revoked again, so none is left live
    # outside its Secret.
    if ! kubectl -n "$OP_NS" create secret generic "$secret" --from-file=token="$tmp" --dry-run=client -o yaml \
      | kubectl annotate --local -f - "$OP_TOKEN_ID=$newid" -o yaml | kubectl apply -f - >/dev/null; then
      rm -f "$tmp"
      admin DELETE "/api-tokens/$newid" >/dev/null || log "warning: cannot revoke the unstored API token $newid"
      die "cannot store the operator's $role token in Secret $OP_NS/$secret"
    fi
    rm -f "$tmp"
    # The replaced tokens go once the Secret holds the new one.
    for id in $ids; do [[ "$id" == renew ]] || admin DELETE "/api-tokens/$id" >/dev/null || log "warning: cannot revoke the old API token $id"; done
  done
  stop_admin_api
  kubectl -n "$OP_NS" rollout status deployment/zeroray-operator --timeout "$TIMEOUT" >/dev/null
}

# operator_tokens all [name...]: the IDs of the API tokens named like the
# operator's Secrets (default: all of OP_SECRETS). operator_tokens renew
# <name> <id>: "keep" and the IDs of the other tokens of that name when the
# token <id> (the one the Secret records) has that name and expires in more
# than 30 days, else "renew" and the IDs of the tokens of that name. Every page of the list is read.
operator_tokens() {
  local mode=$1 keep_id=""
  shift
  if [[ "$mode" == renew ]]; then keep_id=${2:-}; set -- "$1"; fi
  (( $# > 0 )) || set -- "${OP_SECRETS[@]}"
  api_token_pages | python3 -c '
import datetime, json, sys
mode, keep_id, names = sys.argv[1], sys.argv[2], set(sys.argv[3:])
dec, text, pos, items = json.JSONDecoder(), sys.stdin.read(), 0, []
while True:
    while pos < len(text) and text[pos].isspace():
        pos += 1
    if pos >= len(text):
        break
    page, pos = dec.raw_decode(text, pos)
    items += [t for t in page["items"] if t.get("name") in names]
soon = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=30)
def expires(t):
    return datetime.datetime.strptime(t["expires_at"][:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc)
if mode == "renew":
    if keep_id and any(t["id"] == keep_id and expires(t) > soon for t in items):
        print("keep")
        items = [t for t in items if t["id"] != keep_id]
    else:
        print("renew")
for t in items:
    print(t["id"])' "$mode" "$keep_id" "$@"
}

# api_token_pages: every page of GET /api-tokens, one document after the
# other, following next_cursor.
api_token_pages() {
  local page cursor=""
  while :; do
    page=$(admin GET "/api-tokens?limit=200${cursor:+&cursor=$cursor}") || return 1
    printf '%s\n' "$page"
    cursor=$(printf '%s' "$page" | python3 -c '
import json, sys, urllib.parse
c = json.load(sys.stdin).get("next_cursor") or ""
print(urllib.parse.quote(c, safe=""))')
    [[ -n "$cursor" ]] || return 0
  done
}

# Final self-check through the front, as a browser reaches it (the node's
# own address, the host names of DOMAIN): the portal, the Admin API and the
# issuer must answer with a certificate that verifies (TLS_CA_FILE, else
# the public roots of the control plane image). It waits, because the control plane has just
# restarted (break-glass off) and Let's Encrypt may still be issuing the
# certificates of portal and admin; after 5 minutes it names the host.
# With ADMIN_ALLOW the front refuses the admin host to the node's own
# address unless the list covers it: a 403 there still proves the front
# answers with a certificate that verifies (curl reports a status only
# after the handshake verified against $cacert; an untrusted certificate
# or no connection is HTTP 000), so it counts as answering (issue #225).
verify_front() {
  local node_ip deadline=$((SECONDS + ${VERIFY_FRONT_SECONDS:-300})) entry url want host code failing
  node_ip=$(kubectl get nodes -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}' | awk '{print $1}')
  [[ -n "$node_ip" ]] || die "front check: the K3s node reports no InternalIP address (kubectl get nodes -o wide)"
  # The trust the control plane has: TLS_CA_FILE, else the public roots
  # (not the host's store).
  local cacert=$TLS_CA_FILE
  if [[ -z "$cacert" ]]; then
    cacert=$STATE_DIR/public-roots.crt
    public_roots "$cacert"
  fi
  # --cacert does not clear curl's built-in CApath (/etc/ssl/certs on
  # Ubuntu): point it at an empty directory so only $cacert counts.
  local capath=$STATE_DIR/empty-capath
  rm -rf "$capath" && mkdir -p "$capath"
  local admin_want=200
  [[ -z "$ADMIN_ALLOW" ]] || admin_want=200,403
  local checks=("https://portal.$DOMAIN/ 2-3" "https://$ADMIN_HOST/api/admin/v1/auth/login-options $admin_want"
    "$OIDC_ISSUER/.well-known/openid-configuration 200")
  local unreachable refused
  while :; do
    failing="" unreachable="" refused=""
    for entry in "${checks[@]}"; do
      url=${entry% *}; want=${entry##* }
      host=${url#https://}; host=${host%%/*}
      code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 --cacert "$cacert" --capath "$capath" \
        --resolve "$host:443:$node_ip" "$url" 2>/dev/null) || true
      code=${code:-000}
      [[ "$code" =~ ^[0-9]{3}$ ]] || code=000
      if [[ "$want" == 2-3 ]]; then [[ "$code" =~ ^[23][0-9][0-9]$ ]] && continue
      elif [[ ",$want," == *",$code,"* ]]; then
        [[ "$host" != "$ADMIN_HOST" || "$code" != 403 ]] || refused=1
        continue
      fi
      failing+="${failing:+, }$url (HTTP $code)"
      [[ "$code" != 000 ]] || unreachable=1
    done
    if [[ -z "$failing" ]]; then
      log "front: portal, Admin API and identity provider answer with trusted certificates"
      [[ -z "$refused" ]] || log "front: $ADMIN_HOST refuses the node's own address $node_ip (HTTP 403), as ADMIN_ALLOW asks"
      return 0
    fi
    (( SECONDS < deadline )) || break
    sleep 5
  done
  # The certificate and Let's Encrypt hints only for HTTP 000; any other
  # status came through a verified handshake from the front or behind it.
  local hint="kubectl -n $FRONT_NS logs deploy/front"
  if [[ -n "$unreachable" ]]; then
    if [[ -n "$TLS_CERT_FILE" ]]; then hint="check TLS_CERT_FILE${TLS_CA_FILE:+ and TLS_CA_FILE}; $hint"
    else hint="are ports 80 and 443 of $PUBLIC_IP reachable for Let's Encrypt? $hint"; fi
    hint="HTTP 000: no connection or an untrusted certificate; $hint"
  fi
  die "not answering through the front after $(( ${VERIFY_FRONT_SECONDS:-300} / 60 )) minutes: $failing ($hint)"
}

summary() {
  log "done. Portal: https://portal.$DOMAIN/  Admin UI: https://$ADMIN_HOST/ (realm group zeroray-admins, for example alice; zeroray-policy-admins for policy editors)"
  log "users alice, bob, carol: passwords in Secret $CP_NS/zeroray-generated (alice-password, bob-password, carol-password); a second factor (TOTP or security key) is set up at the first login"
  [[ -n "$ADMIN_ALLOW" ]] || log "note: admin.$DOMAIN is reachable from anywhere; set ADMIN_ALLOW to your networks"
  for a in $APPS; do log "application ${a%%=*}: ${a#*=}"; done
  [[ -z "$OPERATOR_ON" ]] || log "operator: custom resources of namespaces ${OP_WATCH[*]} (instance $OP_INSTANCE; guide: docs/manuals/kubernetes-operator.md)"
}

# --- removal (UNINSTALL=1) ------------------------------------------------

# Removes what the steps above create, by the shared names at the top. Every
# step checks first and tolerates what is already gone, so a rerun after a
# partial removal finishes it. The data (namespaces with their volumes,
# DATA_DIR, STATE_DIR) goes only with UNINSTALL_DATA=1 or a typed
# confirmation; K3s goes only with UNINSTALL_K3S=1, the data, and only when
# this script installed it.

# act <what> <command...>: runs a changing step, or only prints it (DRY_RUN).
act() {
  local what=$1
  shift
  if [[ -n "$DRY_RUN" ]]; then
    log "dry run: would $what"
    return 0
  fi
  log "$what"
  "$@"
}
# quiet <command...>: without output (the step's log line stays visible).
quiet() { "$@" >/dev/null 2>&1; }

# run_logged <logfile> <command...>: runs an upstream script (the K3s
# install and uninstall scripts) with its output in <logfile> (mode 0600)
# instead of on the terminal, where its traces and harmless warnings would
# look like errors (issue #230). On failure it prints the last lines of the
# log and its path, and returns the command's exit status.
run_logged() {
  local logfile=$1 rc=0
  shift
  ( umask 077; : > "$logfile" ) || return 1
  chmod 600 "$logfile"
  "$@" > "$logfile" 2>&1 < /dev/null || rc=$?
  if (( rc != 0 )); then
    log "${*: -1} failed (exit status $rc); last lines of $logfile:"
    tail -n "${RUN_LOGGED_TAIL:-25}" "$logfile" | sed 's/^/    /' >&2
  fi
  return "$rc"
}

# uninstall_k3s: runs K3S_UNINSTALL quietly. STATE_DIR is already deleted
# with the data at this point, so the output goes to a private temporary
# file that stays only when the removal fails.
uninstall_k3s() {
  local logfile
  logfile=$(mktemp "${TMPDIR:-/tmp}/zeroray-k3s-uninstall.XXXXXX") || die "cannot create a log file for $K3S_UNINSTALL"
  run_logged "$logfile" "$K3S_UNINSTALL" || die "$K3S_UNINSTALL failed; its output: $logfile"
  rm -f -- "$logfile"
  log "K3s removed"
}

# Sets DELETE_DATA from UNINSTALL_DATA, or from a confirmation typed on the
# terminal. Without a terminal (pipe, cron, CI) the data stays.
decide_data() {
  DELETE_DATA=""
  case "$UNINSTALL_DATA" in
    1) DELETE_DATA=1; return 0 ;;
    0) return 0 ;;
    "") ;;
    *) die "UNINSTALL_DATA must be 1 (delete the data) or 0 (keep it)" ;;
  esac
  if [[ -n "$DRY_RUN" ]]; then
    log "dry run: UNINSTALL_DATA is not set; the data stays unless confirmed on the terminal (UNINSTALL_DATA=1 shows the data steps)"
    return 0
  fi
  if ! ( exec </dev/tty ) 2>/dev/null; then
    log "UNINSTALL_DATA is not set and there is no terminal to ask: keeping the data"
    return 0
  fi
  local answer=""
  printf '%s\n' "Delete the ZeroRay data too? This removes the namespaces with their volumes (database, session" \
    "recordings, keys, Keycloak users), $DATA_DIR and $STATE_DIR, and cannot be undone." >/dev/tty
  read -r -p 'Type "delete" to delete the data, anything else keeps it: ' answer </dev/tty || answer=""
  if [[ "$answer" == delete ]]; then DELETE_DATA=1; fi
}

# protected_path <canonical path>: system and user directories that no
# install state may be, with sentinel or without.
protected_path() {
  case "$1" in
    /|/bin|/boot|/dev|/etc|/home|/lib|/lib32|/lib64|/media|/mnt|/opt|/proc|/root|/run|/sbin|/snap|/srv|/sys|/tmp|/usr|/var) return 0 ;;
    /var/lib|/var/log|/var/cache|/var/spool|/var/tmp|/var/opt|/var/www) return 0 ;;
    /bin/*|/boot/*|/dev/*|/etc/*|/lib/*|/lib32/*|/lib64/*|/proc/*|/root/*|/run/*|/sbin/*|/snap/*|/sys/*|/usr/*) return 0 ;;
    /home/*) [[ "${1#/home/}" == */* ]] || return 0 ;;
  esac
  case "$1" in
    /var/lib/kubelet|/var/lib/kubelet/*|/var/lib/rancher|/var/lib/rancher/*|/var/lib/containerd|/var/lib/containerd/*) return 0 ;;
    /var/lib/docker|/var/lib/docker/*|/var/lib/dpkg|/var/lib/dpkg/*|/var/lib/apt|/var/lib/apt/*|/var/lib/systemd|/var/lib/systemd/*) return 0 ;;
  esac
  return 1
}

# installer_state_entry <name>: whether this script writes that name in
# STATE_DIR.
installer_state_entry() {
  local f
  case "$1" in "$STATE_SENTINEL"|"$OP_STATE"|"$OP_STATE.revoke"|front-root-ca.crt|public-roots.crt|empty-capath|"$K3S_INSTALL_LOG"|*.tmp|resp.*|helm-v*-linux-*.tar.gz*|linux-amd64|linux-arm64) return 0 ;; esac
  for f in "${LEGACY_STATE_FILES[@]}"; do [[ "$1" != "$f" ]] || return 0; done
  return 1
}

# foreign_state_entries: names in STATE_DIR this script does not write.
foreign_state_entries() {
  local name
  while IFS= read -r name; do
    installer_state_entry "$name" || printf '%s\n' "$name"
  done < <(find "$STATE_DIR" -mindepth 1 -maxdepth 1 -printf '%f\n' 2>/dev/null)
}

# earlier_install_state: whether STATE_DIR holds files that an earlier run
# of this installer, of any version, wrote (rc.1 and rc.2 wrote no
# sentinel and no markers).
earlier_install_state() {
  local f
  for f in "$STATE_SENTINEL" join-ca-fingerprint realm.json.tmpl ray-group geoip-source front-dynamic.yaml \
      "$MARK_K3S" "$MARK_HELM" "$MARK_REGISTRIES" "$MARK_FOUND_K3S" "$MARK_FOUND_HELM"; do
    [[ ! -e "$STATE_DIR/$f" ]] || return 0
  done
  return 1
}

# Creates STATE_DIR and marks it with STATE_SENTINEL, which lets the
# removal delete it as a whole, only while it holds nothing but this
# script's files (new, empty, or an earlier installation's state). A
# directory shared with other files (the bundle's, /srv/data) stays
# unmarked, and the removal deletes only this script's files in it.
mark_state_dir() {
  local dir foreign
  [[ "$STATE_DIR" == /* ]] || die "STATE_DIR must be an absolute path, not $STATE_DIR"
  dir=$(realpath -m -- "$STATE_DIR") || die "cannot resolve STATE_DIR $STATE_DIR"
  ! protected_path "$dir" || die "STATE_DIR $STATE_DIR ($dir) is a system or user directory; choose a directory of its own, such as /var/lib/zeroray-install"
  # An earlier run of any installer version left its state here; read
  # before this run adds its own files.
  EARLIER_RUN=""
  if earlier_install_state; then EARLIER_RUN=1; fi
  mkdir -p "$STATE_DIR"
  chmod 700 "$STATE_DIR"
  foreign=$(foreign_state_entries | head -n 5 | tr '\n' ' ')
  if [[ -z "$foreign" ]]; then
    : > "$STATE_DIR/$STATE_SENTINEL"
  else
    rm -f "$STATE_DIR/$STATE_SENTINEL"
    log "warning: STATE_DIR $STATE_DIR also holds other files ($foreign); it stays unmarked, and UNINSTALL=1 removes only this installer's files in it"
  fi
  # The first run on a host with K3s or Helm already installed: the user's,
  # which the removal never offers to remove. Recorded here, before any
  # step can fail, so a failed first run does not lose the record.
  if [[ -z "$EARLIER_RUN" ]]; then
    if command -v k3s >/dev/null; then : > "$STATE_DIR/$MARK_FOUND_K3S"; fi
    if command -v helm >/dev/null || [[ -e "$HELM_BIN" ]]; then : > "$STATE_DIR/$MARK_FOUND_HELM"; fi
  fi
}

# Checks STATE_DIR before the removal changes anything: canonical, not a
# protected directory, and this script's (STATE_SENTINEL; for an earlier
# version, its known files). Sets STATE_MODE: absent, sentinel, legacy or
# empty, which decides how the data step deletes it.
check_state_dir() {
  [[ "$STATE_DIR" == /* ]] || die "STATE_DIR must be an absolute path, not $STATE_DIR"
  local dir f
  dir=$(realpath -m -- "$STATE_DIR") || die "cannot resolve STATE_DIR $STATE_DIR"
  ! protected_path "$dir" || die "STATE_DIR $STATE_DIR ($dir) is a system or user directory, not an install state directory; nothing was changed"
  # A STATE_DIR given as a symbolic link: the link goes with its target.
  STATE_LINK=""
  if [[ -L "${STATE_DIR%/}" ]]; then STATE_LINK=${STATE_DIR%/}; fi
  STATE_DIR=$dir
  if [[ ! -e "$STATE_DIR" ]]; then STATE_MODE=absent; return 0; fi
  [[ -d "$STATE_DIR" ]] || die "STATE_DIR $STATE_DIR is not a directory; nothing was changed"
  if [[ -f "$STATE_DIR/$STATE_SENTINEL" ]]; then STATE_MODE=sentinel; return 0; fi
  for f in join-ca-fingerprint realm.json.tmpl "$MARK_K3S" "$MARK_HELM" "$MARK_REGISTRIES"; do
    if [[ -f "$STATE_DIR/$f" ]]; then STATE_MODE=legacy; return 0; fi
  done
  if [[ -z "$(find "$STATE_DIR" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then STATE_MODE=empty; return 0; fi
  die "STATE_DIR $STATE_DIR has neither $STATE_SENTINEL nor files of this installer; nothing was changed"
}

# Deletes STATE_DIR the way check_state_dir allowed, and a symbolic link
# STATE_DIR was given as once its target is gone.
delete_state_dir() {
  case "$STATE_MODE" in
    absent) log "$STATE_DIR: not present" ;;
    sentinel) act "delete $STATE_DIR" rm -rf -- "$STATE_DIR" ;;
    legacy|empty)
      local name files=()
      while IFS= read -r name; do
        if installer_state_entry "$name"; then files+=("$STATE_DIR/$name"); fi
      done < <(find "$STATE_DIR" -mindepth 1 -maxdepth 1 -printf '%f\n')
      if (( ${#files[@]} > 0 )); then
        act "delete the installer's files in $STATE_DIR (no $STATE_SENTINEL: earlier version or shared directory): ${files[*]##*/}" rm -rf -- "${files[@]}"
      fi
      if [[ -n "$DRY_RUN" ]]; then
        log "dry run: would delete $STATE_DIR if nothing else is left in it"
      elif rmdir -- "$STATE_DIR" 2>/dev/null; then
        log "deleted $STATE_DIR"
      else
        log "kept $STATE_DIR: it holds files this installer did not write ($(foreign_state_entries | head -n 5 | tr '\n' ' '))"
      fi ;;
  esac
  if [[ -n "${STATE_LINK:-}" && -L "$STATE_LINK" ]] && { [[ -n "$DRY_RUN" ]] || [[ ! -e "$STATE_LINK" ]]; }; then
    act "remove the symbolic link $STATE_LINK" rm -f -- "$STATE_LINK"
  fi
}

# pod_images in|out namespace...: image references the pods in (or outside)
# the namespaces run (spec and resolved image id), normalised the way
# containerd lists them.
pod_images() {
  local mode=$1 pods
  shift
  pods=$(kubectl get pods -A -o json 2>/dev/null) || return 0
  python3 -c '
import json, sys
def norm(r):
    if r.startswith("sha256:"):
        return r
    first = r.split("/", 1)[0]
    if "/" not in r or ("." not in first and ":" not in first and first != "localhost"):
        r = "docker.io/" + r
    parts = r.split("/")
    if parts[0] == "docker.io" and len(parts) == 2:
        r = "docker.io/library/" + parts[1]
    return r
mode, nss = sys.argv[1], set(sys.argv[2:])
for p in json.load(sys.stdin)["items"]:
    if (p["metadata"]["namespace"] in nss) != (mode == "in"):
        continue
    spec, st = p.get("spec", {}), p.get("status", {})
    for c in spec.get("containers", []) + spec.get("initContainers", []):
        print(norm(c["image"]))
    for c in st.get("containerStatuses", []) + st.get("initContainerStatuses", []):
        if c.get("imageID"):
            print(norm(c["imageID"]))' "$mode" "$@" <<<"$pods"
}

# The installation's images: what its pods run, the bundle's list, the front
# image and every image of REGISTRY. Saved in STATE_DIR, so that a rerun
# after the pods are gone still knows the chart's third-party images.
collect_images() {
  local saved=$STATE_DIR/$UNINSTALL_IMAGES list
  list=$(
    [[ ! -s "$saved" ]] || cat "$saved"
    if [[ -n "$IMAGES_DIR" && -s "$IMAGES_DIR/images.txt" ]]; then
      awk '$1 !~ /^#/ && NF >= 2 {print $2}' "$IMAGES_DIR/images.txt"
    fi
    echo "${FRONT_IMAGE%@*}"
    [[ "$FRONT_IMAGE" != *@* ]] || echo "${FRONT_IMAGE%%:*}@${FRONT_IMAGE#*@}"
    pod_images in "${ZERORAY_NAMESPACES[@]}"
    if ! command -v k3s >/dev/null; then
      :
    elif [[ "$REGISTRY" =~ ^[^/]+/[^/]+ ]]; then
      k3s ctr -n k8s.io images ls -q 2>/dev/null | awk -v p="$REGISTRY/" 'index($0, p) == 1' || true
    else
      log "warning: REGISTRY $REGISTRY has fewer than two path components; its images are not matched by name"
    fi
  )
  IMAGES=$(sort -u <<<"$list" | sed '/^$/d')
  if [[ -z "$DRY_RUN" && -d "$STATE_DIR" ]]; then printf '%s\n' "$IMAGES" > "$saved"; fi
}

# image_info <reference>: "<image id> <every name of the image>".
image_info() {
  k3s crictl inspecti -o json "$1" 2>/dev/null | python3 -c '
import json, sys
s = json.load(sys.stdin)["status"]
print(s["id"], *(s.get("repoTags") or []), *(s.get("repoDigests") or []))' 2>/dev/null
}

# remove_images: after the workloads. Images are compared by image id: one
# that a pod outside the installation runs, and the K3s pause (sandbox)
# image, stay under any name. An image that also has names outside the
# installation loses only the installation's names.
remove_images() {
  command -v k3s >/dev/null || { log "images: k3s not found, nothing to remove"; return 0; }
  local used="" seen="" ref info id r foreign ours removed=0
  while read -r ref; do
    [[ -n "$ref" ]] || continue
    id=$(image_id "$ref") || id=""
    [[ -z "$id" ]] || used+=" $id "
  done < <(pod_images out "${ZERORAY_NAMESPACES[@]}"
    k3s ctr -n k8s.io images ls -q 2>/dev/null | grep -E '/(mirrored-)?pause[:@]' || true)
  while read -r ref; do
    [[ -n "$ref" ]] || continue
    k3s crictl inspecti "$ref" >/dev/null 2>&1 || continue
    info=$(image_info "$ref") || info=""
    if [[ -z "$info" ]]; then
      log "warning: cannot read the names of image $ref; kept"
      continue
    fi
    id=${info%% *}
    [[ "$seen" != *" $id "* ]] || continue
    seen+=" $id "
    if [[ "$used" == *" $id "* || "$ref" =~ /(mirrored-)?pause[:@] ]]; then
      log "image $ref: used outside ZeroRay or the K3s sandbox image, kept"
      continue
    fi
    foreign="" ours=()
    for r in ${info#"$id"}; do
      if grep -qxF -- "$r" <<<"$IMAGES"; then ours+=("$r"); else foreign+=" $r"; fi
    done
    if [[ -z "$foreign" ]]; then
      act "remove image $ref" quiet k3s crictl rmi "$id" || log "warning: cannot remove image $ref"
    else
      (( ${#ours[@]} > 0 )) || ours=("$ref")
      for r in "${ours[@]}"; do
        act "untag $r (the image keeps its other names:$foreign)" quiet k3s ctr -n k8s.io images rm "$r" \
          || log "warning: cannot untag $r"
      done
    fi
    removed=$((removed + 1))
  done <<<"$IMAGES"
  (( removed > 0 )) || log "images: none left to remove"
  if [[ -z "$DRY_RUN" ]]; then rm -f "${STATE_DIR:?}/$UNINSTALL_IMAGES"; fi
}

# PersistentVolumes once claimed in the installation's namespaces:
# "<name> <reclaim policy> <path>".
zeroray_pvs() {
  local pvs
  pvs=$(kubectl get pv -o json 2>/dev/null) || return 0
  python3 -c '
import json, sys
nss = set(sys.argv[1:])
for v in json.load(sys.stdin)["items"]:
    ref = v["spec"].get("claimRef") or {}
    if ref.get("namespace") in nss:
        path = (v["spec"].get("hostPath") or v["spec"].get("local") or {}).get("path", "-")
        print(v["metadata"]["name"], v["spec"].get("persistentVolumeReclaimPolicy", "-"), path)' "${ZERORAY_NAMESPACES[@]}" <<<"$pvs"
}

drop_coredns_key() {
  kubectl -n kube-system patch configmap coredns-custom --type=json \
    -p "[{\"op\":\"remove\",\"path\":\"/data/$COREDNS_KEY\"}]" >/dev/null 2>&1 || true
}

# uninstall_helm: the Helm the removal uses: the installer's own, else the
# bundle's (installations by v0.1.0-rc and earlier have no private copy, and
# an operator's Helm on the PATH may not be v3), else the one on the PATH,
# else empty.
uninstall_helm() {
  if [[ -x "$HELM" ]]; then printf '%s\n' "$HELM"
  elif [[ -n "$BUNDLE" && -x "$HERE/bin/helm" ]]; then printf '%s\n' "$HERE/bin/helm"
  else command -v helm || true; fi
}

uninstall_cluster() {
  collect_images
  local helm
  helm=$(uninstall_helm)
  if [[ -n "$helm" ]] && "$helm" status "$RELEASE" --namespace "$RELEASE_NS" >/dev/null 2>&1; then
    act "uninstall Helm release $RELEASE (namespace $RELEASE_NS)" \
      "$helm" uninstall "$RELEASE" --namespace "$RELEASE_NS" --wait --timeout "$TIMEOUT" >/dev/null
  else
    log "Helm release $RELEASE: not installed"
  fi
  local ns present=()
  for ns in "${ZERORAY_NAMESPACES[@]}"; do
    if kubectl get namespace "$ns" >/dev/null 2>&1; then present+=("$ns"); fi
  done
  if [[ -n "$DELETE_DATA" ]]; then
    if (( ${#present[@]} > 0 )); then
      act "delete namespaces ${present[*]} with their volumes and Secrets" \
        kubectl delete namespace "${present[@]}" --ignore-not-found --wait --timeout=10m >/dev/null
    else
      log "namespaces: already gone"
    fi
    # The local-path provisioner deletes volumes with the Delete policy
    # itself; volumes it keeps (Retain, the GeoIP hostPath volume) go here,
    # local-path directories with them.
    local i name policy path
    if [[ -z "$DRY_RUN" ]]; then
      for (( i = 0; i < 24; i++ )); do
        [[ "$(zeroray_pvs)" == *" Delete "* ]] || break
        sleep 5
      done
    fi
    while read -r name policy path; do
      [[ -n "$name" ]] || continue
      act "delete PersistentVolume $name ($policy)" kubectl delete pv "$name" --ignore-not-found --wait=false >/dev/null
      # One directory directly under the storage path, named as the
      # local-path provisioner names it.
      if [[ "$path" == "$K3S_STORAGE"/* && "${path#"$K3S_STORAGE"/}" =~ ^pvc-[A-Za-z0-9_.-]+$ ]]; then
        act "delete volume directory $path" rm -rf -- "$path"
      fi
    done < <(zeroray_pvs)
  else
    # Without the data only the installer's own workloads go; the chart
    # keeps its namespaces, volume claims and Secrets on uninstall
    # (helm.sh/resource-policy: keep), and so does this step.
    if kubectl get namespace "$FRONT_NS" >/dev/null 2>&1; then
      act "delete the front (namespace $FRONT_NS; its certificate volume stays)" \
        kubectl -n "$FRONT_NS" delete deployment/front service/front configmap/front-dynamic configmap/front-backend-ca secret/front-tls \
        --ignore-not-found --wait >/dev/null
    fi
    if kubectl get namespace "$CONN_NS" >/dev/null 2>&1; then
      act "delete the ray (namespace $CONN_NS; its key volume stays)" \
        kubectl -n "$CONN_NS" delete deployment/ray secret/ray-enrollment configmap/dataplane-ca \
        --ignore-not-found --wait >/dev/null
    fi
    log "kept: namespaces ${present[*]:-(none)} with their volumes and Secrets"
  fi
  if [[ -n "$(kubectl -n kube-system get configmap coredns-custom -o jsonpath="{.data.${COREDNS_KEY//./\\.}}" 2>/dev/null)" ]]; then
    act "remove key $COREDNS_KEY from ConfigMap kube-system/coredns-custom (other keys stay)" drop_coredns_key
    act "restart CoreDNS" kubectl -n kube-system rollout restart deployment/coredns >/dev/null
  else
    log "CoreDNS key $COREDNS_KEY: not present"
  fi
  remove_images
}

uninstall_host() {
  local f units=()
  for f in "/etc/systemd/system/$GEOIP_UNIT.timer" "/etc/systemd/system/$GEOIP_UNIT.service" "$GEOIP_SCRIPT"; do
    if [[ -e "$f" ]]; then units+=("$f"); fi
  done
  if (( ${#units[@]} > 0 )); then
    act "stop and disable $GEOIP_UNIT.timer" quiet systemctl disable --now "$GEOIP_UNIT.timer" || true
    act "stop $GEOIP_UNIT.service" quiet systemctl stop "$GEOIP_UNIT.service" || true
    act "remove ${units[*]}" rm -f -- "${units[@]}"
    act "reload systemd" systemctl daemon-reload
  else
    log "GeoIP refresh ($GEOIP_UNIT.timer, $GEOIP_SCRIPT): not present"
  fi
  if id "$GEOIP_USER" >/dev/null 2>&1; then
    act "remove system user $GEOIP_USER" userdel "$GEOIP_USER"
  else
    log "user $GEOIP_USER: not present"
  fi
  if [[ -e "$K3S_REGISTRIES" ]]; then
    if [[ -e "$STATE_DIR/$MARK_REGISTRIES" ]]; then
      act "remove the registry credentials $K3S_REGISTRIES" rm -f -- "$K3S_REGISTRIES" "$STATE_DIR/$MARK_REGISTRIES"
      RESTART_K3S=1
    else
      log "kept $K3S_REGISTRIES: not written by this script (or by a version before $MARK_REGISTRIES markers); delete it yourself if it only holds the ZeroRay registry"
    fi
  fi
  if [[ -e "$K3S_DROPIN" ]]; then
    act "remove $K3S_DROPIN (K3s deploys its bundled Traefik again)" rm -f -- "$K3S_DROPIN"
    RESTART_K3S=1
  else
    log "K3s drop-in $K3S_DROPIN: not present"
  fi
  if [[ -e "$K3S_NODE_DROPIN" ]]; then
    local pinned host
    pinned=$(pinned_node_name)
    host=$(hostname | tr '[:upper:]' '[:lower:]')
    if [[ -n "$pinned" && "$pinned" != "$host" && -z "${REMOVING_K3S:-}" ]] && command -v k3s >/dev/null; then
      # Without the pin the restart below would register the node under the
      # host name, and the pods and volumes on node $pinned would stay on a
      # NotReady node (issue #165).
      log "kept $K3S_NODE_DROPIN: K3s stays and its node is $pinned, not the host name $host; removing the pin would make K3s register a new node at its next start. To remove it later, move your workloads first, then: rm $K3S_NODE_DROPIN && systemctl restart k3s && kubectl delete node $pinned"
    else
      act "remove $K3S_NODE_DROPIN (the pinned K3s node name ${pinned:-?})" rm -f -- "$K3S_NODE_DROPIN"
    fi
  else
    log "K3s node name drop-in $K3S_NODE_DROPIN: not present"
  fi
  if [[ -e "$HELM" ]]; then
    act "remove $HELM (this installer's own Helm)" rm -f -- "$HELM" "$HELM.tmp"
  else
    log "this installer's Helm $HELM: not present"
  fi
  if [[ -d "$HELM_DIR" ]]; then
    # Only when empty: anything else in it is not this script's.
    if [[ -n "$DRY_RUN" ]]; then log "dry run: would remove $HELM_DIR if empty"
    else rmdir -- "$HELM_DIR" 2>/dev/null || log "kept $HELM_DIR: not empty"; fi
  fi
  if [[ -e "$HELM_BIN" && -e "$STATE_DIR/$MARK_HELM" ]]; then
    act "remove $HELM_BIN (installed by an earlier version of this script)" rm -f -- "$HELM_BIN" "$STATE_DIR/$MARK_HELM"
  elif [[ -e "$HELM_BIN" && -n "${HELM_UNMARKED:-}" && -n "${REMOVE_UNMARKED:-}" ]]; then
    act "remove $HELM_BIN $(unmarked_version helm) (installed by an installer before markers, confirmed)" rm -f -- "$HELM_BIN"
  elif [[ -e "$HELM_BIN" && -n "${HELM_UNMARKED:-}" ]]; then
    log "kept $HELM_BIN $(unmarked_version helm): no marker of this installer; if an installer before v0.1.0 (rc.1, rc.2) installed it, rerun with UNINSTALL_UNMARKED=1, or delete it yourself"
  elif [[ -e "$HELM_BIN" ]]; then
    log "kept $HELM_BIN: not installed by this script"
  fi
  if [[ -n "$DELETE_DATA" ]]; then
    if [[ -e "$DATA_DIR" ]]; then act "delete $DATA_DIR" rm -rf -- "$DATA_DIR"; else log "$DATA_DIR: not present"; fi
    delete_state_dir
  else
    log "kept: $DATA_DIR and $STATE_DIR"
  fi
}

# unmarked_version k3s|helm: the installed version ("v1.31.5+k3s1",
# "v3.19.0"), empty when it cannot be read.
unmarked_version() {
  case "$1" in
    k3s) k3s --version 2>/dev/null | awk 'NR == 1 {print $3}' ;;
    helm) "$HELM_BIN" version --short 2>/dev/null | sed 's/+.*//' ;;
  esac
}

# unmarked_candidate k3s|helm: whether K3s or Helm without this installer's
# marker looks like what an installer before markers (v0.1.0-rc.1, rc.2)
# installed (issue #168): STATE_DIR holds an earlier run's state, the first
# marker-aware run did not record it as found (the user's), and its version
# is one those installers pinned. Still a guess: the removal asks first
# (decide_unmarked).
unmarked_candidate() {
  local found v want
  if [[ ! -d "$STATE_DIR" ]] || ! earlier_install_state; then return 1; fi
  case "$1" in
    k3s) command -v k3s >/dev/null || return 1; found=$MARK_FOUND_K3S ;;
    helm) [[ -x "$HELM_BIN" ]] || return 1; found=$MARK_FOUND_HELM ;;
    *) return 1 ;;
  esac
  [[ ! -e "$STATE_DIR/$found" ]] || return 1
  v=$(unmarked_version "$1")
  [[ -n "$v" ]] || return 1
  if [[ "$1" == k3s ]]; then
    for want in "${UNMARKED_K3S_VERSIONS[@]}"; do [[ "$v" != "$want" ]] || return 0; done
  else
    for want in "${UNMARKED_HELM_VERSIONS[@]}"; do [[ "$v" != "$want" ]] || return 0; done
  fi
  return 1
}

# decide_unmarked <k3s candidate> <helm candidate>: sets REMOVE_UNMARKED
# from UNINSTALL_UNMARKED, or from a confirmation typed on the terminal.
# Without a terminal (pipe, cron, CI) both stay.
decide_unmarked() {
  REMOVE_UNMARKED=""
  [[ -n "$1" || -n "$2" ]] || return 0
  local what=""
  [[ -z "$1" ]] || what="K3s $(unmarked_version k3s)"
  [[ -z "$2" ]] || what+="${what:+ and }$HELM_BIN $(unmarked_version helm)"
  case "$UNINSTALL_UNMARKED" in
    1) REMOVE_UNMARKED=1; return 0 ;;
    0) return 0 ;;
  esac
  if [[ -n "$DRY_RUN" ]]; then
    log "dry run: $what carry no marker of this installer but match an installer before markers; UNINSTALL_UNMARKED is not set, so they stay unless confirmed on the terminal (UNINSTALL_UNMARKED=1 shows their removal)"
    return 0
  fi
  if ! ( exec </dev/tty ) 2>/dev/null; then
    log "UNINSTALL_UNMARKED is not set and there is no terminal to ask: keeping $what"
    return 0
  fi
  local answer=""
  printf '%s\n' "This host has $what without a marker of this installer." \
    "Their versions and the install state in $STATE_DIR match an installer before v0.1.0 (rc.1, rc.2)," \
    "which installed them when they were missing; but you may have installed them yourself." >/dev/tty
  read -r -p 'Type "remove" to remove them, anything else keeps them: ' answer </dev/tty || answer=""
  if [[ "$answer" == remove ]]; then REMOVE_UNMARKED=1; fi
}

uninstall() {
  # Also the dry run: the install state (markers) is readable by root only.
  [[ $EUID -eq 0 ]] || die "run as root (sudo), also with DRY_RUN=1"
  command -v python3 >/dev/null || die "python3 not found (apt-get install python3): the removal reads cluster and image data with it"
  check_state_dir
  log "UNINSTALL: removing the single-node installation${DRY_RUN:+ (dry run, nothing is changed)}"
  decide_data
  # Read before STATE_DIR goes with the data.
  local remove_k3s="" k3s_unmarked=""
  if [[ "$UNINSTALL_K3S" == 1 ]]; then
    if [[ -z "$DELETE_DATA" ]]; then
      log "kept K3s: UNINSTALL_K3S=1 needs the data deleted too (K3s's removal deletes every volume)"
    elif [[ -e "$STATE_DIR/$MARK_K3S" ]]; then
      remove_k3s=1
    elif unmarked_candidate k3s; then
      k3s_unmarked=1
    else
      log "kept K3s: not installed by this script; remove it with $K3S_UNINSTALL"
    fi
  fi
  HELM_UNMARKED=""
  if [[ -e "$HELM_BIN" && ! -e "$STATE_DIR/$MARK_HELM" ]] && unmarked_candidate helm; then HELM_UNMARKED=1; fi
  decide_unmarked "$k3s_unmarked" "$HELM_UNMARKED"
  if [[ -n "$k3s_unmarked" ]]; then
    if [[ -n "$REMOVE_UNMARKED" ]]; then
      log "K3s $(unmarked_version k3s): installed by an installer before markers (confirmed), it goes too"
      remove_k3s=1
    else
      log "kept K3s $(unmarked_version k3s): no marker of this installer; if an installer before v0.1.0 (rc.1, rc.2) installed it, rerun with UNINSTALL_UNMARKED=1, or remove it with $K3S_UNINSTALL"
    fi
  fi
  RESTART_K3S=""
  REMOVING_K3S=$remove_k3s
  if command -v kubectl >/dev/null && kubectl get --raw /readyz >/dev/null 2>&1; then
    uninstall_cluster
  elif systemctl is-enabled --quiet k3s 2>/dev/null && [[ -z "$remove_k3s" ]]; then
    die "the K3s API does not answer: start K3s (systemctl start k3s) and run the removal again"
  else
    log "K3s API not reachable (K3s not installed or about to be removed): cluster steps skipped"
  fi
  uninstall_host
  if [[ -n "$remove_k3s" ]]; then
    if [[ -x "$K3S_UNINSTALL" ]]; then act "uninstall K3s ($K3S_UNINSTALL)" uninstall_k3s
    else log "K3s: $K3S_UNINSTALL not present (already removed)"; fi
  elif [[ -n "$RESTART_K3S" ]] && systemctl is-active --quiet k3s 2>/dev/null; then
    act "restart K3s to apply its restored configuration" systemctl restart k3s
  fi
  if [[ -n "$DELETE_DATA" ]]; then
    log "${DRY_RUN:+dry run: }removal finished, data deleted"
  else
    log "${DRY_RUN:+dry run: }removal finished; the data stays (namespaces with volumes, $DATA_DIR, $STATE_DIR): rerun with UNINSTALL=1 UNINSTALL_DATA=1 to delete it"
  fi
}

# Sourced (tests), the script only defines its functions.
[[ "${BASH_SOURCE[0]}" == "$0" ]] || return 0

if [[ -n "$UNINSTALL" ]]; then
  uninstall
  exit 0
fi

preflight
install_k3s
install_helm
check_extra_roots
install_geoip
registry_access
pull_images
reset_install
enable_break_glass
install_front
keycloak_admin_console
register_idp
enable_admin_login
enable_edge
keycloak_realm_mfa
wait_dataplane
install_ray
configure_operator
publish_apps
disable_break_glass
verify_front
summary
