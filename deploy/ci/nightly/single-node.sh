#!/usr/bin/env bash
# The single-node installation of the nightly workflow
# (.github/workflows/nightly.yml, ADR-0061 amendment of 2026-12-05): the real
# installer deploy/single-node/install.sh on the GitHub runner itself (a
# fresh Ubuntu 24.04 VM, so the installer may put K3s there), with host
# names that resolve only on the runner and a certificate of a private CA
# made for the run, instead of public DNS and Let's Encrypt (TLS_CERT_FILE,
# TLS_KEY_FILE, TLS_CA_FILE of the installer).
#
#   single-node.sh build      build the web applications and the images of
#                             this checkout and save them to $WORK/images
#                             (the installer's IMAGES_DIR)
#   single-node.sh prepare    private CA, wildcard certificate *.$DOMAIN, a
#                             second runner address $ADMIN_CLIENT_IP, and
#                             /etc/hosts entries for the front's host names
#                             pointing at the runner's own address
#   single-node.sh install    run the installer as root (non-interactive)
#                             with ADMIN_ALLOW=$ADMIN_CLIENT_IP/32, then
#                             point admin.$DOMAIN at $ADMIN_CLIENT_IP
#   single-node.sh wait-ready wait until the portal, the Admin API and the
#                             issuer answer through the front with a
#                             certificate that verifies against the run's CA
#                             (each attempt's status codes are logged), and
#                             check that the admin host refuses the runner's
#                             primary address (HTTP 403)
#   single-node.sh restore-drill  back up with deploy/backup/backup.sh,
#                             remove the installation with its data
#                             (UNINSTALL=1 UNINSTALL_DATA=1), install again
#                             with RESTORE_DATA_DIR and RESTORE_SECRETS_DIR,
#                             and require the same internal CA and the same
#                             Keycloak user ID of bob (the Keycloak data
#                             volume came back, not a new realm import);
#                             issue #261. The tour then runs on the restored
#                             installation.
#   single-node.sh tour-env   write the tour's secrets file (the realm user
#                             bob as the allowed user, password from the
#                             installation's Secret) and print the variables
#                             the tour step exports (UXT_SECRETS_FILE,
#                             UXT_CA_FILE)
#   single-node.sh diagnostics  pods, events and logs after a failure
#
# ADMIN_ALLOW as on every real installation (issue #225): the list admits
# only $ADMIN_CLIENT_IP, an address of the runner on a dummy interface
# (TEST-NET-1, never routed), which is the source of every connection to
# admin.$DOMAIN on the runner once install has pointed the name there, so
# the tour's browser reaches the Admin UI. The installer itself needs every
# host name at one address (its DNS check), so the name moves only after it.
# The installer's own front check connects to the node's InternalIP (the
# primary address), which the list does not cover: the front answers it
# with 403, the path the installer has to accept.
#
# Nothing secret is printed: the CA key, the certificate key and the
# secrets file stay in $WORK (mode 0700), and $WORK is never uploaded.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$here/../../.." && pwd)
WORK=${WORK:-/tmp/e2e/single-node}
DOMAIN=${DOMAIN:-zeroray.test}
TAG=${TAG:-$(git -C "$ROOT" rev-parse --short=8 HEAD)}
REGISTRY=${REGISTRY:-ghcr.io/zerorayhq/zeroray}
TIMEOUT=${TIMEOUT:-15m}
ADMIN_CLIENT_IP=${ADMIN_CLIENT_IP:-192.0.2.10}
ADMIN_CLIENT_LINK=zradmin0

log() { printf '%s single-node: %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
die() { log "FAIL: $*"; exit 1; }

# The runner's own primary address: the front binds the node's ports 80 and
# 443, and the browser on the runner reaches them there (hostPort, as a
# browser in the network would).
host_ip() { ip -4 route get 1.1.1.1 | awk '{for (i = 1; i < NF; i++) if ($i == "src") {print $(i + 1); exit}}'; }

build() {
  mkdir -p "$WORK/images"
  chmod 700 "$WORK"
  log "building the web applications (make web-build)"
  make -C "$ROOT" web-build >/dev/null || die "make web-build failed"
  local c
  for c in controlplane dataplane; do
    log "building $REGISTRY/$c:$TAG"
    docker build -q -f "$ROOT/cmd/$c/Dockerfile" -t "$REGISTRY/$c:$TAG" "$ROOT" >/dev/null
  done
  log "building $REGISTRY/ray:$TAG (with guacd)"
  docker build -q -f "$ROOT/cmd/ray/Dockerfile" -t "zeroray/ray-static:$TAG" "$ROOT" >/dev/null
  docker build -q -f "$ROOT/deploy/ray/Dockerfile" --build-arg "RAY_BASE=zeroray/ray-static:$TAG" \
    -t "$REGISTRY/ray:$TAG" "$ROOT/deploy/ray" >/dev/null
  log "building $REGISTRY/acme-ca:$TAG"
  docker build -q -f "$ROOT/deploy/acme-ca/Dockerfile" -t "$REGISTRY/acme-ca:$TAG" "$ROOT/deploy/acme-ca" >/dev/null
  for c in controlplane dataplane ray acme-ca; do
    docker save -o "$WORK/images/$c.tar" "$REGISTRY/$c:$TAG"
  done
  ls -la "$WORK/images" >&2
}

prepare() {
  mkdir -p "$WORK/tls"
  chmod 700 "$WORK" "$WORK/tls"
  local d=$WORK/tls ip h
  if [[ ! -s "$d/ca.crt" ]]; then
    log "private CA and wildcard certificate *.$DOMAIN (valid 7 days)"
    ( umask 077
      openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7 \
        -subj "/CN=ZeroRay nightly test CA" -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout "$d/ca.key" -out "$d/ca.crt" 2>/dev/null
      openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=*.$DOMAIN" \
        -keyout "$d/tls.key" -out "$d/tls.csr" 2>/dev/null
      printf 'subjectAltName=DNS:*.%s\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature\nbasicConstraints=CA:FALSE\n' "$DOMAIN" > "$d/ext.cnf"
      openssl x509 -req -in "$d/tls.csr" -CA "$d/ca.crt" -CAkey "$d/ca.key" -CAcreateserial -days 7 \
        -extfile "$d/ext.cnf" -out "$d/tls.crt" 2>/dev/null )
    rm -f "$d/ca.key" "$d/tls.csr" "$d/ext.cnf" "$d/ca.srl"
  fi
  ip=$(host_ip)
  [[ -n "$ip" ]] || die "no primary IPv4 address on this runner"
  [[ "$ip" != "$ADMIN_CLIENT_IP" ]] || die "ADMIN_CLIENT_IP $ADMIN_CLIENT_IP is the runner's primary address"
  # A destination address of the host is also the source the kernel picks
  # for it, so connections to $ADMIN_CLIENT_IP come from it; the front's
  # hostPort (portmap DNAT of every local address) keeps that source.
  if ! ip link show "$ADMIN_CLIENT_LINK" >/dev/null 2>&1; then
    sudo ip link add "$ADMIN_CLIENT_LINK" type dummy
  fi
  sudo ip link set "$ADMIN_CLIENT_LINK" up
  ip -4 addr show dev "$ADMIN_CLIENT_LINK" | grep -q " $ADMIN_CLIENT_IP/" ||
    sudo ip addr add "$ADMIN_CLIENT_IP/32" dev "$ADMIN_CLIENT_LINK"
  for h in portal admin keycloak tunnel; do
    grep -q " $h\.$DOMAIN\$" /etc/hosts || echo "$ip $h.$DOMAIN" | sudo tee -a /etc/hosts >/dev/null
  done
  log "host names *.$DOMAIN -> $ip, admin client address $ADMIN_CLIENT_IP ($(grep -c "\.$DOMAIN\$" /etc/hosts) entries in /etc/hosts)"
}

# Extra installer settings of the next install (restore_drill).
RESTORE_ENV=()

install() {
  local d=$WORK/tls
  [[ -s "$d/tls.crt" ]] || die "run prepare first"
  [[ -s "$WORK/images/controlplane.tar" ]] || die "run build first"
  # GEOIP=off: no download from a third party in CI. The installer reads no
  # terminal; every setting comes from the environment.
  sudo env "${RESTORE_ENV[@]}" DOMAIN="$DOMAIN" TAG="$TAG" REGISTRY="$REGISTRY" IMAGES_DIR="$WORK/images" GEOIP=off \
    ADMIN_ALLOW="$ADMIN_CLIENT_IP/32" \
    TLS_CERT_FILE="$d/tls.crt" TLS_KEY_FILE="$d/tls.key" TLS_CA_FILE="$d/ca.crt" TIMEOUT="$TIMEOUT" \
    "$ROOT/deploy/single-node/install.sh" </dev/null
  # From now on the runner reaches admin.$DOMAIN from the allowed address.
  sudo sed -i "s/^[0-9.]* admin\.${DOMAIN//./\\.}\$/$ADMIN_CLIENT_IP admin.$DOMAIN/" /etc/hosts
  [[ "$(getent ahostsv4 "admin.$DOMAIN" | awk 'NR==1 {print $1}')" == "$ADMIN_CLIENT_IP" ]] ||
    die "admin.$DOMAIN does not resolve to $ADMIN_CLIENT_IP after the /etc/hosts change"
  log "admin.$DOMAIN -> $ADMIN_CLIENT_IP (the address ADMIN_ALLOW admits)"
}

wait_ready() {
  local ca=$WORK/tls/ca.crt deadline=$((SECONDS + 300)) codes p a k n ip
  ip=$(host_ip)
  while :; do
    p=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 --cacert "$ca" "https://portal.$DOMAIN/" || true)
    a=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 --cacert "$ca" "https://admin.$DOMAIN/api/admin/v1/auth/login-options" || true)
    k=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 --cacert "$ca" "https://keycloak.$DOMAIN/realms/zeroray-dev/.well-known/openid-configuration" || true)
    # From the primary address, which ADMIN_ALLOW does not cover: refused.
    n=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 --cacert "$ca" --resolve "admin.$DOMAIN:443:$ip" \
      "https://admin.$DOMAIN/api/admin/v1/auth/login-options" || true)
    codes="portal $p, admin $a, admin from $ip $n, issuer $k"
    if [[ "$p" =~ ^[234] && "$a" == 200 && "$n" == 403 && "$k" == 200 ]]; then log "through the front: $codes"; return 0; fi
    (( SECONDS < deadline )) || break
    log "waiting for the front: $codes"
    sleep 10
  done
  curl -sv -o /dev/null --max-time 10 --cacert "$ca" "https://admin.$DOMAIN/api/admin/v1/auth/login-options" 2>&1 | tail -n 25 >&2
  die "the installation does not answer through the front after 5 minutes: $codes"
}

# ca_fingerprint, keycloak_user_id: what must survive the restore.
ca_fingerprint() {
  sudo k3s kubectl -n zeroray-controlplane exec deploy/zeroray-controlplane -c controlplane -- \
    /usr/local/bin/controlplane pki trust-bundle -fingerprint
}
keycloak_user_id() {
  # shellcheck disable=SC2016 # expanded inside the pod
  sudo k3s kubectl -n zeroray-idp exec deploy/zeroray-keycloak -- /bin/sh -ec '
    c=$(mktemp); trap "rm -f $c" EXIT
    kc=/opt/keycloak/bin/kcadm.sh
    $kc config credentials --config "$c" --server http://localhost:8080 --realm master \
      --user "$KC_BOOTSTRAP_ADMIN_USERNAME" --password "$KC_BOOTSTRAP_ADMIN_PASSWORD" >/dev/null
    $kc get users --config "$c" -r zeroray-dev -q username=bob -q exact=true --fields id --format csv --noquotes'
}

restore_drill() {
  local b=$WORK/backup ca_before kc_before ca_after kc_after ip
  ca_before=$(ca_fingerprint)
  kc_before=$(keycloak_user_id)
  [[ "$ca_before" =~ ^[0-9a-f]{64}$ && -n "$kc_before" ]] || die "cannot read the CA fingerprint or bob's Keycloak user ID before the backup"
  log "backup (CA $ca_before, Keycloak user bob $kc_before)"
  # Both parts under $WORK on one filesystem: the drill restores at once.
  sudo env KUBECONFIG=/etc/rancher/k3s/k3s.yaml "$ROOT/deploy/backup/backup.sh" --same-place "$b/data" "$b/secrets"
  log "removing the installation with its data"
  sudo env UNINSTALL=1 UNINSTALL_DATA=1 UNINSTALL_UNMARKED=0 "$ROOT/deploy/single-node/install.sh" </dev/null
  # The installer's DNS check wants every host name at the runner's address.
  ip=$(host_ip)
  sudo sed -i "s/^[0-9.]* admin\.${DOMAIN//./\\.}\$/$ip admin.$DOMAIN/" /etc/hosts
  log "installing again from the backup"
  RESTORE_ENV=(RESTORE_DATA_DIR="$b/data" RESTORE_SECRETS_DIR="$b/secrets")
  install
  ca_after=$(ca_fingerprint)
  kc_after=$(keycloak_user_id)
  [[ "$ca_after" == "$ca_before" ]] || die "internal CA after the restore ($ca_after) differs from before ($ca_before)"
  [[ "$kc_after" == "$kc_before" ]] || die "Keycloak user bob after the restore ($kc_after) differs from before ($kc_before): the Keycloak data was not restored"
  sudo rm -rf -- "$b"
  log "restore drill passed (same CA, same Keycloak data)"
}

tour_env() {
  local secrets=$WORK/tour-secrets.json
  ( umask 077
    sudo k3s kubectl -n zeroray-controlplane get secret zeroray-generated -o json | python3 -c '
import base64, json, sys
d = json.load(sys.stdin)["data"]
print(json.dumps({"accounts": {"user-allowed": {"username": "bob", "password": base64.b64decode(d["bob-password"]).decode()}}}))' > "$secrets" )
  [[ -s "$secrets" ]] || die "no password for bob in Secret zeroray-controlplane/zeroray-generated"
  printf 'UXT_SECRETS_FILE=%s\nUXT_CA_FILE=%s\n' "$secrets" "$WORK/tls/ca.crt"
}

diagnostics() {
  set +e
  local k="sudo k3s kubectl"
  echo "----- nodes and pods"
  $k get nodes -o wide
  $k get pods -A -o wide
  echo "----- events (warnings)"
  $k get events -A --field-selector type=Warning --sort-by=.lastTimestamp | tail -n 60
  for sel in zeroray-front:app=zeroray-front zeroray-controlplane:app.kubernetes.io/name=zeroray \
    zeroray-dataplane:app.kubernetes.io/name=zeroray zeroray-idp:app.kubernetes.io/component=keycloak zeroray-ray:app=zeroray-ray; do
    echo "----- logs ${sel%%:*} (${sel#*:})"
    $k -n "${sel%%:*}" logs -l "${sel#*:}" --all-containers --prefix --tail=150 2>&1
  done
  echo "----- control plane service and endpoints"
  $k -n zeroray-controlplane get service,endpointslices -o wide
  echo "----- front routes"
  $k -n zeroray-front get configmap front-dynamic -o jsonpath='{.data.dynamic\.yaml}' 2>&1 | head -n 120
}

case "${1:-}" in
  build) build ;;
  prepare) prepare ;;
  install) install ;;
  wait-ready) wait_ready ;;
  restore-drill) restore_drill ;;
  tour-env) tour_env ;;
  diagnostics) diagnostics ;;
  *) echo "usage: $0 build|prepare|install|wait-ready|restore-drill|tour-env|diagnostics" >&2; exit 2 ;;
esac
