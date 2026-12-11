#!/usr/bin/env bash
# The ray image's guacd against the sample SSH target with each type of
# pinned host key (ADR-0050 decision 11, issue #71, FR-ACC-03): the host
# key preference library that the image preloads into guacd must make an
# Ed25519, an ECDSA and an RSA pin work on a target that has all three, and
# a wrong key must be refused. Runs TestRealGuacdFirstSync of
# internal/ray/remote (README "Testing against a real guacd") against the
# images deploy/ci/k3d-install.sh built, so a change of guacd or libssh2 in
# deploy/ray/Dockerfile is checked on every k3d run (issue #256).
#
#   IMAGE_TAG=ci deploy/ci/guacd-hostkey-check.sh
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
IMAGE_TAG=${IMAGE_TAG:-ci}
NET=zr-hostkey-check
PORT=${GUACD_CHECK_PORT:-14822}
log() { printf '%s guacd-hostkey-check: %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
die() { log "FAIL: $*"; docker logs zr-hk-guacd 2>&1 | tail -n 40 >&2 || true; exit 1; }
cleanup() { docker rm -f zr-hk-guacd zr-hk-target >/dev/null 2>&1 || true; docker network rm "$NET" >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup

PW=$(od -An -N18 -tx1 /dev/urandom | tr -d ' \n')
docker network create "$NET" >/dev/null
docker run -d --name zr-hk-target --network "$NET" -e TARGET_PASSWORD="$PW" \
  --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add SETUID --cap-add SETGID \
  --cap-add KILL --cap-add AUDIT_WRITE --cap-add SYS_CHROOT --cap-add NET_BIND_SERVICE \
  "zeroray/target-ssh:$IMAGE_TAG" >/dev/null
# guacd of the ray image as the image runs it (user 65532, read-only root,
# the library preloaded), but listening on the test network.
docker run -d --name zr-hk-guacd --network "$NET" -p "127.0.0.1:$PORT:4822" --read-only --tmpfs /tmp \
  --user 65532:65532 -e HOME=/tmp -e LD_PRELOAD=/opt/zeroray/lib/zeroray-hostkey-pref.so \
  --entrypoint /opt/guacamole/sbin/guacd "zeroray/ray:$IMAGE_TAG" -f -b 0.0.0.0 -l 4822 -L debug >/dev/null
for _ in $(seq 60); do
  [[ "$(docker inspect -f '{{.State.Health.Status}}' zr-hk-target)" == healthy ]] && break
  sleep 2
done
[[ "$(docker inspect -f '{{.State.Health.Status}}' zr-hk-target)" == healthy ]] || die "the SSH target is not healthy"
[[ "$(docker inspect -f '{{.State.Running}}' zr-hk-guacd)" == true ]] || die "guacd of the ray image does not run"

run() {
  ( cd "$ROOT" && ZERORAY_TEST_GUACD_ADDR="127.0.0.1:$PORT" ZERORAY_TEST_TARGET=ssh=zr-hk-target:22 \
    ZERORAY_TEST_TARGET_PASSWORD="$PW" ZERORAY_TEST_HOST_KEY="$1" \
    go test -count=1 -run TestRealGuacdFirstSync ./internal/ray/remote/ >"$2" 2>&1 )
}
for t in ed25519 ecdsa rsa; do
  key=$(docker exec zr-hk-target cut -d' ' -f1,2 "/etc/ssh/ssh_host_${t}_key.pub")
  run "$key" "/tmp/guacd-hostkey-$t.log" || { cat "/tmp/guacd-hostkey-$t.log" >&2; die "the $t pin (${key%% *}) does not work with the ray image's guacd"; }
  log "pin of type ${key%% *}: session up"
done
# A well-formed Ed25519 key that is not the target's must be refused.
wrong=$(python3 -c '
import base64, os, struct
s = lambda b: struct.pack(">I", len(b)) + b
print("ssh-ed25519 " + base64.b64encode(s(b"ssh-ed25519") + s(os.urandom(32))).decode())')
if run "$wrong" /tmp/guacd-hostkey-wrong.log; then
  cat /tmp/guacd-hostkey-wrong.log >&2
  die "a wrong Ed25519 pin was accepted"
fi
log "wrong Ed25519 pin refused; PASS"
