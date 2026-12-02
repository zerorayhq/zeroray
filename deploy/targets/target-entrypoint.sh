#!/bin/bash
# Entry point of the sample remote-access targets (deploy/targets/Dockerfile).
#
#   target-entrypoint ssh|telnet|vnc|rdp   set the password and run the service
#   target-entrypoint healthcheck <port>   succeed when the port accepts connections
set -euo pipefail

if [[ "${1:-}" == "healthcheck" ]]; then
  # Fails (and exits non-zero under set -e) when nothing listens.
  exec 3<>"/dev/tcp/127.0.0.1/${2:?port}"
  exit 0
fi

# The password is set at start, never baked into the image; the k3d install
# generates a random one and hands it to the end-to-end suite.
password=${TARGET_PASSWORD:-}
if (( ${#password} < 12 )); then
  echo "TARGET_PASSWORD must be set (at least 12 characters)" >&2
  exit 2
fi
unset TARGET_PASSWORD

case "${1:-}" in
  ssh)
    printf 'demo:%s\n' "$password" | chpasswd
    ssh-keygen -A >/dev/null
    mkdir -p /run/sshd
    exec /usr/sbin/sshd -D -e
    ;;
  telnet)
    printf 'demo:%s\n' "$password" | chpasswd
    exec /usr/sbin/inetutils-inetd -d /etc/inetd.conf
    ;;
  vnc)
    # The VNC protocol has a password only (at most 8 characters are used).
    install -d -o demo -g demo -m 0700 /home/demo/.vnc
    runuser -u demo -- x11vnc -storepasswd "$password" /home/demo/.vnc/passwd >/dev/null
    exec runuser -u demo -- bash -c '
      Xvfb :0 -screen 0 1280x800x24 -nolisten tcp &
      for _ in $(seq 50); do [[ -e /tmp/.X11-unix/X0 ]] && break; sleep 0.1; done
      DISPLAY=:0 xterm &
      exec x11vnc -display :0 -rfbport 5900 -rfbauth /home/demo/.vnc/passwd -forever -shared -noxdamage -quiet'
    ;;
  rdp)
    printf 'demo:%s\n' "$password" | chpasswd
    # A fresh self-signed TLS certificate for every container.
    make-ssl-cert generate-default-snakeoil --force-overwrite
    install -d -o xrdp -g xrdp /run/xrdp
    rm -f /run/xrdp/xrdp.pid /run/xrdp/xrdp-sesman.pid
    /usr/sbin/xrdp-sesman
    exec /usr/sbin/xrdp --nodaemon
    ;;
  *)
    echo "usage: $0 ssh|telnet|vnc|rdp | healthcheck <port>" >&2
    exit 2
    ;;
esac
