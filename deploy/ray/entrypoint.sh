#!/bin/sh
# Entry point of the ray image with guacd (deploy/ray/Dockerfile,
# ADR-0035). It runs guacd on the loopback interface and the ray side by
# side, forwards SIGTERM and SIGINT to both, and exits as soon as either
# process ends, so that the container restart policy restarts both together.
#
#   zeroray-ray-entrypoint [ray arguments]
#   zeroray-ray-entrypoint healthcheck
#
# The health check passes only when guacd accepts connections on
# 127.0.0.1:4822 and the ray's own health check passes.
set -eu

GUACD=/opt/guacamole/sbin/guacd
RAY=/usr/local/bin/ray
GUACD_ADDR=127.0.0.1
GUACD_PORT=4822

if [ "${1:-}" = "healthcheck" ]; then
  # guacd answers a connection on its port; nc is netcat-openbsd, installed
  # in the image.
  nc -z -w 3 "$GUACD_ADDR" "$GUACD_PORT" || { echo "guacd is not listening on $GUACD_ADDR:$GUACD_PORT" >&2; exit 1; }
  exec "$RAY" healthcheck
fi

# guacd in the foreground (-f) on loopback only (-b, -l); its own log goes to
# stderr. The ray never passes guacd a recording or file path that the
# browser chose (ADR-0029). The preloaded library makes guacd's SSH
# connections negotiate the host key type of their `host-key` parameter, so
# a pin of any accepted type works (ADR-0050 decision 11); it is preloaded
# into guacd only, never into the ray.
LD_PRELOAD=/opt/zeroray/lib/zeroray-hostkey-pref.so "$GUACD" -f -b "$GUACD_ADDR" -l "$GUACD_PORT" -L "${ZERORAY_GUACD_LOG_LEVEL:-info}" &
guacd_pid=$!
"$RAY" "$@" &
ray_pid=$!

stop() {
  kill -TERM "$ray_pid" "$guacd_pid" 2>/dev/null || true
}
trap stop TERM INT

# Wait until one of the two processes ends. POSIX sh has no "wait -n", so
# poll; a signal interrupts the sleep and runs the trap.
while kill -0 "$guacd_pid" 2>/dev/null && kill -0 "$ray_pid" 2>/dev/null; do
  sleep 1 &
  wait $! 2>/dev/null || true
done

rc=0
if ! kill -0 "$ray_pid" 2>/dev/null; then
  wait "$ray_pid" 2>/dev/null || rc=$?
  echo "ray exited with status $rc; stopping guacd" >&2
else
  wait "$guacd_pid" 2>/dev/null || rc=$?
  echo "guacd exited with status $rc; stopping the ray" >&2
  [ "$rc" -ne 0 ] || rc=1
fi
stop
wait 2>/dev/null || true
exit "$rc"
