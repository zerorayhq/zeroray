# syntax=docker/dockerfile:1.10
#
# Sample remote-access targets for the end-to-end tests of WS6 (issue #115,
# specification sections 10 WS6 and WS12, FR-ACC-03). Test fixtures only:
# they are never part of a release and run only next to the ray of the
# k3d installation and the demo profile, on the ray's network, without
# published ports.
#
#   docker build -f deploy/targets/Dockerfile --target ssh    -t zeroray/target-ssh:ci    deploy/targets
#   docker build -f deploy/targets/Dockerfile --target telnet -t zeroray/target-telnet:ci deploy/targets
#   docker build -f deploy/targets/Dockerfile --target vnc    -t zeroray/target-vnc:ci    deploy/targets
#   docker build -f deploy/targets/Dockerfile --target rdp    -t zeroray/target-rdp:ci    deploy/targets
#
# Every target has one login, user "demo" (or the VNC password alone), whose
# password comes from TARGET_PASSWORD at start. Nothing secret is baked into
# the images: SSH host keys and the RDP TLS key are generated at start.
# The SSH, telnet and RDP daemons need root to switch to the logged-in user;
# the VNC target drops to "demo" before it starts the display.

ARG UBUNTU_IMAGE=docker.io/library/ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b

FROM ${UBUNTU_IMAGE} AS base
ENV DEBIAN_FRONTEND=noninteractive LANG=C.UTF-8
RUN useradd --create-home --shell /bin/bash --uid 1001 demo
COPY --chmod=0555 target-entrypoint.sh /usr/local/bin/target-entrypoint

FROM base AS ssh
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-server \
 && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_* \
 && printf '%s\n' 'PasswordAuthentication yes' 'KbdInteractiveAuthentication no' \
      'PermitRootLogin no' 'AllowUsers demo' 'X11Forwarding no' > /etc/ssh/sshd_config.d/zeroray-target.conf
EXPOSE 22
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s CMD ["/usr/local/bin/target-entrypoint", "healthcheck", "22"]
ENTRYPOINT ["/usr/local/bin/target-entrypoint", "ssh"]

FROM base AS telnet
RUN apt-get update \
 && apt-get install -y --no-install-recommends inetutils-telnetd inetutils-inetd \
 && rm -rf /var/lib/apt/lists/* \
 && echo 'telnet stream tcp nowait root /usr/sbin/telnetd telnetd' > /etc/inetd.conf
EXPOSE 23
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s CMD ["/usr/local/bin/target-entrypoint", "healthcheck", "23"]
ENTRYPOINT ["/usr/local/bin/target-entrypoint", "telnet"]

FROM base AS vnc
RUN apt-get update \
 && apt-get install -y --no-install-recommends x11vnc xvfb xterm \
 && rm -rf /var/lib/apt/lists/*
EXPOSE 5900
HEALTHCHECK --interval=10s --timeout=3s --start-period=15s CMD ["/usr/local/bin/target-entrypoint", "healthcheck", "5900"]
ENTRYPOINT ["/usr/local/bin/target-entrypoint", "vnc"]

FROM base AS rdp
RUN apt-get update \
 && apt-get install -y --no-install-recommends xrdp xorgxrdp xterm dbus-x11 ssl-cert openssl \
 && rm -rf /var/lib/apt/lists/* /etc/ssl/private/ssl-cert-snakeoil.key /etc/ssl/certs/ssl-cert-snakeoil.pem \
 && printf '%s\n' '#!/bin/sh' 'exec xterm' > /home/demo/.xsession \
 && chown demo:demo /home/demo/.xsession && chmod 0755 /home/demo/.xsession
EXPOSE 3389
HEALTHCHECK --interval=10s --timeout=3s --start-period=15s CMD ["/usr/local/bin/target-entrypoint", "healthcheck", "3389"]
ENTRYPOINT ["/usr/local/bin/target-entrypoint", "rdp"]
