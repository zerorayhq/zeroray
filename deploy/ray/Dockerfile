# syntax=docker/dockerfile:1.10
#
# ZeroRay ray image with guacd (specification sections 4.5 and 5.6,
# WS12 scope "ray image with guacd", FR-CON-01, FR-ACC-03, ADR-0035).
#
# The ray binary comes from the static image of cmd/ray/Dockerfile
# (RAY_BASE); guacd is built below from the Apache Guacamole server source
# release (Apache License 2.0) on Alpine Linux, pinned by the digest of its
# multi-arch index (linux/amd64 and linux/arm64). Both run in one container: guacd listens on
# 127.0.0.1:4822 only, so nothing outside the container can reach it, and the
# ray performs the Guacamole handshake itself (ADR-0029).
#
#   docker build -f cmd/ray/Dockerfile -t zeroray/ray-static:dev .
#   docker build -f deploy/ray/Dockerfile \
#     --build-arg RAY_BASE=zeroray/ray-static:dev \
#     -t zeroray/ray:dev deploy/ray

ARG RAY_BASE=zeroray/ray-static:dev
# guacd is built here from the Apache Guacamole 1.6.0 source release on a
# supported Alpine Linux base with OpenSSL 3 and the distribution's FreeRDP 3,
# libssh2, LibVNCServer and libwebsockets packages (issues #256 and #298,
# threat model F13, ADR-0035 amendments); the upstream guacamole/guacd image
# is still on Alpine 3.18 with OpenSSL 1.1 and FreeRDP 2. Alpine's
# freerdp-dev is the FreeRDP 3 line (the 2.x line is the freerdp2 package); the build
# stage below fails if configure picks anything but FreeRDP 3 or if a channel
# guacd needs is missing. Base pinned by tag and index digest
# (ADR-0048 decision 7); update both together.
# Bumping guacd: re-verify deploy/ray/hostkey-pref on the new release (the
# guacd details listed at the top of hostkey_pref.c, ADR-0050 decision 11)
# and rerun the real-guacd SSH pin test of internal/ray/remote/README.md.
ARG ALPINE_IMAGE=docker.io/library/alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
ARG GUACAMOLE_SERVER_VERSION=1.6.0
ARG GUACAMOLE_SERVER_SHA256=8bc45675da96d7b6f39728160181e3d4ff3c08f460f6d26de5805b642bf13f2b
ARG LIBTELNET_VERSION=0.23
# The SHA-256 of the libtelnet 0.23 release asset (the "make dist" archive of
# the GitHub release, 589940 bytes); distributions that package libtelnet pin
# the tag archive instead, which is a different file.
ARG LIBTELNET_SHA256=d2f01a9dc0cc01777844b6d27f0f836dad9a4b9a32a31c7bbde0762480262f25

# Build stage: libtelnet (not packaged for Alpine) and guacamole-server into
# /opt/guacamole, the prefix of the upstream image, so paths stay the same.
FROM ${ALPINE_IMAGE} AS guacd-build
ARG GUACAMOLE_SERVER_VERSION
ARG GUACAMOLE_SERVER_SHA256
ARG LIBTELNET_VERSION
ARG LIBTELNET_SHA256
RUN apk add --no-cache autoconf automake build-base cairo-dev freerdp-dev grep \
      libjpeg-turbo-dev libpng-dev libssh2-dev libtool libvncserver-dev libvorbis-dev libwebp-dev \
      libwebsockets-dev openssl-dev pango-dev pulseaudio-dev util-linux-dev
ADD https://archive.apache.org/dist/guacamole/${GUACAMOLE_SERVER_VERSION}/source/guacamole-server-${GUACAMOLE_SERVER_VERSION}.tar.gz /src/guacamole-server.tar.gz
ADD https://github.com/seanmiddleditch/libtelnet/releases/download/${LIBTELNET_VERSION}/libtelnet-${LIBTELNET_VERSION}.tar.gz /src/libtelnet.tar.gz
WORKDIR /src
# Both archives are checked against the pinned SHA-256 before anything is
# unpacked; a mismatch prints the archive's digest and fails the build.
RUN set -e; \
    check() { echo "$2  $1" | sha256sum -c - || { sha256sum "$1"; exit 1; }; }; \
    check guacamole-server.tar.gz "$GUACAMOLE_SERVER_SHA256"; \
    check libtelnet.tar.gz "$LIBTELNET_SHA256"; \
    mkdir libtelnet guacamole-server; \
    tar -xzf libtelnet.tar.gz --strip-components=1 -C libtelnet; \
    tar -xzf guacamole-server.tar.gz --strip-components=1 -C guacamole-server
# The release asset is a "make dist" archive that ships its configure script.
RUN set -e; cd libtelnet; \
    ./configure --prefix=/opt/guacamole --disable-static --disable-util; \
    make -j"$(nproc)"; make install
# -Wno-error as in the Alpine package: newer compilers warn where 1.6.0 was
# written for older ones, and FreeRDP 3 marks some calls 1.6.0 uses as
# deprecated. configure compiles its feature checks with -Werror ahead of
# CPPFLAGS, so -Wno-deprecated-declarations goes into CPPFLAGS: otherwise a
# deprecation warning hides the FreeRDP 3 context (FREERDP_HAS_CONTEXT) and
# the RDP plugin does not compile. guaclog and guacenc are not used by the ray.
# FreeRDP 3 (issue #298): configure must have chosen freerdp3/winpr3, and
# guacd's own channel plugins (guac-common-svc for its printer, drive and
# audio channels, guacai for audio input) land in FreeRDP 3's plugin
# directory /usr/lib/freerdp3. The FreeRDP channels guacd uses (cliprdr for
# the clipboard, drdynvc, disp for resize, rdpgfx for the display, rdpei)
# are checked by their log tags in the client library or in a plugin of that
# directory, whichever way the Alpine package builds them. RemoteApp
# (RAIL), which upstream reports broken with FreeRDP 3, is not offered by
# ZeroRay (internal/ray/remote/params.go).
RUN set -e; cd guacamole-server; \
    ./configure --prefix=/opt/guacamole --disable-static --disable-guaclog --disable-guacenc \
      --with-rdp --with-ssh --with-telnet --with-vnc --with-pango --with-terminal --with-webp \
      --disable-kubernetes \
      CPPFLAGS="-I/opt/guacamole/include -Wno-deprecated-declarations" \
      LDFLAGS="-L/opt/guacamole/lib -Wl,-rpath,/opt/guacamole/lib" \
      CFLAGS="-O2 -Wno-error"; \
    grep -Eq '^RDP_LIBS = .*-lfreerdp3' src/protocols/rdp/Makefile; \
    grep -q '^#define FREERDP_HAS_CONTEXT' config.h \
      || { grep -A40 'whether freerdp structs have a context' config.log; echo "configure did not detect the FreeRDP 3 context"; exit 1; }; \
    make -j"$(nproc)"; make install; \
    test -x /opt/guacamole/sbin/guacd; \
    for p in rdp ssh telnet vnc; do test -e /opt/guacamole/lib/libguac-client-$p.so.0; done; \
    if ls /opt/guacamole/lib/libguac-client-kubernetes* >/dev/null 2>&1; then exit 1; fi; \
    ls /usr/lib/freerdp3/*guac-common-svc*.so /usr/lib/freerdp3/*guacai*.so; \
    for c in cliprdr drdynvc disp rdpgfx rdpei; do \
      grep -rqs "com.freerdp.channels.$c.client" /usr/lib/libfreerdp-client3.so* /usr/lib/freerdp3/ \
        || { echo "FreeRDP 3 channel $c missing"; exit 1; }; \
    done; \
    mkdir -p /opt/guacamole/freerdp3; cp -a /usr/lib/freerdp3/*guac*.so /opt/guacamole/freerdp3/; \
    sh src/guacd-docker/bin/list-dependencies.sh /opt/guacamole/sbin/guacd /opt/guacamole/lib/libguac-client-*.so \
      /opt/guacamole/freerdp3/*guac*.so > /opt/guacamole/DEPENDENCIES; \
    cat /opt/guacamole/DEPENDENCIES; \
    if grep freerdp2 /opt/guacamole/DEPENDENCIES; then echo "FreeRDP 2 runtime dependency"; exit 1; fi

# guacd runtime: the built tree, its library packages, fonts for the
# terminal protocols, Ghostscript for RDP printing to PDF, and netcat for
# the health check. The library packages come from list-dependencies.sh, so
# FreeRDP 3's runtime package follows the build; no FreeRDP 2 package may be
# installed next to it. apk upgrade brings the base image's own packages
# (busybox, OpenSSL) to the fixed releases between digest bumps, so the
# image scan (ADR-0078) sees the current Alpine 3.24 packages.
FROM ${ALPINE_IMAGE} AS guacd
COPY --from=guacd-build /opt/guacamole /opt/guacamole
RUN apk upgrade --no-cache \
 && apk add --no-cache ca-certificates ghostscript netcat-openbsd terminus-font ttf-dejavu ttf-liberation \
 && xargs apk add --no-cache < /opt/guacamole/DEPENDENCIES \
 && if apk info -e freerdp2-libs >/dev/null; then echo "FreeRDP 2 installed"; exit 1; fi \
 && mkdir -p /usr/lib/freerdp3 && cp -a /opt/guacamole/freerdp3/. /usr/lib/freerdp3/ \
 && for c in cliprdr drdynvc disp rdpgfx rdpei; do \
      grep -rqs "com.freerdp.channels.$c.client" /usr/lib/libfreerdp-client3.so* /usr/lib/freerdp3/ \
        || { echo "FreeRDP 3 channel $c missing in the runtime image"; exit 1; }; \
    done \
 && rm -rf /opt/guacamole/include /opt/guacamole/freerdp3 /opt/guacamole/lib/*.la /opt/guacamole/lib/pkgconfig \
      /opt/guacamole/DEPENDENCIES
ENV LC_ALL=C.UTF-8 \
    LD_LIBRARY_PATH=/opt/guacamole/lib

FROM ${RAY_BASE} AS ray

# Licence texts of the guacd components with fixed modes (files 0444,
# directories 0555), independent of the checkout's umask. COPY --chmod cannot
# do this: an octal mode applies to the directories it creates as well.
FROM guacd AS licences
COPY licenses/ /out/
RUN find /out -type f -exec chmod 0444 {} + && find /out -type d -exec chmod 0555 {} +

# Host key algorithm preference for guacd's SSH connections (ADR-0050
# decision 11, issue #71): a small library preloaded into guacd that limits
# libssh2's host key algorithms to the type of the `host-key` parameter.
# Built on the guacd image itself, so it links against the same musl; it
# needs no guacd headers. The build fails when this guacd no longer has the
# symbols, sonames and argument name the library relies on. The compiler
# stays in this stage.
FROM guacd AS hostkeypref
RUN apk add --no-cache gcc musl-dev
COPY hostkey-pref/hostkey_pref.c /src/hostkey_pref.c
RUN set -e; \
    grep -q guac_user_parse_args_string /opt/guacamole/lib/libguac.so.25; \
    grep -q libssh2_session_method_pref /usr/lib/libssh2.so.1; \
    grep -q libssh2_session_handshake /opt/guacamole/lib/libguac-client-ssh.so.0; \
    grep -q host-key /opt/guacamole/lib/libguac-client-ssh.so.0; \
    mkdir -p /out; \
    gcc -std=c11 -O2 -Wall -Wextra -Werror -fPIC -shared \
      -o /out/zeroray-hostkey-pref.so /src/hostkey_pref.c

FROM guacd
COPY --from=ray /usr/local/bin/ray /usr/local/bin/ray
COPY --from=hostkeypref --chmod=0444 /out/zeroray-hostkey-pref.so /opt/zeroray/lib/zeroray-hostkey-pref.so
# State volume (key, certificate, configuration and the per-grant RDP drives
# under drive/), owned by the same non-root user as in the static image.
COPY --from=ray --chown=65532:65532 --chmod=0700 /var/lib/zeroray/ray /var/lib/zeroray/ray
COPY --chmod=0555 entrypoint.sh /usr/local/bin/zeroray-ray-entrypoint
# Licences (issue #40, ADR-0048): ZeroRay and the Go modules of the ray
# binary from the static image, the licence texts of the components the guacd
# image builds from source or takes from Alpine (see LICENSES.md),
# and the third-party notice; the full package list is the image's SBOM.
COPY --from=ray /licenses/ /licenses/
COPY --from=licences /out/ /licenses/guacd/
COPY --chmod=0444 LICENSES.md /licenses/THIRD_PARTY.md
# guacd and FreeRDP write their runtime files below HOME and TMPDIR; with a
# read-only root filesystem only the /tmp mount is writable.
ENV HOME=/tmp \
    TMPDIR=/tmp \
    ZERORAY_GUACD_LOG_LEVEL=info
USER 65532:65532
VOLUME ["/var/lib/zeroray/ray"]
# No inbound port is needed (FR-CON-01, NFR-SEC-02); guacd binds loopback only.
EXPOSE 9090
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s CMD ["/usr/local/bin/zeroray-ray-entrypoint", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/zeroray-ray-entrypoint"]
