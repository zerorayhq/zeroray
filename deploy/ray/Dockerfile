# syntax=docker/dockerfile:1.10
#
# ZeroRay ray image with guacd (specification sections 4.5 and 5.6,
# WS12 scope "ray image with guacd", FR-CON-01, FR-ACC-03, ADR-0035).
#
# The ray binary comes from the static image of cmd/ray/Dockerfile
# (RAY_BASE); guacd comes from the Apache Guacamole server image
# (Apache License 2.0), pinned by the digest of its multi-arch index
# (linux/amd64 and linux/arm64). Both run in one container: guacd listens on
# 127.0.0.1:4822 only, so nothing outside the container can reach it, and the
# ray performs the Guacamole handshake itself (ADR-0029).
#
#   docker build -f cmd/ray/Dockerfile -t zeroray/ray-static:dev .
#   docker build -f deploy/ray/Dockerfile \
#     --build-arg RAY_BASE=zeroray/ray-static:dev \
#     -t zeroray/ray:dev deploy/ray

ARG RAY_BASE=zeroray/ray-static:dev
# Bumping guacd: re-verify deploy/ray/hostkey-pref on the new release (the
# guacd details listed at the top of hostkey_pref.c, ADR-0050 decision 11)
# and rerun the real-guacd SSH pin test of internal/ray/remote/README.md.
ARG GUACD_IMAGE=docker.io/guacamole/guacd:1.6.0@sha256:8974eaa9ba32f713daf311e7cc8cd7e4cdfba1edea39eed75524e78ef4b08f4f

FROM ${RAY_BASE} AS ray

# Licence texts of the guacd components with fixed modes (files 0444,
# directories 0555), independent of the checkout's umask. COPY --chmod cannot
# do this: an octal mode applies to the directories it creates as well.
FROM ${GUACD_IMAGE} AS licences
USER root
COPY licenses/ /out/
RUN find /out -type f -exec chmod 0444 {} + && find /out -type d -exec chmod 0555 {} +

# Host key algorithm preference for guacd's SSH connections (ADR-0050
# decision 11, issue #71): a small library preloaded into guacd that limits
# libssh2's host key algorithms to the type of the `host-key` parameter.
# Built on the guacd image itself, so it links against the same musl; it
# needs no guacd headers. The build fails when this guacd no longer has the
# symbols, sonames and argument name the library relies on. The compiler
# stays in this stage.
FROM ${GUACD_IMAGE} AS hostkeypref
USER root
RUN apk add --no-cache gcc musl-dev
COPY hostkey-pref/hostkey_pref.c /src/hostkey_pref.c
RUN set -e; \
    grep -q guac_user_parse_args_string /opt/guacamole/lib/libguac.so.25; \
    grep -q libssh2_session_method_pref /opt/guacamole/lib/libssh2.so.1; \
    grep -q libssh2_session_handshake /opt/guacamole/lib/libguac-client-ssh.so.0; \
    grep -q host-key /opt/guacamole/lib/libguac-client-ssh.so.0; \
    mkdir -p /out; \
    gcc -std=c11 -O2 -Wall -Wextra -Werror -fPIC -shared \
      -o /out/zeroray-hostkey-pref.so /src/hostkey_pref.c

FROM ${GUACD_IMAGE}
COPY --from=ray /usr/local/bin/ray /usr/local/bin/ray
COPY --from=hostkeypref --chmod=0444 /out/zeroray-hostkey-pref.so /opt/zeroray/lib/zeroray-hostkey-pref.so
# State volume (key, certificate, configuration and the per-grant RDP drives
# under drive/), owned by the same non-root user as in the static image.
COPY --from=ray --chown=65532:65532 --chmod=0700 /var/lib/zeroray/ray /var/lib/zeroray/ray
COPY --chmod=0555 entrypoint.sh /usr/local/bin/zeroray-ray-entrypoint
# Licences (issue #40, ADR-0048): ZeroRay and the Go modules of the ray
# binary from the static image, the licence texts of the components the guacd
# base builds from source (libssh2's is already in /opt/guacamole/share/doc),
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
