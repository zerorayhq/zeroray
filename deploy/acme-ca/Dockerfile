# Private ACME CA of the ZeroRay chart (FR-CRT-03, FR-CRT-04, ADR-0056):
# the upstream step-ca HSM build (CGO, with the PKCS#11 KMS and
# step-kms-plugin), unmodified, plus SoftHSM2 as the initial token and the
# chart's init script. A hardware HSM replaces SoftHSM2 by mounting its
# module and changing acmeCA.pkcs11.modulePath.
FROM docker.io/smallstep/step-ca:0.30.2-hsm@sha256:22e4c0d73b10a031fed40a31d0736c2f4538995da2c083556565dd282a9d2c92
USER root
# The base image is pinned by digest; the softhsm2 package version follows
# Debian trixie's updates at build time (the SBOM records it). The upstream
# image is Debian 13.4 and is not rebuilt for Debian's security updates, so
# the build applies them (apt-get upgrade): without it the release
# vulnerability scan finds critical fixed vulnerabilities in OpenSSL, GnuTLS,
# Unbound, Brotli, GLib and Perl (ADR-0078).
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends \
 && apt-get install -y --no-install-recommends softhsm2 \
 && rm -rf /var/lib/apt/lists/* \
 && test -e /usr/lib/softhsm/libsofthsm2.so
# The upstream binary carries the file capability cap_net_bind_service. The
# chart drops all capabilities and sets no_new_privs, and the kernel then
# refuses to exec a file with capabilities ("operation not permitted"). The
# CA listens on 9000, so a copy without the capability (cp keeps no xattrs)
# replaces it.
RUN cp /usr/local/bin/step-ca /usr/local/bin/step-ca.nocap \
 && mv -f /usr/local/bin/step-ca.nocap /usr/local/bin/step-ca \
 && chmod 0755 /usr/local/bin/step-ca
COPY init.sh /usr/local/bin/zeroray-acme-ca-init
# Third-party licence notice (issue #40, ADR-0048); the full package list is
# the image's SBOM.
COPY --chmod=0444 LICENSES.md /licenses/THIRD_PARTY.md
USER 1000:1000
ENV STEPPATH=/home/step
ENTRYPOINT []
CMD ["/usr/local/bin/step-ca", "/etc/zeroray/acme-ca/ca.json"]
