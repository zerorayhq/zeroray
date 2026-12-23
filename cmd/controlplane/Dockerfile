# syntax=docker/dockerfile:1.10
#
# ZeroRay control plane image (WS0 skeleton; WS12 owns release hardening:
# digests, SBOM, signing). The control plane uses cgo for the PKCS#11 binding
# (section 9, FR-CRT-04), so it is built with a cross C compiler per target
# architecture. The runtime is distroless with glibc (cc-debian13, ADR-0086,
# threat model F2): no shell, no package manager. The SoftHSM2 module is
# taken from Debian trixie's libsofthsm2 package together with any shared
# library the distroless base lacks, registered in the base's package
# database for the SBOM and the vulnerability scan, and checked at build time
# by loading it in the final file tree. The few operations the chart and the
# backup scripts ran with a shell (token initialization, waiting for the
# database, archiving the token directory) are subcommands of
# /usr/local/bin/zeroray-tools (deploy/cmd/zeroray-tools). A hardware HSM's
# PKCS#11 module is mounted into the container and selected with
# ZERORAY_KEY_PROVIDER_PKCS11_MODULE_PATH; it must bring any library that
# cc-debian13 does not have. Runs as UID 65532.
#
#   docker buildx build -f cmd/controlplane/Dockerfile --platform linux/amd64,linux/arm64 .

# Base images are pinned by tag and digest (ADR-0048 decision 7); update both
# together, the digest being that of the multi-platform image index.
ARG GO_IMAGE=docker.io/library/golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50
# SOFTHSM_IMAGE only supplies the SoftHSM2 module and is not part of the
# image; RUNTIME_IMAGE is the distroless base (glibc, libstdc++, OpenSSL 3).
ARG SOFTHSM_IMAGE=docker.io/library/debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
ARG RUNTIME_IMAGE=gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd

FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
ARG BUILDARCH
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG REVISION=unknown
# The golang image ships the native gcc; a cross compiler is added only when
# the target architecture differs from the build host.
RUN set -eu; \
    case "$BUILDARCH/$TARGETARCH" in \
      amd64/amd64|arm64/arm64) exit 0 ;; \
      */arm64) pkgs="gcc-aarch64-linux-gnu libc6-dev-arm64-cross" ;; \
      */amd64) pkgs="gcc-x86-64-linux-gnu libc6-dev-amd64-cross" ;; \
      *) echo "unsupported architecture $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    apt-get update; apt-get install -y --no-install-recommends $pkgs; rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY api/ api/
COPY cmd/ cmd/
COPY internal/ internal/
COPY deploy/cmd/ deploy/cmd/
COPY LICENSE deploy/supply-chain/image-licences.sh ./
# The admin UI Go package embeds web/admin/dist/app when it was built
# (npm ci && npm run build in web/admin, ADR-0031); without it the admin UI
# answers 503 and the Admin API works as before.
COPY web/admin/ web/admin/
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    set -eu; \
    case "$BUILDARCH/$TARGETARCH" in \
      amd64/amd64|arm64/arm64) CC=gcc ;; \
      */arm64) CC=aarch64-linux-gnu-gcc ;; \
      */amd64) CC=x86_64-linux-gnu-gcc ;; \
    esac; \
    CC=$CC CGO_ENABLED=1 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -tags pkcs11 -ldflags "-s -w -X main.version=${VERSION} -X main.revision=${REVISION}" \
      -o /out/controlplane ./cmd/controlplane; \
    CC=$CC CGO_ENABLED=1 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -tags pkcs11 -ldflags "-s -w" -o /out/zeroray-tools ./deploy/cmd/zeroray-tools

# Licence texts of ZeroRay, the Go standard library and every linked module
# (issue #40, ADR-0048). zeroray-tools links only the standard library and
# github.com/miekg/pkcs11, which the control plane binary links as well.
RUN --mount=type=cache,target=/go/pkg/mod ./image-licences.sh /out/licenses /out/controlplane

FROM ${RUNTIME_IMAGE} AS runtime-base

# The SoftHSM2 module for the target architecture (this stage runs on the
# target platform). Debian's security updates are applied first, as the
# former slim runtime did (ADR-0078 amendment of 2026-12-10). /out/rootfs
# receives the module, every library it needs that the distroless base does
# not provide, the copyright files and a status.d entry per Debian package,
# the format of the distroless package database, so the SBOM and the scan
# list them. The check at the end runs in a copy of the final file tree
# (base, binaries and /out/rootfs) under chroot as UID 65532: the loader must
# resolve every library of the control plane, zeroray-tools and the module,
# and token-init must create a token through the module and find it again.
FROM ${SOFTHSM_IMAGE} AS softhsm
ARG TARGETARCH
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends \
 && apt-get install -y --no-install-recommends libsofthsm2 \
 && rm -rf /var/lib/apt/lists/*
COPY --from=runtime-base / /verify/
COPY --from=build /out/controlplane /out/zeroray-tools /verify/usr/local/bin/
RUN set -eu; \
    link=/usr/lib/softhsm/libsofthsm2.so; \
    module=$(readlink -f "$link"); \
    files="$link $module"; \
    for lib in $(ldd "$module" | awk '$2 == "=>" && $3 ~ /^\// { print $3 }'); do \
      real=$(readlink -f "$lib"); \
      if [ ! -e "/verify$real" ]; then files="$files $real"; fi; \
    done; \
    mkdir -p /out/rootfs/var/lib/dpkg/status.d; \
    for f in $files; do cp -a --parents "$f" /out/rootfs/; done; \
    for pkg in $(for f in $files; do dpkg -S "$(readlink -f "$f")" | cut -d: -f1; done | sort -u); do \
      echo "package $pkg"; \
      dpkg-query -s "$pkg" | grep -v '^Status:' > "/out/rootfs/var/lib/dpkg/status.d/$pkg"; \
      cp "$(dpkg-query --control-path "$pkg" md5sums)" "/out/rootfs/var/lib/dpkg/status.d/$pkg.md5sums"; \
      cp -a --parents "/usr/share/doc/$pkg/copyright" /out/rootfs/; \
    done; \
    find /out/rootfs ! -type d | sort
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) ld=/lib64/ld-linux-x86-64.so.2 ;; \
      arm64) ld=/lib/ld-linux-aarch64.so.1 ;; \
      *) echo "unsupported architecture $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    cp -a /out/rootfs/. /verify/; \
    for f in /usr/local/bin/controlplane /usr/local/bin/zeroray-tools /usr/lib/softhsm/libsofthsm2.so; do \
      out=$(chroot /verify "$ld" --list "$f"); echo "$f:"; echo "$out"; \
      if echo "$out" | grep -q "not found"; then echo "$f: missing library" >&2; exit 1; fi; \
    done; \
    t=/verify/tmp/token-check; mkdir -p "$t/tokens"; \
    printf 'directories.tokendir = /tmp/token-check/tokens\nobjectstore.backend = file\n' > "$t/softhsm2.conf"; \
    printf 'build-check-pin\n' > "$t/pin"; \
    chown -R 65532:65532 "$t"; \
    for i in 1 2; do \
      SOFTHSM2_CONF=/tmp/token-check/softhsm2.conf chroot --userspec=65532:65532 /verify \
        /usr/local/bin/zeroray-tools token-init -module /usr/lib/softhsm/libsofthsm2.so -label build-check \
        -pin-file /tmp/token-check/pin -so-pin-file /tmp/token-check/pin; \
    done; \
    [ "$(ls "$t/tokens" | wc -l)" = 1 ]; \
    rm -rf "$t"

FROM runtime-base
# The distroless base cannot be upgraded in place (no package manager): a
# fixed vulnerability in one of its packages needs a new RUNTIME_IMAGE digest
# (ADR-0086). Its nonroot user is UID and GID 65532.
COPY --from=softhsm /out/rootfs/ /
COPY --from=build /out/controlplane /usr/local/bin/controlplane
COPY --from=build /out/zeroray-tools /usr/local/bin/zeroray-tools
COPY --from=build /out/licenses/ /licenses/
COPY db/migrations/ /usr/share/zeroray/migrations/
ENV ZERORAY_DATABASE_MIGRATIONS_DIR=/usr/share/zeroray/migrations
USER 65532:65532
# 443: admin UI and Admin API (section 5.1); 9090: /healthz, /readyz,
# /metrics. The control plane dials the data planes' 8443 and listens on
# nothing else.
# 9090 (observability) is reachable only with observability.tls and a non-loopback
# observability.listen_addr; by default it binds 127.0.0.1 (ADR-0008).
EXPOSE 443 9090
# The image has no HTTP client; the binary probes its own /readyz (ADR-0008).
# HEALTHCHECK gets no run arguments, so pass configuration through
# ZERORAY_CONFIG and environment variables, not -config.
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s CMD ["/usr/local/bin/controlplane", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/controlplane"]
