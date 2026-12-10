# syntax=docker/dockerfile:1.10
#
# ZeroRay control plane image (WS0 skeleton; WS12 owns release hardening:
# digests, SBOM, signing). The control plane uses cgo for the PKCS#11 binding
# (section 9, FR-CRT-04), so it is built with a cross C compiler per target
# architecture and runs on Debian slim, which provides glibc and the SoftHSM2
# module. A hardware HSM's PKCS#11 module is mounted into the container and
# selected with ZERORAY_KEY_PROVIDER_PKCS11_MODULE_PATH. Runs as UID 65532.
#
#   docker buildx build -f cmd/controlplane/Dockerfile --platform linux/amd64,linux/arm64 .

# Base images are pinned by tag and digest (ADR-0048 decision 7); update both
# together, the digest being that of the multi-platform image index.
ARG GO_IMAGE=docker.io/library/golang:1.27.4-trixie@sha256:430985542100b871e108ccc00e8dcc5eef08ca14ee5825e98ebf563d8ffec4ee
ARG RUNTIME_IMAGE=docker.io/library/debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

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
      -o /out/controlplane ./cmd/controlplane

# Licence texts of ZeroRay, the Go standard library and every linked module
# (issue #40, ADR-0048).
RUN --mount=type=cache,target=/go/pkg/mod ./image-licences.sh /out/licenses /out/controlplane

FROM ${RUNTIME_IMAGE}
# The runtime base is pinned by digest, but Debian's slim image lags behind
# trixie's security updates; apt-get upgrade applies them at build time (the
# SBOM records the versions), so a fixed CRITICAL or HIGH vulnerability in a
# base package does not block the release scan until the next digest bump
# (ADR-0078 amendment of 2026-12-10, issue #275).
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends \
 && apt-get install -y --no-install-recommends ca-certificates softhsm2 \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --gid 65532 nonroot \
 && useradd --uid 65532 --gid 65532 --no-create-home --shell /usr/sbin/nologin nonroot
COPY --from=build /out/controlplane /usr/local/bin/controlplane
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
