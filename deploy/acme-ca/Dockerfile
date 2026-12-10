# syntax=docker/dockerfile:1.10
#
# Private ACME CA of the ZeroRay chart (FR-CRT-03, FR-CRT-04, ADR-0056):
# step-ca with the PKCS#11 KMS, the step CLI and step-kms-plugin, plus
# SoftHSM2 as the initial token and the chart's init script. A hardware HSM
# replaces SoftHSM2 by mounting its module and changing
# acmeCA.pkcs11.modulePath.
#
# The three programs are built here from their unmodified upstream source at
# the release tags named in build/go.mod, with the Go toolchain of the
# project's other images and the dependency versions of build/go.sum, which
# carry the security fixes that the upstream release images lack (ADR-0056
# amendment of 2026-12-10, ADR-0078, issue #275). Like the upstream HSM build,
# step-ca and step-kms-plugin are linked with CGO for PKCS#11; YubiKey PIV
# support is left out (tag noyubikey), so the image needs no PC/SC library.
#
#   docker buildx build -f deploy/acme-ca/Dockerfile --platform linux/amd64,linux/arm64 deploy/acme-ca

# Base images are pinned by tag and digest (ADR-0048 decision 7); update both
# together, the digest being that of the multi-platform image index. Same
# images as cmd/controlplane/Dockerfile.
ARG GO_IMAGE=docker.io/library/golang:1.27.4-trixie@sha256:430985542100b871e108ccc00e8dcc5eef08ca14ee5825e98ebf563d8ffec4ee
ARG RUNTIME_IMAGE=docker.io/library/debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
ARG BUILDARCH
ARG TARGETOS
ARG TARGETARCH
# Versions reported by "step-ca version" and friends; they must match the
# tool modules of build/go.mod (checked by deploy/supply-chain/test_notices.py).
ARG STEP_CA_VERSION=0.30.2
ARG STEP_CLI_VERSION=0.31.0
ARG STEP_KMS_PLUGIN_VERSION=0.17.0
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
COPY build/go.mod build/go.sum ./
# Exactly build/go.mod and go.sum (verified against the Go checksum
# database), with the image's own toolchain.
ENV GOFLAGS=-mod=readonly GOTOOLCHAIN=local
RUN --mount=type=cache,target=/go/pkg/mod go mod download
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    set -eu; \
    case "$BUILDARCH/$TARGETARCH" in \
      amd64/amd64|arm64/arm64) CC=gcc ;; \
      */arm64) CC=aarch64-linux-gnu-gcc ;; \
      */amd64) CC=x86_64-linux-gnu-gcc ;; \
    esac; \
    export CC GOOS=$TARGETOS GOARCH=$TARGETARCH; \
    CGO_ENABLED=1 go build -trimpath -tags noyubikey -ldflags "-s -w -X main.Version=${STEP_CA_VERSION}" \
      -o /out/step-ca github.com/smallstep/certificates/cmd/step-ca; \
    CGO_ENABLED=1 go build -trimpath -tags noyubikey \
      -ldflags "-s -w -X github.com/smallstep/step-kms-plugin/cmd.Version=${STEP_KMS_PLUGIN_VERSION}" \
      -o /out/step-kms-plugin github.com/smallstep/step-kms-plugin; \
    CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.Version=${STEP_CLI_VERSION}" \
      -o /out/step github.com/smallstep/cli/cmd/step

FROM ${RUNTIME_IMAGE}
# The runtime base is pinned by digest; the build applies the Debian security
# updates published since that digest (apt-get upgrade), so the package
# versions follow Debian trixie at build time (the SBOM records them) and a
# fixed vulnerability in a base package does not wait for the next digest
# bump (ADR-0078). curl serves the init script's ConfigMap update.
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends \
 && apt-get install -y --no-install-recommends ca-certificates curl softhsm2 \
 && rm -rf /var/lib/apt/lists/* \
 && test -e /usr/lib/softhsm/libsofthsm2.so \
 && groupadd --gid 1000 step \
 && useradd --uid 1000 --gid 1000 --home-dir /home/step --create-home --shell /usr/sbin/nologin step
# The binaries carry no file capabilities: the chart drops all capabilities
# and sets no_new_privs, and the CA listens on 9000.
COPY --from=build /out/step-ca /out/step /out/step-kms-plugin /usr/local/bin/
COPY init.sh /usr/local/bin/zeroray-acme-ca-init
# Third-party licence notice (issue #40, ADR-0048); the full package list is
# the image's SBOM.
COPY --chmod=0444 LICENSES.md /licenses/THIRD_PARTY.md
USER 1000:1000
ENV STEPPATH=/home/step
CMD ["/usr/local/bin/step-ca", "/etc/zeroray/acme-ca/ca.json"]
