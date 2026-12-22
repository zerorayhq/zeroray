# syntax=docker/dockerfile:1.10
#
# ZeroRay operator image (ADR-0085 decision 10; WS12 owns the release
# workflow: scan, SBOM, signing). Pure Go (CGO_ENABLED=0), static binary on distroless
# static, non-root. Build from the repository root:
#
#   docker buildx build -f cmd/operator/Dockerfile --platform linux/amd64,linux/arm64 .

# Base images are pinned by tag and digest (ADR-0048 decision 7); update both
# together, the digest being that of the multi-platform image index.
ARG GO_IMAGE=docker.io/library/golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG REVISION=unknown
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY api/ api/
COPY cmd/ cmd/
COPY internal/ internal/
COPY LICENSE deploy/supply-chain/image-licences.sh ./
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION} -X main.revision=${REVISION}" \
      -o /out/operator ./cmd/operator

# Licence texts of ZeroRay, the Go standard library and every linked module
# (issue #40, ADR-0048).
RUN --mount=type=cache,target=/go/pkg/mod ./image-licences.sh /out/licenses /out/operator

FROM ${RUNTIME_IMAGE}
COPY --from=build /out/operator /usr/local/bin/operator
COPY --from=build /out/licenses/ /licenses/
USER nonroot:nonroot
# The operator only dials out (Kubernetes API, Admin API). 9090 (observability)
# is reachable only with observability.tls and a non-loopback
# observability.listen_addr; by default it binds 127.0.0.1 (ADR-0008).
EXPOSE 9090
# The image has no HTTP client; the binary probes its own /readyz (ADR-0008).
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s CMD ["/usr/local/bin/operator", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/operator"]
