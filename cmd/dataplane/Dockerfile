# syntax=docker/dockerfile:1.10
#
# ZeroRay dataplane image (WS0 skeleton; WS12 owns release hardening: digests,
# SBOM, signing). Pure Go (CGO_ENABLED=0), static binary on distroless
# static, non-root. Build from the repository root:
#
#   docker buildx build -f cmd/dataplane/Dockerfile --platform linux/amd64,linux/arm64 .

# Base images are pinned by tag and digest (ADR-0048 decision 7); update both
# together, the digest being that of the multi-platform image index.
ARG GO_IMAGE=docker.io/library/golang:1.27.4-trixie@sha256:430985542100b871e108ccc00e8dcc5eef08ca14ee5825e98ebf563d8ffec4ee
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
# The portal Go package embeds web/portal/dist/app when it was built
# (npm run build in web/portal, ADR-0011); without it the portal host
# answers 503.
COPY web/portal/ web/portal/
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION} -X main.revision=${REVISION}" \
      -o /out/dataplane ./cmd/dataplane

# Licence texts of ZeroRay, the Go standard library and every linked module
# (issue #40, ADR-0048).
RUN --mount=type=cache,target=/go/pkg/mod ./image-licences.sh /out/licenses /out/dataplane

FROM ${RUNTIME_IMAGE}
COPY --from=build /out/dataplane /usr/local/bin/dataplane
COPY --from=build /out/licenses/ /licenses/
USER nonroot:nonroot
# 443: portal, applications and ray tunnels; 8443: edge link opened
# by the control plane; 8444: peer relay; 9090: /healthz, /readyz, /metrics
# (sections 4.1, 5.4, 5.11).
# 9090 (observability) is reachable only with observability.tls and a non-loopback
# observability.listen_addr; by default it binds 127.0.0.1 (ADR-0008).
EXPOSE 443 8443 8444 9090
# The image has no HTTP client; the binary probes its own /readyz (ADR-0008).
# HEALTHCHECK gets no run arguments, so pass configuration through
# ZERORAY_CONFIG and environment variables, not -config.
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s CMD ["/usr/local/bin/dataplane", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/dataplane"]
