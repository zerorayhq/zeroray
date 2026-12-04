# syntax=docker/dockerfile:1.10
#
# Feature tour kit image (ADR-0061, issue #158): the tourkit test services
# (test/e2e/cmd/tourkit) on distroless static, non-root. A test fixture,
# never part of a ZeroRay deliverable. deploy/ci/k3d-install.sh builds the
# static binary on the host and this image around it:
#
#   CGO_ENABLED=0 go build -trimpath -o <dir>/tourkit ./test/e2e/cmd/tourkit
#   docker build -f test/e2e/tour/kit/Dockerfile -t zeroray/tourkit:ci <dir>

# Same pinned runtime base as the data plane image (ADR-0048 decision 7).
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
FROM ${RUNTIME_IMAGE}
COPY tourkit /usr/local/bin/tourkit
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/tourkit"]
