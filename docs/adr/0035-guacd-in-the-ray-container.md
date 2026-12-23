# ADR-0035: guacd in the ray container

- **Status:** proposed
- **Date:** 2026-11-24
- **Workstream:** WS12
- **Issue:** #115 (requests from WS6 on #104)

## Context

Section 4.5 places Apache Guacamole's `guacd` "in the ray container, listening on loopback only", and
section 10 WS12 asks for a ray image that contains it. ADR-0029 (WS6) makes the ray dial guacd at
`127.0.0.1:4822` and put the per-grant RDP drives below `/var/lib/zeroray/ray/drive/`. The WS0
ray image (`cmd/ray/Dockerfile`) is a static Go binary on distroless static, which cannot run
guacd: guacd is a C program with FreeRDP, libssh2, libvncserver and their libraries. The specification does not
say how the two processes share one container, which base image carries guacd, or how the image is built.

## Decision

1. **One container, two processes.** `deploy/ray/Dockerfile` builds the release ray image on top
   of the upstream Apache Guacamole server image `guacamole/guacd` (Apache License 2.0, multi-arch amd64 and
   arm64), pinned by the digest of its index. It copies the ray binary and the state directory from the
   static image (`RAY_BASE`, built from `cmd/ray/Dockerfile`), so the Go build stays in one place.
2. **A small supervisor as entry point.** `deploy/ray/entrypoint.sh` starts guacd in the foreground on
   `127.0.0.1:4822` and the ray, forwards SIGTERM and SIGINT to both and exits as soon as either one ends,
   with the ray's status or a non-zero status for guacd. The container restart policy (Compose
   `unless-stopped`) restarts both together; no separate init system is added.
3. **Loopback only.** guacd binds `127.0.0.1` explicitly instead of the upstream image's `0.0.0.0`, so nothing
   on the ray's network, including the targets, can open a guacd session. The ray alone talks to
   guacd and passes only parameters derived from the signed stream header (ADR-0029).
4. **Same user and volume as before.** The image runs as UID 65532 with a read-only root filesystem, no
   capabilities and the same state volume, so existing rays keep their identity when they switch
   images. guacd and FreeRDP use `HOME=/tmp` and `TMPDIR=/tmp`; the Compose file mounts a 64 MiB tmpfs there.
   The RDP drives live in the state volume below `drive/`, as ADR-0029 decides, and are writable by guacd
   because it runs as the same user.
5. **Health.** The image's health check (`zeroray-ray-entrypoint healthcheck`) passes only when guacd
   accepts connections on `127.0.0.1:4822` and the ray's own `healthcheck` passes (ADR-0008).
6. **Sample targets are test fixtures.** `deploy/targets/Dockerfile` builds SSH, telnet, VNC and RDP targets
   on Ubuntu 24.04 (pinned by digest) for the WS6 end-to-end tests and the demo profile;
   `deploy/ray/compose.targets.yaml` runs them next to the ray without published ports. Their
   password comes from the environment at start, and SSH host keys and the RDP TLS key are generated at start,
   so the images hold no secret. They are never published as release images. As test fixtures they are exempt
   from the non-root and read-only root filesystem rule of section 10 WS12: the SSH, telnet and RDP daemons
   need root to switch to the logged-in user. All four share one Compose capability set: every capability is
   dropped except the few the daemons together need, and `no-new-privileges` is set. Besides the named
   GPL packages (inetutils-telnetd, x11vnc), the Ubuntu base and the X11 and xrdp dependencies add many more
   GPL and LGPL packages; if the images are ever published, for example for the demo profile, the
   corresponding source must be offered with them (tracked with the release licence notices in #124).

## Consequences

- The release ray image is the guacd image; WS0's `make images-multiarch` must build
  `deploy/ray/Dockerfile` on top of the static image when it publishes `ray` (requested on #115).
  Until then CI builds it in `deploy/ci/k3d-install.sh`.
- The image is Alpine-based and much larger than the distroless one (about 400 MB). The vulnerability scan and
  the SBOM of WS12 cover it; a newer guacd release means a new digest in the Dockerfile.
- A guacd crash restarts the ray too, which drops the tunnel briefly. This is accepted: remote sessions
  cannot work without guacd, and HTTP sessions reconnect.
- If guacd is ever needed without a ray process (for example in a Kubernetes ray pod), it can run
  as a sidecar that shares the pod's loopback with the same command line.

## Amendment of 2026-12-11: own guacd build on a supported base (issue #256, threat model F13)

The upstream guacd 1.6.0 image is based on Alpine 3.18, which is past its end of life, with OpenSSL 1.1. The
ray image no longer starts from it. `deploy/ray/Dockerfile` now builds guacd itself:

- The base is a current Alpine release pinned by tag and digest in the `FROM` lines; a base past its end of life
  fails the release vulnerability scan (ADR-0078), because the end-of-life exception for `ray` is removed.
- guacamole-server 1.6.0 is downloaded from the Apache release archive and checked against a pinned SHA-256.
  Alpine's FreeRDP 2, libssh2, libvncserver, Pango and OpenSSL 3 packages provide the protocol libraries.
  Alpine does not package libtelnet, so libtelnet 0.23 is built from its release tarball, checked against a
  pinned SHA-256 of the GitHub release asset.
- guacd is installed under `/opt/guacamole` with the same command line, user, volume and health check as before
  (points 2 to 5 above stay valid). The FreeRDP channel plugins that guacamole-server installs are kept.
- The Kubernetes protocol plugin is not built (`--disable-kubernetes`, checked in the build stage); the ray serves
  RDP, SSH, telnet and VNC only.
- The licence notice (`deploy/ray/LICENSES.md`, `deploy/supply-chain/extra-components.json`) lists the two
  source builds; the Alpine packages are covered by the image SBOM, and libssh2's licence text is added to
  `deploy/ray/licenses/` because Alpine's runtime package does not ship it (ADR-0048 amendment).
- The k3d job runs the real-guacd SSH pin test against the built image (`deploy/ci/guacd-hostkey-check.sh`):
  Ed25519, ECDSA and RSA pins must work through the host key preference library (ADR-0050 decision 11) and a
  wrong key must be refused.
- Residual risk: RDP uses Alpine's FreeRDP 2 package, the line upstream guacd 1.6.0 also defaults to. FreeRDP
  itself develops only 3.x, so fixes for 2.x depend on the distribution. Building against FreeRDP 3, which
  guacamole-server 1.6.0 supports, is follow-up issue #298.

A new guacd release means new version and digest ARGs in the Dockerfile; a new Alpine release means a new
Alpine tag and digest in the `FROM` lines (Dependabot proposes them, ADR-0086 amendment of 2026-12-23). Both are re-verified before they are changed.

## Amendment of 2026-12-23: minimal runtime, not distroless (issue #255, threat model F2)

Section 8.4 asks for distroless bases. The ray release image stays on the digest-pinned Alpine base of the
amendment above, which is minimal but not distroless, and this is the decided deviation:

- guacd is a C program linked against musl and some forty Alpine library packages (FreeRDP 2, libssh2,
  LibVNCServer, Pango, Cairo, OpenSSL 3, fonts, Ghostscript). A distroless image would mean copying that closure
  by hand without a package database, which the SBOM and the vulnerability scan (ADR-0078) rely on; a glibc
  distroless base would mean rebuilding guacd and its dependency tree against Debian. Neither is reasonable
  for the residual gain.
- The entry point (decision 2) is a busybox shell script that supervises guacd and the ray; its health check
  uses netcat. Replacing it with a Go supervisor is possible but would change the contract between the two
  processes that ADR-0029 and the k3d checks rely on; it is not done here.
- What is removed: the runtime has no package manager. The final stage starts from a `guacd-runtime` stage that
  runs `apk del apk-tools` and checks that `apk` is gone and the package database is kept for the SBOM and the
  scan. The compiler of the host key preference library stays in its own stage (`TestRayImageHostKeyPref_FR_ACC_03`).
- Unchanged: UID 65532, read-only root filesystem with a tmpfs or emptyDir on `/tmp`, no capabilities and
  guacd on loopback only. The Compose file sets them (`TestRayCompose_FR_CON_01` checks the user, the read-only
  root filesystem and the dropped capabilities), and so does the Kubernetes example
  `deploy/kubernetes/ray.yaml` (`runAsNonRoot`, `readOnlyRootFilesystem`, an emptyDir on `/tmp`).

`TestDistrolessImages_NFR_OPS_01` fails if the final stage stops starting from `guacd-runtime` or that stage
stops removing apk-tools.
