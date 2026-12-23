# ADR-0086: Distroless control plane image and zeroray-tools

- **Status:** proposed
- **Date:** 2026-12-23
- **Workstream:** WS12
- **Issue:** #255 (part of #246), threat model finding F2
- **Requirements:** section 8.4 (supply chain: "distroless base, non-root containers, read-only root filesystem"),
  NFR-OPS-01 (chart install, upgrade and the backup and restore drill keep working), FR-CRT-04 (PKCS#11 key store)
- **Amends:** ADR-0006 decision 11 (control plane runtime image); see also the ADR-0035 amendment of 2026-12-23

## Context

Section 8.4 requires distroless base images. The data plane, the plain ray and the operator are distroless
static. The control plane was not (ADR-0006 decision 11): it is a cgo binary (PKCS#11 through
`github.com/miekg/pkcs11`) and loads the SoftHSM2 module, which is a C++ library linked against glibc,
libstdc++ and OpenSSL 3, so its runtime was `debian:trixie-slim` with the `softhsm2` package. That image
carried a shell, apt, coreutils and the SoftHSM2 command line tools, and the chart, the backup scripts and the
CI jobs had come to rely on them:

- the `token-init` init container ran a `/bin/sh` script with `softhsm2-util --show-slots | grep` and
  `softhsm2-util --init-token`;
- the `wait-for-database` init container used bash's `/dev/tcp`, `seq` and `timeout`;
- `deploy/backup/backup.sh` ran `tar` in the control plane container (hot copy of the token directory), and
  the backup and restore volume pods ran the control plane image with `/bin/sh -c "sleep 600"`, `tar`, `find`,
  `mktemp` and `mv`;
- the k3d jobs probed Keycloak and MinIO with bash from the control plane container, read a mounted file with
  `cat`, ran the network policy probe pods with bash, and initialized the stand-in HSM token of the HA job with
  `softhsm2-util`.

ADR-0006 already allowed WS12 to harden the image "for example a distroless base with the SoftHSM2 libraries
copied in" without changing code.

## Decision

1. **Base.** The control plane runtime is `gcr.io/distroless/cc-debian13:nonroot`, pinned by tag and the digest
   of its multi-platform index (ADR-0048 decision 7) in the runtime stage's `FROM` line. It provides glibc, libgcc, libstdc++,
   OpenSSL 3 (`libssl3t64`), CA certificates, tzdata and the `nonroot` user (UID and GID 65532), and no shell or
   package manager. `base-debian13` was not chosen because it lacks libstdc++, which SoftHSM2 needs.
2. **SoftHSM2 module from Debian, registered for the scan.** A build stage on `debian:trixie-slim`
   (Debian slim, digest-pinned, not part of the image) installs `libsofthsm2` after `apt-get upgrade`, so
   the module follows trixie's security updates at build time as before. It copies into the image the module
   (`/usr/lib/softhsm/libsofthsm2.so` and its target) and every shared library that `ldd` reports and the
   distroless base does not contain (today none: the base has all of them). For each Debian package that owns
   a copied file it adds a `/var/lib/dpkg/status.d/<package>` entry and its `md5sums`, the format of the
   distroless package database, and the package's copyright file, so the SBOM and the vulnerability scan
   (ADR-0078) list `libsofthsm2` with its version. The `softhsm2-common` configuration and the SoftHSM2
   command line tools are not copied: the chart passes `SOFTHSM2_CONF`.
3. **Build-time check in the final file tree.** The same stage copies the distroless base, the control plane
   binary, `zeroray-tools` and the copied files into one tree and, under `chroot`, (a) lists the libraries of
   the two binaries and the module with the base's own loader and fails on any "not found", and (b) runs
   `zeroray-tools token-init` twice as UID 65532 against a throwaway token directory: the module must load,
   create a token and find it again. A base or Debian update that breaks the module fails the image build
   rather than an installation.
4. **zeroray-tools instead of a shell.** A second small Go program, `deploy/cmd/zeroray-tools` (standard
   library and `github.com/miekg/pkcs11`, built with the control plane's cgo toolchain and the `pkcs11` tag),
   is installed at `/usr/local/bin/zeroray-tools`. Its subcommands take fixed arguments and are not an
   interpreter:
   - `token-init`: initializes the SoftHSM2 token with the label if no initialized token has it, and sets the
     user PIN of a token whose initialization stopped before that; PINs come from files or standard input,
     never from arguments. It replaces the shell script of the chart's `token-init` container and of the HA job.
   - `wait-tcp`: the chart's `wait-for-database` container.
   - `archive [-z] [-exclude PATH] DIR` and `extract [-z] DIR`: tar archives with the member names of
     `tar -C DIR -c .`, so archives of earlier backups restore with the new scripts and the new archives
     still list with `tar -t`. `extract` keeps the former semantics (old entries removed, unpack into a staging
     directory inside the volume, entries moved up, the volume root untouched, modes less the umask, owners and
     times not restored) and refuses members outside the directory (absolute names, `..`, writes through
     symbolic links, via `os.Root`).
   - `sleep`: keeps the backup and restore volume pods running.
   - `http-get` (plain `http://` only), `tcp-probe` and `cat`: the reachability, network policy and mounted
     file checks of the k3d jobs (`deploy/ci/k3d-install.sh`, `k3d-split.sh`).
   The control plane binary stays the entry point; `controlplane healthcheck`, `migrate` and
   `pki trust-bundle` are unchanged.
5. **One tools image.** All backup and restore volume pods, including those for the private ACME CA's,
   MinIO's and Keycloak's volumes, now run the control plane image with `zeroray-tools` as the pod's user, so no
   other image needs a shell for the drill. The restore script's `IMAGE` override must name a control plane
   image of this release or later.
6. **No in-place upgrades of base packages.** The distroless base cannot run `apt-get upgrade`. A fixed
   vulnerability in one of its packages needs a new digest of the distroless base (distroless images are rebuilt with
   Debian's security updates); until then the release scan blocks on a fixable HIGH or CRITICAL finding as
   ADR-0078 decides. The SoftHSM2 module itself still comes from an upgraded trixie stage.

## Consequences

- The control plane image has no shell, package manager or SoftHSM2 tools; a compromise of the control plane
  process or an `exec` into the container finds only the two Go programs. `kubectl exec ... -- sh` no longer
  works for debugging; use `kubectl debug` with an ephemeral container of your own image.
- A hardware HSM's PKCS#11 module, mounted at `controlplane.pkcs11.moduleMountPath`, must find its libraries in
  cc-debian13 or bring them in the mounted directory (for example with an `RPATH` of `$ORIGIN`); vendor modules
  that relied on further Debian packages of the slim image need that change. The chart README says so.
- The backup and restore scripts of this release need a control plane image of this release or later
  (`zeroray-tools`); archives of earlier backups restore unchanged.
- `TestDistrolessImages_NFR_OPS_01` (`deploy`) fails if the final stage gains a `RUN`, if the base is not the
  digest-pinned cc-debian13, if a chart container or a backup pod runs anything but the two programs from the
  control plane image, or if the ray image regains `apk`. `deploy/cmd/zeroray-tools` has its own tests,
  including a token initialization against a real SoftHSM2 when one is installed.
- Base updates are a digest bump of the distroless runtime stage (and of the Debian stage for the module).
  Dependabot proposes them weekly (`.github/dependabot.yml`, ecosystem `docker`): every base image is written by
  tag and digest in its `FROM` line, where Dependabot can read it (amendment of 2026-12-23).
- The private ACME CA image (`deploy/acme-ca`, ADR-0056) keeps its Debian slim base: step-ca's init script and
  its ConfigMap update need a shell and curl. It is not part of finding F2's scope (the specification's
  release images of the three runtime components); hardening it the same way is possible later.

## Amendment 2026-12-23: base images in FROM lines

Dependabot's `docker` updates were configured for the image directories but never proposed an update: they
read `FROM` lines and did not resolve the `*_IMAGE` build arguments that named the bases. Every Dockerfile now
writes its base images by tag and digest directly in the `FROM` line, and `deploy` `TestImagesPinnedByDigest_SupplyChain` fails on a
base image in a build argument or without tag and digest. The operator image and the tour kit image joined the
Dependabot directories.
