# ADR-0048: Supply chain: SBOM, signing, licence notices, digest pinning

- **Status:** accepted
- **Date:** 2026-11-26
- **Workstream:** WS12 (CI integration by WS0)
- **Issue:** #124, threat model finding F2 (`docs/security/threat-model.md`)

## Context

Section 8.4 requires for the supply chain "pinned dependencies, SBOM per image, signed images, distroless base,
non-root containers, read-only root filesystem", verified by WS12 CI checks. The threat model (T10, finding F2,
high) records that no SBOM and no signatures exist and that only the guacd base of the ray release image
is pinned by digest. The ray release image contains guacd with LibVNCServer (GPL-2.0-or-later), so issue
#124 also asked for a third-party licence notice and the handling of copyleft source.

The specification does not choose the tools, the key handling, where signatures live, or how licence
obligations are met. Constraints that apply:

- Images are distributed only through the project's private GitLab registry. The owner decided on 2026-11-25
  (#124) that, for this reason, no written GPL source offer is needed for now; the SBOM and the licence notice
  stay in scope.
- Image names and contents are private, so nothing may be sent to public transparency logs or certificate
  authorities.
- No secret may be in the repository, logs or fixtures.
- CI jobs and the `cmd/*/Dockerfile` files are owned by WS0 (and WS1, WS4, WS5); WS12 owns `deploy/`.

## Decision

1. **SBOM per image and platform.** `deploy/supply-chain/sbom.sh` writes one SPDX 2.3 JSON document per image
   and platform (`linux/amd64`, `linux/arm64`) with Syft, scanning the pushed image in the registry by digest.
   It records image, platform and digests in `images.txt` for the next steps.
2. **Key pair signing without public services.** `deploy/supply-chain/sign.sh` signs every image index and,
   recursively, every platform image with cosign and a project key pair, and attaches each platform's SBOM as a
   signed SPDX attestation (`cosign attest --type spdxjson`). Signatures and attestations are stored next to the
   image in the same registry. `deploy/supply-chain/signing-config.json` lists no certificate authority, no
   transparency log and no timestamp authority, so cosign contacts no public Sigstore service; verification is
   against the public key only (`--insecure-ignore-tlog`). Keyless signing was rejected because it would
   publish image names in the public Rekor log.
3. **Key handling.** The private key exists only as protected GitLab CI variables: `COSIGN_PRIVATE_KEY` (type
   file, the encrypted cosign key) and `COSIGN_PASSWORD` (masked). Whoever creates the key pair (a project
   maintainer, not an agent) commits only the public key as `deploy/supply-chain/cosign.pub`; `verify.sh` uses
   it. Rotation: a new pair, the new public key committed, images re-signed; old signatures stay verifiable with
   the old key from history. The key is not in the PKCS#11 token of section 5.14, because that token belongs to
   the running control plane, not to CI.
4. **Pinned tools.** Syft v1.57.2, cosign v3.1.6 and crane v0.22.1 are installed with `go install` at those
   versions (`deploy/supply-chain/tools.sh`), so the Go checksum database verifies them; no release binary is
   downloaded without verification. All three are Apache-2.0 licensed and actively maintained: Syft by Anchore,
   cosign by the Sigstore project (OpenSSF), crane by the go-containerregistry project; they run in CI only and
   are not part of any image.
5. **Licence notice from the SBOMs.** `deploy/supply-chain/notices.py` (Python standard library only) turns the
   SBOMs into `THIRD_PARTY_NOTICES.md`: every package with version and declared licence per image, and a section
   with the copyleft components (GPL, LGPL, AGPL, MPL, EPL, CDDL, EUPL, OSL, also in non-SPDX spellings such as
   `GPLv2+` or `LicenseRef-GPL`) and where their corresponding source
   is published (Debian snapshot, Alpine package index, Go module proxy, npm registry, or the SBOM's download
   location). Components that a scan cannot see because the upstream image builds them from source are listed
   in `deploy/supply-chain/extra-components.json`: for the ray release image guacamole-server 1.6.0,
   FreeRDP 2.11.7, LibVNCServer 0.9.15, libssh2 1.11.1 (development snapshot), libtelnet 0.23 and libwebsockets
   4.3.5, read from the pkg-config files of the pinned guacd image. The file is updated with `GUACD_IMAGE`.
6. **Copyleft source.** Following the owner's decision, no written source offer accompanies the images while
   they are only in the private registry. The notice states this policy and the trigger: before any image is
   distributed outside that registry (a public registry, a customer, an appliance), a written offer for the
   corresponding source of every copyleft component, or the source itself, must accompany it. The source
   locations in the notice are the starting point. The bundled MinIO (AGPL-3.0) is a test dependency used
   unmodified over the network and is not part of the ZeroRay images.
7. **Digest pinning.** Every third-party image is pinned by tag and digest:
   - Chart (`deploy/helm/zeroray/values.yaml`): `images.<name>.digest` for PostgreSQL, Keycloak, MinIO and the
     CloudNativePG operand. The chart renders `repository:tag@digest` and refuses a malformed digest. Keycloak
     moves from `quay.io` to the same project's Docker Hub repository so that every build host can resolve and
     check the digest.
   - `deploy/` Dockerfiles: the guacd and Ubuntu base images were already pinned by digest.
   - k3d profile: images imported into k3d nodes carry no registry digest, so `values-k3d.yaml` clears the
     digests; `deploy/ci/k3d-install.sh` pulls each image on the host by the digest from `values.yaml` and tags
     it, so a wrong pin still fails CI.
   - The CloudNativePG operator used by k3d is pinned through the SHA-256 of its release manifest (with
     `K3D_DATABASE=cloudnativepg`).
   - `cmd/*/Dockerfile` (Go builder, distroless and Debian bases) are pinned by WS0 and the co-owners in a
     separate change.
8. **CI integration (WS0).** A job on the default branch and on release tags runs, after `full: images` has
   pushed the images: `sbom.sh`, `sign.sh`, `notices.py`, then `verify.sh`, and keeps the SBOMs and the notice
   as job artifacts and release assets. Merge request pipelines do not sign. The chart tests in `deploy/`
   (`go test ./deploy/`) already run the digest checks and the notice generator's unit tests.

## Consequences

- The release images get an SBOM per platform, a signature and a signed SBOM attestation in the private
  registry; consumers verify with `deploy/supply-chain/verify.sh` and the committed public key.
- Signatures carry no transparency log entry or trusted timestamp: a leaked private key can sign images that
  verify. Protected variables, rotation on suspicion, and the registry's own access control limit this.
- Until the key pair is created and the CI job exists, the scripts are ready but nothing is signed; F2 stays
  open until the job runs on main.
- The SBOM of the ray release image shows the guacd base's Alpine 3.18 (end of life) with OpenSSL 1.1
  (`libssl1.1`, end of life). This is a known risk of the pinned upstream guacd 1.6.0 image (ADR-0035) and is
  recorded for the threat model; a newer guacd release or an own guacd build replaces it.
- Distroless: the data plane and the plain ray image are distroless; the control plane (cgo and PKCS#11)
  and the ray release image (guacd) are not. That part of F2 is not addressed here.

## Update for the public release

The project is now published as open source under AGPL-3.0, and the images are public on the GitHub
container registry. This supersedes the private-registry constraints above: every release carries a written
offer for the corresponding source of its GPL and LGPL components (`deploy/supply-chain/notices.py`), the
images are signed in the release workflow, and nothing about image names or contents is private any more.

## Update for Go module licences

ADR-0066 turns on Syft's Go module licence search in `sbom.sh` and makes `notices.py` fail on a Go module
without a licence and warn on any other component without one, with reviewed exceptions in
`deploy/supply-chain/licence-overrides.json`.

## Update for licence texts in the images

Issue #40 asks for the licence notice to ship inside the images, not only with the release. Every release
image now has `/licenses`:

- Control plane, data plane and ray: `deploy/supply-chain/image-licences.sh` runs in the build stage of
  `cmd/*/Dockerfile` after `go build`. It copies ZeroRay's `LICENSE`, the Go standard library's licence and
  the `LICENSE`, `LICENCE`, `COPYING`, `NOTICE` and `PATENTS` files of every module listed in the binary's
  build information (`go version -m`) from the module cache (`go mod download`, which fetches a module the
  cache lacks), writes an index (`README.md`), and fails the build when a module has no licence file or is
  replaced by a local directory. Only licence files in a module's root directory are collected; licence
  files in subdirectories (for example of vendored third-party code inside a module) are not. No new tool is needed; the operating system packages of the base
  image keep their copyright files in `/usr/share/doc`.
- Ray release image (`deploy/ray/Dockerfile`): keeps `/licenses` of the static ray image, adds the licence
  texts of the components the guacd base builds from source (`deploy/ray/licenses/`, taken from the upstream
  release tags named in `extra-components.json`; libssh2's is already in the base image) under
  `/licenses/guacd/`, and the notice with the written offer as `/licenses/THIRD_PARTY.md`.
- ACME CA image: `deploy/acme-ca/LICENSES.md` as `/licenses/THIRD_PARTY.md`, with the step programs, the
  Debian copyright files and the written offer. The licence files of the Go modules inside the upstream step
  binaries are not copied into the image; they are listed with their licences in the image's SBOM and in the
  release notice.

The texts in `deploy/ray/licenses/` are updated together with `GUACD_IMAGE` and `extra-components.json`.

## Update for keyless signing

ADR-0079 supersedes decisions 2 and 3: the key pair was never created, and the release workflow now signs the
images, their SBOMs (as blob signatures with Sigstore bundles) and the Helm chart keylessly with the GitHub Actions OIDC identity and the
public Sigstore services (Fulcio, Rekor). `signing-config.json`, `cosign.pub` and the `COSIGN_PRIVATE_KEY` and
`COSIGN_PASSWORD` secrets are no longer used; `verify.sh` checks the workflow identity instead of a key.

## Amendment of 2026-12-11: guacd built in the ray image (issue #256)

The ray image no longer starts from `GUACD_IMAGE` (ADR-0035 amendment of 2026-12-11). FreeRDP, LibVNCServer,
libssh2 and libwebsockets now come from Alpine packages of the pinned base, so they are in the image SBOM and
leave `extra-components.json`, which lists only the two source builds (guacamole-server, libtelnet; updated with
`GUACAMOLE_SERVER_VERSION` and `LIBTELNET_VERSION`). The texts in `deploy/ray/licenses/` stay, with libssh2's
`COPYING` added because Alpine's runtime package does not ship it; they are updated with those versions and when
the Alpine packages change their licence. The Alpine 3.18 risk named above is gone.


## Amendment of 2026-12-23: distroless control plane, ray image without apk (issue #255)

The distroless point under Consequences is resolved: the control plane image is distroless with glibc
(ADR-0086), and the ray release image keeps Alpine for guacd but removes apk-tools from its runtime (ADR-0035
amendment of 2026-12-23). The SBOM of the control plane image lists the distroless base's packages and
`libsofthsm2`, whose `status.d` entry the build adds.
