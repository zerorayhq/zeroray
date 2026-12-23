# Supply chain tooling

SBOMs, signatures, the third-party licence notice and the vulnerability scan of the release images
(specification section 8.4, ADR-0048, ADR-0078, ADR-0079). The release workflow runs these after the images are
pushed; all but `sign.sh` also run by hand.

```sh
docker login ghcr.io
deploy/supply-chain/sbom.sh out/sbom ghcr.io/zerorayhq/zeroray/ray:0.3.0 ...   # image tags have no "v"
deploy/supply-chain/sign.sh out/sbom ghcr.io/zerorayhq/zeroray/charts/zeroray@sha256:... \
  ghcr.io/zerorayhq/zeroray/charts/zeroray-operator@sha256:...   # GitHub Actions only (OIDC)
python3 deploy/supply-chain/notices.py out/sbom          # out/sbom/THIRD_PARTY_NOTICES.md
deploy/supply-chain/verify.sh --sboms out/sbom ghcr.io/zerorayhq/zeroray/ray@sha256:...
deploy/supply-chain/verify.sh --sums release/SHA256SUMS      # signed checksums of the release assets
deploy/supply-chain/vuln-scan.sh out/scan ghcr.io/zerorayhq/zeroray/ray:0.3.0 ...   # out/scan/report.md
```

| File | Purpose |
| --- | --- |
| `tools.sh` | Pinned Syft, cosign, crane and Trivy, installed with `go install` into `bin/supply-chain`; a cosign or crane on `PATH` that reports exactly the pinned version is used instead (linked into `bin/supply-chain`, its version checked again on every run); Syft and Trivy never come from `PATH` |
| `sbom.sh` | SPDX 2.3 JSON SBOM per image and platform, and `images.txt` (index and platform digest, SBOM file and its sha256); turns on Syft's Go module licence search (module cache, then the Go module proxy) |
| `sign.sh` | Keyless cosign signature of every image (recursive) and of other artifacts by digest (the Helm chart), and a blob signature with a Sigstore bundle (`<file>.sigstore.json`) for every SBOM and `images.txt`, so only hashes go to Rekor; `--blob <file>...` signs only the given files that way (the release's `SHA256SUMS`); needs the GitHub Actions OIDC token (ADR-0079) |
| `sign_plan.py` | What is signed: the image index digests the vulnerability scan recorded (`refs`), the check that the SBOM digests are the scanned ones (`compare`), the chart digest from `helm push` (`chart-ref`), the check that exactly the release charts `zeroray` and `zeroray-operator` are signed (`charts`), and the verification policy (`policy`) |
| `verify.sh` | Checks the signatures of images (every platform) and other artifacts, and with `--sboms <dir>` the SBOM and `images.txt` bundles, each SBOM's sha256 against the signed `images.txt`, and that every platform image has a signed SBOM, against the release workflow identity; with `--sums <file>` the bundle of the release's `SHA256SUMS` and every listed asset present next to it; with `--bundle <dir>` (and `--sboms`) that the ZeroRay images of an unpacked single-node bundle are platform images of the verified index digests |
| `release_sums.py` | The release assets (`assets`), `SHA256SUMS` over exactly those files, refusing a missing or stray file (`write`), and the check before the upload that the directory holds exactly the assets, `SHA256SUMS` and its bundle (`check`) |
| `notices.py` | `THIRD_PARTY_NOTICES.md` from the SBOMs, with the copyleft components and their source locations; fails on a Go module without a licence and warns on any other component without one (ADR-0066) |
| `image-licences.sh` | Licence texts for `/licenses` of an image, run in the build stage of `cmd/*/Dockerfile`: ZeroRay's `LICENSE`, the Go standard library's, and the licence files of every module in the binary's build information; fails on a module without one |
| `licence-overrides.json` | Reviewed licences for components whose SBOM entry has none, keyed by package URL (with or without version), each with a reason |
| `extra-components.json` | Components a scan cannot see or cannot license, per image: built from source in the ray image's guacd build stage (`ray`: guacamole-server and libtelnet; update with `GUACAMOLE_SERVER_VERSION` and `LIBTELNET_VERSION` in `deploy/ray/Dockerfile`), and the Go binaries built from source for the step-ca image (`acme-ca`; update with `deploy/acme-ca/build/go.mod`) |
| `vuln-scan.sh` | Trivy scan of every platform image of each pushed index in the registry (the index must contain every platform of `PLATFORMS`) (JSON, SARIF and table per platform image), then `vuln_gate.py`; exits 1 when the policy refuses the images (ADR-0078) |
| `index_platforms.py` | Platforms of a pushed image index for `vuln-scan.sh`; refuses a single-platform manifest or a missing platform, skips attestation entries |
| `vuln_gate.py` | Scan policy: a CRITICAL or HIGH vulnerability with a fix, or an end-of-life operating system, without a valid exception fails (ADR-0078, amendment of 2026-12-10); unfixed findings and lower severities are reported; an empty report is refused; writes `report.md` and `summary.txt` |
| `vuln-exceptions.json` | Reviewed exceptions of the scan: vulnerability ID, image names and package, a reason and an expiry at most 180 days ahead; or `"eosl": true` with image names, a reason and an expiry at most 90 days ahead for an end-of-life base; an expired entry stops applying |

Signing (ADR-0079) is keyless: there is no key pair and no secret. In the release job cosign exchanges the
job's OpenID Connect token (`permissions: id-token: write`) for a short-lived Sigstore certificate of the
workflow identity `https://github.com/zerorayhq/zeroray/.github/workflows/release.yml@<ref>`, and every
signature is recorded in the public Rekor log. `ci/scripts/supply-chain.sh` signs exactly the index digests in
the scan's `images.txt` and fails, before signing, when the SBOM digests differ from them; any signing or
verification failure fails the release. Verification policy (what `verify.sh` applies):

```sh
cosign verify <image>@sha256:<digest> \
  --certificate-identity-regexp '^https://github\.com/zerorayhq/zeroray/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

`COSIGN_CERTIFICATE_IDENTITY` makes `verify.sh` check one exact identity instead; the release job sets it to its
own. `verify.sh --release <tag>` accepts only that release's tag identity. Releases run only from their tag
(ADR-0079, amendment of 2026-12-23); v0.1.0-rc.3, v0.1.0-rc.4 and v0.1.0 were signed as the run on `main` and
verify only with `--release` naming one of them (`sign_plan.py` `LEGACY_MAIN_RELEASES`), which accepts
`release.yml@refs/heads/main` for exactly that release.

Release checksums (issue #226): after the last asset exists, the release job moves every file it uploads into
`bin/release`, `release_sums.py write` writes `SHA256SUMS` over exactly those files (the static binaries, the
single-node bundles and their `.sha256` files, the chart packages `zeroray-<version>.tgz` and
`zeroray-operator-<version>.tgz`, `supply-chain.tar.gz`, `image-scan.tar.gz`,
`image-scan-report.md`), `sign.sh --blob` signs it, `verify.sh --sums` verifies it against the run's identity,
and `release_sums.py check` confirms the directory right before `gh release create` uploads it. Operators check
downloads with `sha256sum -c --ignore-missing SHA256SUMS` after `cosign verify-blob --bundle
SHA256SUMS.sigstore.json SHA256SUMS` with the policy above, or with `verify.sh --sums`.

Running `verify.sh` (operators, [install.md](../../docs/operations/install.md#requirements-of-verifysh)): a
checkout of the release tag, bash, git, python3, `sha256sum`, `tar`, and network access to Sigstore
(`tuf-repo-cdn.sigstore.dev` for the trusted root) and, for image checks, `ghcr.io`. Released cosign v3.1.6 and
crane v0.22.1 binaries on `PATH` are used as they are; without them the script needs Go and network access to
`proxy.golang.org`, and its first run spends about five minutes on `go install`. `--sums` needs cosign only. On ghcr.io the signatures appear as tags named `sha256-<digest>` next to the images (the OCI referrers
fallback); they are not release images. `.github/workflows/signing-dry-run.yml` runs `sbom.sh`, `sign.sh` and
`verify.sh` for real from a pull request labeled `signing-dry-run`. Operator instructions: [docs/operations/install.md](../../docs/operations/install.md#verify-the-release-signatures).

Go module licences: Syft lists the modules of every Go binary from its build information. `sbom.sh` sets
`SYFT_GOLANG_SEARCH_LOCAL_MOD_CACHE_LICENSES` and `SYFT_GOLANG_SEARCH_REMOTE_LICENSES` to `true` and points Syft at
`go env GOMODCACHE`, so it reads each module's licence files from the module cache or downloads the module from
`GOPROXY` (default `https://proxy.golang.org`). The release job has network access, so this also covers the step-ca
binaries of the ACME CA image. If a module still has no licence, or only unclassified `LicenseRef-*` terms, `notices.py` writes the notice, lists the module under
"Components without a detected licence", and exits 1; re-run the release job (a transient proxy error) or add a reviewed
entry to `licence-overrides.json`. For an offline run set `SYFT_GOLANG_SEARCH_REMOTE_LICENSES=false` and expect the gaps.

Vulnerability scan (ADR-0078): `vuln-scan.sh` downloads Trivy's vulnerability database once per run (from
`mirror.gcr.io`, falling back to `ghcr.io`) into `TRIVY_CACHE_DIR` (default `bin/trivy-cache`) and judges every
image against it. It ignores any `trivy.yaml` or `.trivyignore` in the working directory: the only exceptions are
the entries of `vuln-exceptions.json`, each added and renewed through a reviewed pull request. To accept a finding,
add an entry scoped to the images and the package, a reason that says why ZeroRay is not affected (why the
vulnerable code is not reachable in that image) and what removes the entry, and an expiry; prefer fixing the
image: a newer base, `apt-get upgrade` in the build (`cmd/controlplane/Dockerfile`, `deploy/acme-ca/Dockerfile`),
or newer Go modules (for the ACME CA, `deploy/acme-ca/build/go.mod`). `SCAN_INSECURE_REGISTRY=1` scans a plain HTTP registry such as the nightly job's
local one.

Tests: `python3 -m unittest discover -s deploy/supply-chain -p 'test_*.py'` (also run by `go test ./deploy/`).
