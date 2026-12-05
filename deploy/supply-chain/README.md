# Supply chain tooling

SBOMs, signatures, the third-party licence notice and the vulnerability scan of the release images
(specification section 8.4, ADR-0048, ADR-0078). The release workflow runs these after the images are pushed;
they also run by hand.

```sh
docker login ghcr.io
deploy/supply-chain/sbom.sh out/sbom ghcr.io/zerorayhq/zeroray/ray:v0.3.0 ...
COSIGN_PRIVATE_KEY=... COSIGN_PASSWORD=... deploy/supply-chain/sign.sh out/sbom
python3 deploy/supply-chain/notices.py out/sbom          # out/sbom/THIRD_PARTY_NOTICES.md
deploy/supply-chain/verify.sh ghcr.io/zerorayhq/zeroray/ray:v0.3.0
deploy/supply-chain/vuln-scan.sh out/scan ghcr.io/zerorayhq/zeroray/ray:v0.3.0 ...   # out/scan/report.md
```

| File | Purpose |
| --- | --- |
| `tools.sh` | Pinned Syft, cosign, crane and Trivy, installed with `go install` into `bin/supply-chain` |
| `sbom.sh` | SPDX 2.3 JSON SBOM per image and platform, and `images.txt`; turns on Syft's Go module licence search (module cache, then the Go module proxy) |
| `sign.sh` | cosign signature of every image (recursive) and signed SBOM attestation per platform |
| `signing-config.json` | No certificate authority, transparency log or timestamp authority: nothing goes to public Sigstore services |
| `verify.sh` | Checks signatures and attestations against `cosign.pub` |
| `notices.py` | `THIRD_PARTY_NOTICES.md` from the SBOMs, with the copyleft components and their source locations; fails on a Go module without a licence and warns on any other component without one (ADR-0066) |
| `image-licences.sh` | Licence texts for `/licenses` of an image, run in the build stage of `cmd/*/Dockerfile`: ZeroRay's `LICENSE`, the Go standard library's, and the licence files of every module in the binary's build information; fails on a module without one |
| `licence-overrides.json` | Reviewed licences for components whose SBOM entry has none, keyed by package URL (with or without version), each with a reason |
| `extra-components.json` | Components a scan cannot see or cannot license, per image: built from source inside the guacd base image (`ray`; update with `GUACD_IMAGE`), and the Go binaries of the step-ca base image (`acme-ca`; update with the `FROM` of `deploy/acme-ca/Dockerfile`) |
| `vuln-scan.sh` | Trivy scan of every platform image of each pushed index in the registry (the index must contain every platform of `PLATFORMS`) (JSON, SARIF and table per platform image), then `vuln_gate.py`; exits 1 when the policy refuses the images (ADR-0078) |
| `index_platforms.py` | Platforms of a pushed image index for `vuln-scan.sh`; refuses a single-platform manifest or a missing platform, skips attestation entries |
| `vuln_gate.py` | Scan policy: a CRITICAL vulnerability with a fix, or an end-of-life operating system, without a valid exception fails; HIGH with a fix and unfixed findings are reported; an empty report is refused; writes `report.md` and `summary.txt` |
| `vuln-exceptions.json` | Reviewed exceptions of the scan: vulnerability ID, image names and package, a reason and an expiry at most 180 days ahead; or `"eosl": true` with image names, a reason and an expiry at most 90 days ahead for an end-of-life base; an expired entry stops applying |
| `cosign.pub` | Public key; added by the maintainer who creates the key pair (not yet present) |

Secrets: `COSIGN_PRIVATE_KEY` and `COSIGN_PASSWORD`, stored as GitHub Actions secrets of the release
environment. Never commit the private key.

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
add an entry scoped to the images and the package, a reason that says why ZeroRay is not affected and
what removes the entry, and an expiry; prefer fixing the image (a newer base, or `apt-get upgrade` in the build as
in `deploy/acme-ca/Dockerfile`). `SCAN_INSECURE_REGISTRY=1` scans a plain HTTP registry such as the nightly job's
local one.

Tests: `python3 -m unittest discover -s deploy/supply-chain -p 'test_*.py'` (also run by `go test ./deploy/`).
