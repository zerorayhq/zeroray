# Supply chain tooling

SBOMs, signatures and the third-party licence notice of the release images (specification section 8.4,
ADR-0048). The CI job of the default branch runs these after the images are pushed; they also run by hand.

```sh
docker login ghcr.io
deploy/supply-chain/sbom.sh out/sbom ghcr.io/zerorayhq/zeroray/ray:v0.3.0 ...
COSIGN_PRIVATE_KEY=... COSIGN_PASSWORD=... deploy/supply-chain/sign.sh out/sbom
python3 deploy/supply-chain/notices.py out/sbom          # out/sbom/THIRD_PARTY_NOTICES.md
deploy/supply-chain/verify.sh ghcr.io/zerorayhq/zeroray/ray:v0.3.0
```

| File | Purpose |
| --- | --- |
| `tools.sh` | Pinned Syft, cosign and crane, installed with `go install` into `bin/supply-chain` |
| `sbom.sh` | SPDX 2.3 JSON SBOM per image and platform, and `images.txt`; turns on Syft's Go module licence search (module cache, then the Go module proxy) |
| `sign.sh` | cosign signature of every image (recursive) and signed SBOM attestation per platform |
| `signing-config.json` | No certificate authority, transparency log or timestamp authority: nothing goes to public Sigstore services |
| `verify.sh` | Checks signatures and attestations against `cosign.pub` |
| `notices.py` | `THIRD_PARTY_NOTICES.md` from the SBOMs, with the copyleft components and their source locations; fails on a Go module without a licence and warns on any other component without one (ADR-0066) |
| `image-licences.sh` | Licence texts for `/licenses` of an image, run in the build stage of `cmd/*/Dockerfile`: ZeroRay's `LICENSE`, the Go standard library's, and the licence files of every module in the binary's build information; fails on a module without one |
| `licence-overrides.json` | Reviewed licences for components whose SBOM entry has none, keyed by package URL (with or without version), each with a reason |
| `extra-components.json` | Components a scan cannot see or cannot license, per image: built from source inside the guacd base image (`ray`; update with `GUACD_IMAGE`), and the Go binaries of the step-ca base image (`acme-ca`; update with the `FROM` of `deploy/acme-ca/Dockerfile`) |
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

Tests: `python3 -m unittest discover -s deploy/supply-chain -p 'test_*.py'` (also run by `go test ./deploy/`).
