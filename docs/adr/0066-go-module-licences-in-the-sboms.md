# ADR-0066: Go module licences in the SBOMs and the licence notice

- **Status:** proposed
- **Date:** 2026-12-02
- **Workstream:** WS12 (deployment and packaging)
- **Issue:** #59 (follow-up of #40); amends ADR-0048 decisions 1, 5 and 6

## Context

ADR-0048 builds the third-party licence notice (`THIRD_PARTY_NOTICES.md`) from Syft SBOMs of the release
images. Syft lists the Go modules of every Go binary from its build information, but by default it does not
look up their licences (`golang.search-local-mod-cache-licenses` and `golang.search-remote-licenses` are off).
Every Go module therefore appeared as `NOASSERTION`, and `notices.py` could not tell whether it is copyleft.
MPL-2.0 modules were missing from the copyleft section with their source location: in the ACME CA image
(step-ca 0.30.2 links `hashicorp/vault/api`, `go-multierror`, `go-retryablehttp`, `hcl`, `go-sql-driver/mysql`
and others) and in the project's own images (`hashicorp/yamux`). Section 8.4 requires an SBOM per image;
FR-CRT-03 makes the step-ca image part of the release, so its notice must be complete as well.

Releases now run on GitHub Actions (`.github/workflows/release.yml`) with open network access, and the
supply-chain step runs in the job that has just built the Go binaries, so the module cache is warm.

Options considered:

1. **Syft's own Go licence search**, from the local module cache and then from the Go module proxy. It works
   for every Go binary in any image, including third-party binaries such as step-ca, without a separate list
   of modules, and the licences land in the SBOM itself (and so in the signed attestation).
2. **A separate resolver for the project's binaries** (`go-licenses`, or `go mod download -json` plus licence
   file detection). It needs a module list per binary, a second licence classifier, a new tool dependency, and
   does nothing for third-party images, which would stay on hand-kept lists.

## Decision

1. `deploy/supply-chain/sbom.sh` exports `SYFT_GOLANG_SEARCH_LOCAL_MOD_CACHE_LICENSES=true`,
   `SYFT_GOLANG_SEARCH_REMOTE_LICENSES=true` and `SYFT_GOLANG_LOCAL_MOD_CACHE_DIR=$(go env GOMODCACHE)` unless
   the caller sets them. Syft takes the licence from the module cache when the module is there and otherwise
   downloads the module zip from `GOPROXY` (default `https://proxy.golang.org`); the Go checksum database is
   not involved because only licence text is read. Syft records the result in `licenseConcluded`, which
   `notices.py` already reads. No new tool is added.
2. `deploy/supply-chain/notices.py` treats a component without a licence as a gap:
   - a Go module (`pkg:golang/...`) without a licence, or whose licence consists only of `LicenseRef-*` terms
     (Syft's name for a licence file it cannot classify, which could hide a copyleft licence), makes it exit 1 after writing the notice, so the release
     job fails before the GitHub release is created. Every published Go module can be resolved through the
     proxy, so a gap is a failed lookup (re-run the job) or a module without a classifiable licence file (add
     an override). An expression with at least one classified term, such as `AGPL-3.0-only AND LicenseRef-x`,
     counts as resolved;
   - any other component without a licence is a warning on stderr (a GitHub Actions `::warning::` annotation
     in Actions, `::error::` for Go modules);
   - the notice lists every such component in a section "Components without a detected licence" with its
     source location, so a reader sees the gap instead of a silent `NOASSERTION`.
3. `deploy/supply-chain/licence-overrides.json` holds reviewed licences for components whose SBOM entry has
   none usable (as defined in decision 2), keyed by package URL with (one version) or without (every version) `@version`, each with a reason.
   An override never replaces a licence that the SBOM has. It starts with the project's own main module
   (`AGPL-3.0-only`), whose version in a build from an untagged commit cannot be served by the proxy, and
   `github.com/AndreasBriese/bbloom` in step-ca (`MIT AND CC0-1.0`, one combined LICENSE file).
4. The `acme-ca` entries in `extra-components.json` stay: they name the image's three programs with their
   source archives. The per-module licences come from the SBOM.

## Consequences

- The notice of every release image lists MPL-2.0 (and any other copyleft) Go modules in the copyleft section
  with their proxy source archive, for the project's own binaries and for step-ca. Verified locally on
  2026-12-02 with Syft v1.57.2 against `smallstep/step-ca:0.30.2-hsm@sha256:22e4c0d7...` (377 Go modules,
  none `NOASSERTION`, 17 MPL-2.0, one `LicenseRef`-only module covered by an override) and against the data plane and ray binaries (`hashicorp/yamux` MPL-2.0).
- The release depends on the Go module proxy being reachable. A proxy outage, or a new unresolved module, fails
  the supply-chain step after the images and the chart are pushed but before they are signed and before the
  GitHub release is created: images and chart stay in the registry unsigned and without SBOM attestations until
  the release workflow is re-run (the manual re-run reuses the existing tag) or an override is added.
- The project's own module shows `AGPL-3.0-only AND LicenseRef-<hash>...`: Syft also classifies
  `deploy/helm/zeroray/NOTICE`, `deploy/ray/LICENSES.md` and `notices.py` in the module zip as unknown licence
  files. This is cosmetic; the module is in the copyleft section either way.
- Remaining gaps, for which no automatic check exists:
  - components that a scan cannot see because an upstream image builds them from source (guacd in the ray
    image) stay in `extra-components.json`, updated by hand with the base image (ADR-0048 decision 5);
  - a Go binary built without build information (for example stripped of it with a packer) shows no modules at
    all; none of the published images has one today;
  - non-Go components without a licence only warn, because Debian and Alpine packages without machine-readable
    copyright files are common and would block releases; they are listed in the notice with their source;
  - the copyleft classification is the `COPYLEFT` pattern of ADR-0048 decision 5 (GPL, LGPL, AGPL, MPL, EPL,
    CDDL, EUPL, OSL). Other licences with source or share-alike terms (for example CPL, SSPL, CC-BY-SA,
    Sleepycat) are not recognised and would appear only in the per-image table; none occurs in the current
    images;
  - third-party images that the chart pulls but the project does not publish (PostgreSQL, Keycloak, MinIO,
    CloudNativePG) are outside the notice, as before (`deploy/helm/zeroray/NOTICE` names them).
- Revisit when Syft changes its Go licence options, or if the release job loses network access (then point
  `SYFT_GOLANG_PROXY` at an internal proxy).
