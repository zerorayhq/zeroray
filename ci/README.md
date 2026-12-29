# CI rules

ZeroRay's CI runs on GitHub Actions. The workflows live in [`.github/workflows/`](../.github/workflows/); the
helper scripts they call live in [`ci/scripts/`](scripts/).

| Workflow | Runs on | What |
| --- | --- | --- |
| `CI` ([ci.yml](../.github/workflows/ci.yml)) | every pull request, every push to `main` | `make check-generated`, `make lint` (with the breaking-change checks against the last release: OpenAPI and `buf breaking`, ADR-0083), `make test` (with the pinned envtest binaries of `deploy/ci/envtest-assets.sh` in `KUBEBUILDER_ASSETS`, so the operator's envtest and the operator chart's API server test run), PKCS#11 tests against SoftHSM2, `make build`, cgo-free builds of the data plane, the ray and the Kubernetes operator, requirement traceability; portal and admin UI checks with Playwright against their fakes in Chromium, Firefox and WebKit, the portal also in the Edge of the runner image (FR-ACC-01, issue #268); remote client unit tests; type check of the end-to-end browser suite, type check and unit tests of the feature tour suite (the tour-coverage guard itself runs in `make test`, ADR-0061) |
| `End-to-end on k3d` ([e2e.yml](../.github/workflows/e2e.yml)) | every push to `main`, manual runs, calls from the `Release` workflow, pull requests labeled `full-e2e` | Helm install on a fresh k3d cluster (`deploy/ci/k3d-install.sh`), the Kubernetes operator on that cluster (`deploy/ci/k3d-operator.sh`, FR-ADM-08, ADR-0085: installed with `operator.enabled`, custom resources checked in the Admin API with their `managed_by` marker, updates of an application, a policy and a ray group with their observedGeneration, drift correction, name, policy and ownership guards, deletion and Retain, then switched off again; on failure the custom resources, the operator and its API tokens are removed best-effort), the live end-to-end flows A and C and the metrics check of the shipped dashboards and alert rules (`test/e2e`, scraping through `ci/scripts/k3d-scrape-metrics.sh`), flows A and B in Chromium, the tour kit (echo target, webhook stub, syslog sink, `test/e2e/tour/kit/README.md`), the feature tour at level `full` in Chromium on the same cluster with the artifact `feature-tour` (report, `failures.json`, evidence; NFR-QA-02, `test/e2e/tour/README.md`; an active feature that is not run fails it, and a manual run with the input `tour_require_all_pass` makes every non-passing feature fail it for release runs), then the backup and restore drill with a recording the tour made (`deploy/ci/k3d-backup-drill.sh`, ADR-0055, issue #261: back up, delete the installation, restore, and require the same replay bytes with a passed integrity check, the rays online again, the same CAs and a valid audit chain), then live flow A on the restored installation, the unit, contract and PKCS#11 tests again for their `go test -json` events, and the strict V1 requirement traceability gate; on failure `ci/scripts/k3d-diagnostics.sh` keeps pod logs, events, descriptions and the kernel's crash reports as an artifact |
| `Nightly on k3d` ([nightly.yml](../.github/workflows/nightly.yml)) | every night at 02:17 UTC on `main`, manual runs, calls from other workflows, pull requests labeled `nightly-e2e` (or `split-topology`, `single-node-upgrade`, `upgrade-ha` or `existing-cluster` for that job only) | the feature tour features whose installation the k3d job does not build (ADR-0061, amendment of 2026-12-05): `deploy/ci/k3d-install.sh` with kube-prometheus-stack (`deploy/ci/nightly/`, pinned version and SHA-256) and the chart's monitoring switches, then the tour with profile `k3d-monitoring` under the strict gate (`monitoring.prometheus-operator` and `monitoring.security-metrics`, FR-MON-04, FR-MON-05); on failure the diagnostics and the tour evidence are kept as the artifact `feature-tour-nightly`. A second job runs the single-node installer `deploy/single-node/install.sh` on the runner itself (`deploy/ci/nightly/single-node.sh`: images of the commit, names in `/etc/hosts`, a private CA made for the run through the installer's own-certificate settings), a backup and restore drill (a recorded SSH session before the backup: a sample SSH target in a namespace of its own, a realm user with TOTP, an application with recording mode `required`, and one session through the portal and the IF-7 channel with `deploy/ci/recordsession`; then back up, remove the installation with its data, install again with `RESTORE_DATA_DIR` and `RESTORE_SECRETS_DIR`; same CA and Keycloak data, and the same replay bytes of the recording with a passed integrity check required, as in the k3d drill; issue #261), then the tour on the restored installation with profile `single-node` under the strict gate (`login.single-node-identity-provider-pages`, FR-IDN-01); artifact `feature-tour-nightly-single-node`. The job `single-node-upgrade` (NFR-OPS-01, issue #260) installs the previous release (`PREV_VERSION`) on the runner the way a pilot does, through the commit's `get.sh` (the release's signed `SHA256SUMS` checked with cosign, the bundle's own installer and images), runs the commit's installer over it with the commit's images (`deploy/ci/nightly/single-node.sh install-previous` and `upgrade`), requires the same internal CA, master key marker, ray groups, rays, identity providers and Keycloak user ID of bob as before, no fewer audit events and every migration of the commit applied, then runs the tour with profile `single-node` on the upgraded installation under the strict gate; artifact `feature-tour-nightly-single-node-upgrade`; a pull request labeled `single-node-upgrade` runs this job alone. It is a job of its own so that `single-node` keeps testing a fresh install. A further job installs two control plane replicas in the network HSM mode with a shared SoftHSM2 token as the stand-in HSM and requires that a rolling restart of the control plane under login load fails no new login, login start or portal session request (`deploy/ci/k3d-ha.sh`, NFR-HA-02, ADR-0082); on failure the diagnostics are kept as the artifact `controlplane-ha-nightly`. Another job builds the release images of the commit for linux/amd64 and linux/arm64 into a local registry and runs the release's vulnerability scan on them with the same policy (`ci/scripts/image-scan.sh`, ADR-0078: a CRITICAL or HIGH vulnerability with a fix and no valid exception fails); artifact `image-scan-nightly`. Another job installs the previous release (`PREV_VERSION`) with its own install script and published images and upgrades it to the commit while established sessions send requests through a ray (from 0.1.0, which has no drain, up to 1% lost connections or 502 while its replicas stop), then restarts the upgraded data plane, where no request may fail (`deploy/ci/k3d-upgrade.sh`, `TestUpgradeUnderLoad_NFR_OPS_01`, NFR-OPS-01, issue #259); artifact `upgrade-nightly`. The job `upgrade-ha` (NFR-OPS-01, NFR-HA-02, issue #307) installs the previous release (`PREV_VERSION`, 1.0.0-rc.3, the first with the network HSM mode) the same way but with two control plane replicas in the network HSM mode and the stand-in token of `controlplane-ha`, then runs the upgrade to the commit as the command of the login load (`deploy/ci/k3d-upgrade.sh upgrade-under-login-load`, `deploy/ci/hacheck`): no new login, login start or portal session request may fail, also while the new replicas run the migrations the commit adds since `PREV_VERSION` (none when it adds none; the job logs how many and requires all of the commit's), and afterwards both control plane pods run the commit's image with one internal CA; artifact `upgrade-ha-nightly`; a pull request labeled `upgrade-ha` runs this job alone. The job `existing-cluster` (NFR-OPS-01, NFR-PERF-01, issues #262 and #264) runs the steps of the three-node cloud run (`deploy/ci/cloud/runner.sh`) on a k3d cluster of three K3s servers created beforehand, with k3d's load balancer in place of the runner's HAProxy: `deploy/ci/k3d-install.sh` with `CLUSTER_KIND=k3s` on that cluster with `values-ha.yaml` and the commit's images (built and imported into k3d, `runner.sh build`) and `externalTrafficPolicy: Cluster` (`deploy/ci/nightly/values-k3d-three-servers.yaml`: k3d's load balancer has no health checks, so Local would drop the connections entering on a node whose replica is being replaced; the cloud run keeps Local behind its health-checked HAProxy), the live flows A and C and the drills, then the load test at a small size, where only the NFR-PERF-01 sizing check may fail (`LOAD_SCALED_DOWN=1`: every other check of the report must pass); artifact `existing-cluster-nightly`; a pull request labeled `existing-cluster` runs this job alone. The full-size runs on fresh VMs (`deploy/ci/cloud/gcp-three-node.sh`) are started by hand. The job `browsers` (FR-ACC-01, issue #268) installs the end-to-end job's k3d environment with the tour kit and the Kubernetes operator once, runs flows A and B (`test/e2e/browser`) in Firefox, WebKit and Edge, then the feature tour at level `full` with profile `k3d-browsers` once per browser on the same cluster (Firefox, then WebKit, then Edge; Chrome runs in `End-to-end on k3d`); the profile is `k3d` without `long-running`, so the 15-minute grant expiry runs in Chrome only, and its not-run guard fails the job when any other active feature does not run; artifact `feature-tour-browsers` with a report per browser (`bin/e2e/tour-<browser>/`). The job `split-topology` (NFR-OPS-03, NFR-SEC-05, issue #263) installs the management and DMZ wrapper charts on two k3d clusters on one Docker network with MetalLB in the DMZ cluster (`deploy/ci/k3d-split.sh`, ADR-0051), requires that the control plane joins both DMZ replicas across the clusters and that a pod in the DMZ data plane namespace reaches no management node address (Kubernetes API, kubelet, Keycloak, Admin API and PostgreSQL ports) while a pod without policies does reach the API server (the probes start 15 seconds after the probe pod, because the K3s policy controller adds a new pod's rules shortly after it starts: the very first connections of a new pod are not covered); a pull request labeled `split-topology` runs this job alone |
| `Signing dry run` ([signing-dry-run.yml](../.github/workflows/signing-dry-run.yml)) | pull requests from branches of this repository labeled `signing-dry-run` | the release's real keyless signing path (`sbom.sh`, `sign.sh`, `verify.sh`, ADR-0079) on a scratch image and chart pushed to `ghcr.io/zerorayhq/zeroray/signing-dry-run*`, with one SBOM padded beyond Rekor's request limit, a check that the release policy refuses the dry run's identity, and a signed `SHA256SUMS` (`sign.sh --blob`, `verify.sh --sums`, refused after an asset changes) |
| `Release` ([release.yml](../.github/workflows/release.yml)) | tags `v<SemVer>` on `main` pushed by a maintainer; manual runs only to re-run an existing tag, started from that tag | a preflight job (run from a tag, release notes, commit on `main`, the `v*` tag ruleset and the protection of `main`, `ci/scripts/release_rules.py`), then the release gate (the end-to-end workflow with `tour_require_all_pass` and the nightly workflow), then images for linux/amd64 and linux/arm64 on `ghcr.io/zerorayhq/zeroray/*`, their vulnerability scan (ADR-0078), the Helm charts `zeroray` and `zeroray-operator` (the operator chart also on its own, ADR-0085) as OCI artifacts, static binaries of the data plane and the ray, single-node installation bundles, SBOMs and third-party notices, keyless cosign signatures of the scanned image digests and both charts (ADR-0079), and the GitHub release |

The three k3d workflows (`e2e.yml`, `nightly.yml`, `website-demo.yml`) set `K3D` to `ci/scripts/k3d-retry.sh` for every job, so each `k3d image import` of the `deploy/ci` scripts is limited to `K3D_IMPORT_TIMEOUT` seconds (600) and tried once more; other k3d commands pass through unchanged.

## Browsers (FR-ACC-01)

FR-ACC-01 promises Chrome, Firefox, Edge and Safari. Where each runs (issue #268):

| Suite | Chrome / Chromium | Firefox | WebKit (Safari's engine) | Edge |
| --- | --- | --- | --- | --- |
| Portal against its fake (`web/portal`) | every pull request | every pull request | every pull request | every pull request whose runner image ships Edge; without it the job warns and runs the other three |
| Admin UI against its fake (`web/admin`) | every pull request | every pull request | every pull request | none (Chromium engine; the tour covers the admin UI in Edge) |
| Flows A and B on k3d (`test/e2e/browser`) | `End-to-end on k3d` | nightly `browsers` | nightly `browsers` | nightly `browsers` |
| Feature tour on k3d (`test/e2e/tour`) | `End-to-end on k3d`, profile `k3d` | nightly `browsers`, profile `k3d-browsers` | nightly `browsers` | nightly `browsers` |
| Tour features of other installations (`k3d-monitoring`, `single-node`) | nightly | none | none | none |

What the tour does not run outside Chrome, and why, is declared, never skipped silently: features with a
`browsers:` list in the catalogue end "not applicable" in the other browsers (`login.portal-security-key`
needs the virtual authenticator of Chrome's DevTools protocol, so it runs in Chrome and Edge), and profile
`k3d-browsers` excuses `access-requests.expiry` in `allow_not_run` (a 15-minute server-side wait). Firefox and
WebKit sign in the allowed user with its TOTP twin (`user-allowed@firefox`, `user-allowed@webkit`). The
nightly workflow is part of the release gate, so a release needs all four browsers to pass.

WebKit on Linux (Playwright's build) stands in for Safari, which runs only on Apple systems. Only the current
version of each browser is tested: Playwright's builds of Firefox and WebKit for the suite's Playwright version
and the Edge of the runner image. FR-ACC-01 also names the previous major version, which is not tested
(ADR-0061, amendment of 2026-12-22).

Declared per-browser differences, each with its reason next to the code:

- WebKit: the tour removes `Strict-Transport-Security` from admin UI and portal responses where it would
  upgrade the plain-HTTP Keycloak of k3d to HTTPS, and answers a redirect of those origins with a page that
  refreshes to the same location, because WebKit cannot be handed a redirect status
  (`test/e2e/tour/framework/hsts.ts`).

The admin UI suite runs on Playwright 1.66.1 or later: the Firefox build of 1.65.1 crashed its content process
when axe and a recording replay ran in the same page (issue #334).

## Pinned actions

Every third-party action and reusable workflow in `.github/workflows/` (and in composite actions under
`.github/actions/`, should any be added) is referenced by a full 40-character commit SHA with its version tag in a
trailing comment, so a moved or compromised tag cannot change what runs in CI or in the signing release workflow
(issue #276):

```yaml
- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
```

Local references (`./...`) stay as they are; a `docker://` step must be pinned by digest (`@sha256:...`).
`ci/scripts/check_action_pins.py` enforces this as the first command of `make lint` (step `Lint` of `CI`; standard
library only, no extra CI time worth noting) and fails on any other `uses:`. Dependabot's `github-actions` entry in
[`.github/dependabot.yml`](../.github/dependabot.yml) proposes new SHAs weekly and rewrites the version comment with
them. To add or update an action by hand, resolve the tag to its commit, for example
`git ls-remote --tags https://github.com/actions/checkout v7.0.1` (use the peeled `^{}` line of an annotated tag),
and write the most specific version tag that points to that commit in the comment.

## API compatibility

The public OpenAPI contracts (`api/openapi/admin.yaml`, `webhook.yaml`, `enroll.yaml`, `portal.yaml`) only grow
within their major version ([ADR-0083](../docs/adr/0083-admin-api-v1-compatibility-policy.md)). `make lint`
runs `internal/contracts/apicompat`, which compares each document with its copy from the last release in
`api/compat/baseline/` using oasdiff (pinned in `go.mod`, also available as `go tool oasdiff`; webhooks are
compared with request and response swapped, as synthetic `/webhooks/<name>/<status>` operations), and
`buf breaking` against the Protobuf contracts of the same release. The step `Fetch the compatibility baseline tag`
of `CI` fetches the release tag named in `api/compat/baseline/baseline.yaml` for `buf breaking` and for the test
that verifies the baseline copy. The check fails when a pull request:

- removes, renames or narrows anything a client sends or reads (oasdiff level warning or error, plus a removed
  optional response member or header and a changed `operationId`); new response enum values are allowed;
- removes anything, also an element marked `deprecated: true` (deprecated elements stay until a v2);
- changes a document without raising its `info.version` (minor for additions, patch for description fixes;
  once per release cycle; accepted breaking changes count), lowers it or changes its major version;
- uses `x-sunset` or `x-stability-level` (there is no removal date and no unstable part within v1).

Reviewer checks that the tool cannot do: a deprecation names its replacement and the release that deprecated it,
and the release notes announce it; semantic changes (defaults, error codes, roles, the merge patch rules of
ADR-0075) are breaking even when the schema does not change; an accepted entry's issue carries the
`contract-change` label and the coordinator's approval.

Contributor rule: never weaken the check to get a change through. Make the change additive, or, before release
1.0.0, get a `contract-change` issue approved by the coordinator and add a reviewed entry to
`api/compat/accepted-breaking-changes.yaml` (document, rule id and operation as the check printed them, text in
`contains` when one rule reports several findings on the operation, the issue, the reason); from 1.0.0 on an
Admin API entry also names the existing ADR that approves the exception (`adr: ADR-NNNN`). An entry that matches
nothing, more than one finding, or another entry's finding fails the check. An approved Protobuf break adds a
`breaking.ignore_only` entry to `api/buf.yaml` (`{RULE: [file]}`, as narrow as possible) with a comment such as
`# contract-change #123, baseline v0.1.0`; the check refuses entries without the issue or with an old baseline.
Locally `make lint` skips `buf breaking` with a message when the baseline tag has not been fetched
(`git fetch origin tag <tag>`); CI sets `ZERORAY_REQUIRE_BASELINE_TAG`, so there a missing tag fails. `make api-changelog` lists the changes since the baseline for the release
notes; `go tool oasdiff breaking api/compat/baseline/admin.yaml api/openapi/admin.yaml` shows the raw report.

## Before merge

1. Review approval and a green `CI` run on the head commit.
2. Changes to the Helm chart, `deploy/`, the data plane, the ray or the tunnel also need a green
   `End-to-end on k3d` run: a maintainer adds the label `full-e2e`.
   Changes to the chart's monitoring resources, `deploy/grafana/`, `deploy/single-node/`, `deploy/ci/nightly/`
   or the nightly workflow also need a green `Nightly on k3d` run: a maintainer adds the label `nightly-e2e`.
3. Run the affected tests locally first; `make test` needs Docker for the PostgreSQL tests.

## Traceability report

`make test TEST_JSON=bin/ci/go-test.json` keeps the `go test -json` events. `go run ./test/e2e/cmd/tracereport`
turns them, together with the live end-to-end events and the Playwright results, into a report of which
requirement IDs of the specification have a passing test (NFR-QA-01).

In CI the step `Requirement traceability (informational)` of `CI` only lists which tests name which IDs. The
gate is the job `Requirement traceability (V1, strict)` of `End-to-end on k3d`: it runs after the k3d job and a
job that repeats the unit, contract and PKCS#11 tests (with `ZERORAY_REQUIRE_HELM=1`, so the chart tests cannot
skip), and runs `go run ./test/e2e/cmd/tracereport -gate V1` over those events, the live end-to-end events and
the Playwright report. Requirements of priority R (section 3.8, release v0.1.0) are listed by the parser but are in neither gate. It fails when an M or V1 requirement has no passing test, writes the report to the job
summary and keeps it as the artifact `traceability-V1` for 90 days. Browser tests count when they pass in
every Playwright project the k3d job runs (`-browser-projects`, `chrome`); Firefox, WebKit and Edge run in the
nightly job `browsers`, which the release gate runs, and are not read by the report. Pull requests get the gate
with the label `full-e2e`; plain pull request CI stays as it is.

## Releases

1. Add `docs/releases/<tag>.md` on `main` through a pull request. It names the `info.version` of the Admin API
   and the webhook API the release serves and lists their changes since the previous release, with new
   deprecations and their replacements (`make api-changelog`, ADR-0083).
2. A maintainer tags that commit and pushes the tag (`git tag v1.0.0 && git push origin v1.0.0`); the push starts
   the `Release` workflow. Only the repository admin may create `v*` tags (tag ruleset below), and the workflow
   never creates or pushes a tag. To re-run the release of an existing tag (for example after a Sigstore outage),
   start the `Release` workflow from the Actions tab and choose the tag, not a branch, under "Use workflow from";
   a run from a branch fails in the preflight. Every release is therefore signed as
   `release.yml@refs/tags/<tag>` (ADR-0079, amendment of 2026-12-23). `ci/scripts/release_meta.py` checks the tag
   (SemVer, no build metadata) and derives the version; versions with a pre-release suffix (for example
   `-rc.1`) are marked as pre-releases; `v0.1.0` and later versions without a suffix are stable releases.
3. The `Release` workflow refuses, in its preflight job and before the gate starts, a run that was not started
   from a tag, a tag without release notes or one that is not on `main`, and a repository without the rules below
   (`ci/scripts/release_rules.py`, which writes the rules it found to the job summary as release evidence and
   names each missing setting). It publishes only after its release gate passes: the end-to-end workflow with
   `tour_require_all_pass` and the nightly workflow (NFR-QA-02). The gate runs the whole end-to-end workflow, so
   the live flows and the strict V1 traceability job must pass as well.
4. Vulnerability scan (ADR-0078): after the images are pushed and before the Helm chart, the bundles, the
   signatures and the GitHub release, `ci/scripts/image-scan.sh` scans every released image (`controlplane`,
   `dataplane`, `ray` with guacd, `operator`, `acme-ca`) for linux/amd64 and linux/arm64 with the pinned Trivy
   (`deploy/supply-chain/vuln-scan.sh`). A CRITICAL or HIGH vulnerability with a fix available and no valid,
   unexpired entry in `deploy/supply-chain/vuln-exceptions.json` fails the run (ADR-0078, amendment of
   2026-12-10), and so does an operating system past its end of life without an expiring end-of-life
   exception; unfixed vulnerabilities and lower severities are reported. The image list is `make print-images`, and every platform of each pushed index is scanned. The report goes to the job summary, to the release as
   `image-scan-report.md` and `image-scan.tar.gz` (JSON, SARIF and table per image and platform), and as one
   line to the release notes' "Artifacts" section. The nightly workflow, which the release gate runs, scans
   images built from the same commit first, so a known finding stops the release before anything is pushed.
   When the release's own scan fails, the images stay in the registry under the tag, but no chart, bundle,
   signature or GitHub release refers to them; fix the finding (or add a reviewed exception) on `main` and
   release a new tag. The report of the failed run is the artifact `image-scan-release`.

5. Signatures (ADR-0079): after the chart, the binaries and the bundles, `ci/scripts/supply-chain.sh` writes the
   SBOMs and the notice and signs keylessly with the pinned cosign: the job's GitHub Actions OpenID Connect token
   (`permissions: id-token: write`) gets a short-lived Sigstore certificate for the identity
   `https://github.com/zerorayhq/zeroray/.github/workflows/release.yml@<ref>`, and every signature goes to the
   public Rekor log. No key or secret is involved. It signs exactly the image index digests that the scan
   recorded in `bin/image-scan/images.txt` (one per image of `make print-images`), recursively with every
   platform image, signs both charts, `zeroray` and `zeroray-operator` (the operator chart is pushed on its own as
   well, with the release version set by `deploy/helm/set-operator-chart-version.sh`, ADR-0085 decision 10), by
   the digests `helm push` printed (`deploy/supply-chain/sign_plan.py chart-ref`; `sign_plan.py charts` fails
   the step unless exactly those two charts are given), and
   signs each SPDX SBOM and `images.txt` as blobs with a Sigstore bundle (only hashes go to Rekor; the bundles
   are in `supply-chain.tar.gz`). An image missing from the scan, SBOM digests that differ from the
   scanned ones, a missing OIDC token, or any signing or verification failure fails the run before the GitHub
   release; there is no unsigned release. `ci/scripts/release_artifacts.py` writes the release notes' "Artifacts"
   section with the signed digests and the `cosign verify` command for that release's identity, and refuses to
   when the step did not report `signed`. Operators verify as described in
   [docs/operations/install.md](../docs/operations/install.md#verify-the-release-signatures). A failed run can
   leave signed images that no release lists; a re-run builds and signs new digests.
6. Checksums (ADR-0079 amendment, issue #226): the last step before the release moves every asset into
   `bin/release`, writes `SHA256SUMS` over exactly those files (`deploy/supply-chain/release_sums.py`; a
   missing or stray file fails the run), signs it keylessly as a blob (`sign.sh --blob`, bundle
   `SHA256SUMS.sigstore.json`) and verifies it against the run's identity (`verify.sh --sums`). The GitHub
   release uploads exactly `bin/release`, after `release_sums.py check` has compared it with `SHA256SUMS`.

7. Every release attaches `get.sh`: `deploy/single-node/stamp-get.sh` writes the commit's
   `deploy/single-node/get.sh` with `GET_RELEASE` set to the release, and `SHA256SUMS` lists and signs it with the
   other assets (issue #286). Once v1.0.0 is published, switch the documented single-node one-liners in
   `README.md`, `website/index.html` and the header of `deploy/single-node/get.sh` to
   `https://github.com/zerorayhq/zeroray/releases/latest/download/get.sh` without `VERSION` through a pull request
   (`deploy/single-node/README.md` already shows it), and drop the v0.1.0 command; after that no release needs a
   documentation bump. Until then, bump the documented `VERSION=` after each stable release
   (`TestSingleNodeSignaturePins_NFR_OPS_01` requires an explicit `VERSION=vX.Y.Z` in every one-liner that
   fetches the script from `main`; ADR-0079 amendment of 2026-12-10).

8. After the release is published, move the API compatibility baseline to the new tag through a pull request:
   `make api-baseline RELEASE=<tag>` copies the tag's `api/openapi/*.yaml` to `api/compat/baseline/`, records
   the tag and its date in `baseline.yaml` and empties `api/compat/accepted-breaking-changes.yaml` (ADR-0083).
   Remove any `breaking.ignore_only` entries from `api/buf.yaml` in the same pull request (the check names them).
   Do it for stable releases only; release candidates keep the previous stable baseline.

Release prerequisites (maintainer settings, ADR-0079 and its amendment of 2026-12-23); the preflight reads them
through the public rulesets API with the job's read-only token and refuses the release without them:

- A tag ruleset: target "tag", enforcement "Active", include pattern `v*` (`refs/tags/v*`) without excludes that
  hit release tags, rules "Restrict creations", "Restrict updates" and "Restrict deletions" (and "Block force
  pushes"), bypass only for the repository admin role. A tag push runs `release.yml` as it is on the tagged
  commit, so whoever can create a `v*` tag can obtain a signature with the release identity.
- A branch ruleset on `main` (the default branch): enforcement "Active", "Require a pull request before merging"
  (zero required approvals is fine while there is one maintainer), "Require status checks to pass" with at least
  one required check (the jobs of `CI`), "Block force pushes" and "Restrict deletions". Classic branch protection
  does not satisfy the preflight: its details are readable only with administration rights.

The releases v0.1.0-rc.3, v0.1.0-rc.4 and v0.1.0 were started from the Actions tab before these rules and are
signed as `release.yml@refs/heads/main`. They still verify, but only when the release is named:
`deploy/supply-chain/verify.sh --release <tag>` and the single-node `get.sh` and `install.sh`, through the
list `LEGACY_MAIN_RELEASES` in `deploy/supply-chain/sign_plan.py`. No other release is accepted with that
identity.

Workflow permissions (control OP-14): `ci/scripts/check_workflow_permissions.py`, run by `make test` through its
unit test, fails when a workflow or job grants `contents: write`, `packages: write` or `id-token: write` outside
its allow-list (the `release` job of `release.yml`, the `dry-run` job of `signing-dry-run.yml`, the `deploy` job
of `website.yml` and `website-demo.yml`). A new grant changes that list in the same pull request.

Changes to the signing scripts or the release workflow's signing steps need a green `Signing dry run` run
([signing-dry-run.yml](../.github/workflows/signing-dry-run.yml)): a maintainer adds the label `signing-dry-run`
to the pull request (branches of this repository only). It pushes a scratch image and chart to
`ghcr.io/zerorayhq/zeroray/signing-dry-run*`, signs them and a padded 8 MiB SBOM with the real `sign.sh`, and
verifies with the real `verify.sh`.
