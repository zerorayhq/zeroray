# ADR-0079: Keyless signing of the release images and chart

- **Status:** accepted; in use for every release since v0.1.0-rc.3 (`SHA256SUMS` since rc.4); releases only from tags since the amendment of 2026-12-23
- **Date:** 2026-12-05
- **Workstream:** WS12 (scripts in `deploy/supply-chain/`), with WS0 (release workflow and `ci/scripts/`)
- **Issue:** #162 (release v0.1.0); threat model finding F2 (`docs/security/threat-model.md`)
- **Supersedes:** ADR-0048 decisions 2 and 3 (key pair signing without public services, key handling)

## Context

Section 8.4 requires signed images, and the WS12 acceptance criteria say "images are signed and carry an SBOM".
ADR-0048 chose cosign with a project key pair and no public Sigstore service, because at the time the images
and their names were private. The key pair was never created: `deploy/supply-chain/cosign.pub` is not on
`main`, the `COSIGN_PRIVATE_KEY` and `COSIGN_PASSWORD` secrets do not exist, and `ci/scripts/supply-chain.sh`
therefore published v0.1.0-rc.1 and rc.2 with the status "unsigned". This is the only open high finding of the
threat model (F2).

Since ADR-0048 the project is public (its "Update for the public release"): the repository, the release workflow
and the images on `ghcr.io/zerorayhq/zeroray` are visible to everyone, so the reason to avoid public
transparency logs is gone. The release workflow already has `permissions: id-token: write`.

Two questions are open: how to sign (keyless or key pair, or both), and what an operator verifies against.

## Decision

1. **Keyless signing only.** The release job signs with cosign (pinned in `deploy/supply-chain/tools.sh`,
   v3.1.6) against Sigstore's public instance: cosign exchanges the job's GitHub Actions OpenID Connect token
   for a short-lived Fulcio certificate whose identity is the workflow file at the ref that started the run,
   `https://github.com/zerorayhq/zeroray/.github/workflows/release.yml@refs/tags/v<version>` (or
   `@refs/heads/main` for a manual run from the Actions tab, which the job allows only on `main`). No private
   key or secret exists anywhere. `deploy/supply-chain/sign.sh`:
   - signs every image index and, recursively, every platform image (`cosign sign --yes --recursive`),
   - signs the Helm chart OCI artifact by the digest `helm push` reported (`sign_plan.py chart-ref`),
   - signs every SPDX SBOM file, and `images.txt`, which binds each SBOM's content (its sha256, recorded by
     `sbom.sh`) to its index and platform image digest, as blobs (`cosign sign-blob --yes --bundle <file>.sigstore.json <file>`). The SBOMs and their
     bundles ship in the release asset `supply-chain.tar.gz`.

   SBOMs are signed as blobs and not attached as attestations (`cosign attest --type spdxjson`, the first
   version of this decision) because an attestation sends the whole SBOM inside its DSSE envelope to Rekor.
   The acme-ca SBOMs of v0.1.0-rc.2 are 5.6 MB (about 7.5 MB in base64), above the 4 MiB default request
   limit of Rekor v2, which cosign v3.1.6 selects from the public signing configuration; a real release would
   have failed at that step after its images were public. A blob signature puts only the file's hash in the
   log, so the SBOM size does not matter. Attaching the SBOMs to the images as OCI referrers, with a signature
   on each referrer's digest, is possible later without changing this policy.

   The key-based path of ADR-0048 is removed rather than kept beside it: no key was ever created, so nothing
   needs migrating; two paths would give operators two verification policies and the release a second way to
   be "signed" with weaker guarantees (no transparency log, no timestamp, a long-lived key whose leak is
   undetectable); and a dormant path that only runs when secrets appear is untested code in the release.
   `deploy/supply-chain/signing-config.json`, which disabled every Sigstore service, is deleted.
2. **Exactly the scanned digests.** The vulnerability scan (ADR-0078) records the index digest of every
   released image in `bin/image-scan/images.txt`. `ci/scripts/supply-chain.sh` takes the digests to sign from
   that file (`deploy/supply-chain/sign_plan.py refs`), one per image of `make print-images`, and passes them by
   digest to `sbom.sh`; no tag is resolved again. It fails before signing when an image is missing from the
   scan, an image that is not a release image was scanned, one image was scanned under two index digests, or
   the SBOM step's index or platform digests differ from the scanned ones (`sign_plan.py compare`).
3. **Signing is mandatory.** There is no "unsigned" outcome. A missing OIDC token, a malformed chart reference,
   any cosign failure or a failed verification exits non-zero and fails the release before the GitHub release
   is created. `status.txt` says `signed` only after `verify.sh` has checked every signature and SBOM bundle
   against the run's own identity (`GITHUB_SERVER_URL/GITHUB_WORKFLOW_REF`). The release notes' "Artifacts"
   section (`ci/scripts/release_artifacts.py`) lists each image's signed index digest and the chart digest, and
   refuses to render unless the status is `signed` and every released image and the chart were signed.
4. **Public transparency log.** Every signature is recorded in the public Rekor log. The entry discloses the
   repository, the workflow path, the ref, the commit and the image digest or file hash, never file contents. All of these are
   already public, so this is accepted. In exchange, a signature made outside the release workflow is
   detectable in the log, and every signature carries a trusted time.
5. **Verification policy for operators.** An artifact is genuine when `cosign verify` accepts a signature
   whose certificate was issued by Sigstore's Fulcio to the issuer `https://token.actions.githubusercontent.com`
   for the identity matched by

   ```text
   ^https://github\.com/zerorayhq/zeroray/\.github/workflows/release\.yml@refs/(tags/v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?|heads/main)$
   ```

   and that has a Rekor entry (cosign checks it by default; `--insecure-ignore-tlog` is never part of the
   policy). The expression is pinned to this repository and to `release.yml`; workflows such as `ci.yml`,
   other branches and pull requests do not match. The release notes print the exact identity of each release,
   which is the stricter check for that release. The policy lives in `deploy/supply-chain/sign_plan.py`, is
   applied by `verify.sh` (images, chart, and with `--sboms` the SBOM bundles via `cosign verify-blob`), and a
   test keeps the commands in `docs/operations/install.md` and `deploy/supply-chain/README.md` identical to it.

   A signature alone does not make a digest part of a release: a release run that fails after signing (for
   example while creating the GitHub release) leaves signed digests that no release announces, and a re-run
   rebuilds and signs new digests. Operators therefore install only the digests listed in the release notes
   and verify them, preferably with that release's exact identity.
6. **Dry run before release.** The workflow `.github/workflows/signing-dry-run.yml` runs the real `sbom.sh`,
   `sign.sh` and `verify.sh` from a pull request labeled `signing-dry-run` (branches of this repository only):
   it pushes a scratch two-platform image and a scratch chart to `ghcr.io/zerorayhq/zeroray/signing-dry-run*`,
   pads one SBOM beyond 8 MiB, signs, verifies against its own identity, and checks that the release policy
   refuses that identity. Only that job has `packages: write` and `id-token: write`. This adds no new power:
   anyone who can push a branch can already add a workflow with those permissions, and pull requests from forks
   get neither. Its signatures name `signing-dry-run.yml@refs/pull/<n>/merge`, which the release policy rejects.
7. **Requirements.** The supply chain row of section 8.4 already says "signed images"; no requirement text
   changes. NFR-OPS-02 (no vendor services at run time) is unaffected: signing happens in CI, and verification
   is an operator step outside the running system. By default cosign fetches Sigstore's trusted root over the
   network (TUF); an air-gapped site passes a copy of it with `--trusted-root`, and the Rekor inclusion proof
   travels with the signature in the registry.

## Consequences

- F2's signing part is fixed by this decision once the first release is signed; until a signed release exists
  it stays "pending first signed release". The distroless deviation of F2 is unchanged.
- The trust root is GitHub's OIDC issuer and Sigstore's public-good instance. A tag push starts `release.yml`
  as it is on the tagged commit, so anyone who can create a `v*` tag can run a modified release workflow and
  produce a signature with a valid release identity; protecting the `release` environment does not prevent
  that, because the modified workflow can drop the environment. The boundary is a repository tag ruleset that
  restricts creating, updating and deleting `v*` tags to the release maintainers. **Release prerequisite (a
  maintainer setting outside the repository):** that ruleset must exist before the first signed release; manual
  runs are additionally limited by the protection of `main`.
- A Sigstore outage stops a release. A re-run rebuilds and re-pushes the images, so it scans and signs new
  digests; the digests of the failed run may stay signed in the registry and in Rekor but are not in any
  release notes (decision 5).
- After a failed run the images stay in the registry under the release tag (as with a failed scan, ADR-0078);
  release a new tag or re-run, and do not install digests that the release notes do not list.
- The static binaries and the single-node bundles are not signed one by one; since the amendment below, the
  signed `SHA256SUMS` covers them. `deploy/single-node/get.sh` verifies that signature since the amendment of
  2026-12-10 below; the installers of v0.1.0 and earlier checked the bundle's `.sha256` file only.
- The documentation uses the pinned cosign v3.1.6, which stores signatures as Sigstore bundles; operators
  should verify with cosign v3 as well, since older releases may not find signatures in that format.

## Amendment of 2026-12-05: signed SHA256SUMS of every release asset (issue #226)

- **Workstream:** WS12 (platform-engineer)
- **Issues:** #226, #227

The `SHA256SUMS` of v0.1.0-rc.3 listed only the four static binaries: it was written before the bundles,
`supply-chain.tar.gz` and the chart package existed. From the next release:

1. `SHA256SUMS` is written by the last step that adds a release asset, over exactly the files the release
   uploads (the static binaries, the single-node bundles and their `.sha256` files, the chart package,
   `supply-chain.tar.gz`, `image-scan.tar.gz`, `image-scan-report.md`). `deploy/supply-chain/release_sums.py`
   holds that list; a missing or an unexpected file fails the run, and the upload is checked against
   `SHA256SUMS` right before `gh release create`.
2. `SHA256SUMS` is signed like `images.txt`: a keyless blob signature (`sign.sh --blob`, `cosign sign-blob
   --bundle`) under the same release identity, published as `SHA256SUMS.sigstore.json`, and verified in the job
   against the run's own identity (`verify.sh --sums`) before the release is created. Only its hash goes to
   Rekor.
3. Operators verify the bundle with the policy of decision 5 (`cosign verify-blob` or `verify.sh --sums`) and
   then the downloads with `sha256sum -c --ignore-missing SHA256SUMS`
   ([install.md](../operations/install.md#check-downloaded-release-assets)).

## Amendment of 2026-12-10: the single-node installer verifies the signed SHA256SUMS (issue #257)

- **Workstream:** WS12 (platform-engineer)
- **Issues:** #257 (external security review), #246

1. `deploy/single-node/get.sh` downloads `SHA256SUMS` and `SHA256SUMS.sigstore.json` of the requested release
   and checks the Sigstore bundle with `cosign verify-blob` before it downloads, unpacks or runs the bundle,
   then checks the bundle archive against the verified `SHA256SUMS`. Every failure stops it (fail closed).
2. The identity is the release workflow at the requested tag or on `main`
   (`^https://github\.com/zerorayhq/zeroray/\.github/workflows/release\.yml@refs/(tags/<VERSION>|heads/main)$`):
   a subset of decision 5's policy. `refs/heads/main` stays because a release started from the Actions tab is
   signed as the run on `main`; v0.1.0 was, so a tags-only identity would refuse it. The version is bound
   through the asset name: the verified `SHA256SUMS` must list `zeroray-<version>-linux-<arch>.tar.gz`.
3. cosign: an explicit `COSIGN`, a `cosign` on `PATH` that reports exactly the version pinned in
   `deploy/supply-chain/tools.sh` (v3.1.6), or the released `cosign-linux-<arch>` of that version downloaded
   from `github.com/sigstore/cosign` into a temporary directory and used only if it has the sha256 pinned in
   `get.sh` (taken from the release's `cosign_checksums.txt` and checked against a download). It is run from
   there and deleted at the end; nothing is installed on the host. Go is not needed on the server.
4. `install.sh` repeats the check when `SHA256SUMS`, its Sigstore bundle and the archive are in the directory
   above the unpacked bundle (the layout `get.sh` creates), and ties the unpacked files to the signed archive by
   comparing the archive's own `SHA256SUMS` with the unpacked one before checking the files against it. It does
   not download cosign. Without the signature files it prints that the signature was not checked and goes on,
   so that copied bundles and checkouts keep working; their authenticity rests on the operator's own check.
5. Offline: `COSIGN_TRUSTED_ROOT` passes a local copy of Sigstore's trusted root (`--trusted-root`). The v0.3
   Sigstore bundle carries the Rekor entry with its signed entry timestamp and inclusion proof, so no Sigstore
   service is contacted then (checked against the v0.1.0 assets). `ZERORAY_SKIP_SIGNATURE=1` turns the check
   off and prints a warning; the archive is still checked against the unsigned `SHA256SUMS`.
6. The documented one-liner fetches `get.sh` from `main` (the `get.sh` of the v0.1.0 tag does not check
   signatures, and no later tag exists yet) and pins the release with an explicit `VERSION=vX.Y.Z`, so what is
   installed is decided by the signed release, not by the script's source; a test checks every documented
   one-liner. The documented `VERSION` is bumped after each release (ci/README.md, "Releases").
7. Decided 2026-12-22 (issue #286): every release attaches `get.sh` as an asset listed in the signed
   `SHA256SUMS`. The release workflow writes it with `deploy/single-node/stamp-get.sh`: the commit's
   `deploy/single-node/get.sh` with `GET_RELEASE` set to the release tag, which it installs when `VERSION` is not
   set. So `https://github.com/zerorayhq/zeroray/releases/latest/download/get.sh` serves the script of the
   release it installs, and the script itself can be verified against the release signature before it runs
   (deploy/single-node/README.md). The documented one-liners move to that URL once v1.0.0, the first stable
   release with the asset, is published; `latest` skips pre-releases. Until then item 6 stays.

## Amendment of 2026-12-22: the operator chart is published and signed on its own (issue #327)

- **Workstream:** WS12 (platform-engineer)
- **Issues:** #327, #272 (ADR-0085 decision 10)

1. The release pushes two charts to `oci://ghcr.io/zerorayhq/zeroray/charts`: `zeroray` and `zeroray-operator`.
   The operator chart is the one the `zeroray` chart includes as its subchart, with the release version as
   `version` and `appVersion` (`deploy/helm/set-operator-chart-version.sh`), so it can be installed on its own in
   clusters without ZeroRay.
2. Both charts are signed by the digest `helm push` reported (`sign_plan.py chart-ref`, once per chart) under the
   policy of decision 5. `ci/scripts/supply-chain.sh` takes one or more chart references, and `sign_plan.py
   charts` fails the step before anything is signed unless exactly the charts of `sign_plan.py CHARTS` are given,
   each once and by digest. `verify.sh` already verified every artifact after `--`; it verifies both.
3. The release notes' "Artifacts" section lists both chart digests and refuses to render unless both were signed.
   `SHA256SUMS` lists both chart packages (`zeroray-<version>.tgz`, `zeroray-operator-<version>.tgz`).
4. The signing dry run pushes and signs two scratch charts, so the path with more than one chart runs before a
   release depends on it.

## Amendment of 2026-12-23: releases are signed only from tags (issue #353)

- **Workstream:** WS12 (platform-engineer), with WS0 (release workflow and `ci/scripts/`)
- **Issues:** #353 (second external agent review, controls OP-14 and OP-15), #245

The Consequences above make the `v*` tag ruleset the boundary of the release identity, "additionally limited
by the protection of `main`" for manual runs. Read through the API on 2026-12-23: the tag ruleset "release tags"
(`refs/tags/v*`; creation, update, deletion and non-fast-forward restricted; only the repository admin role
bypasses it) has been active since 2026-12-18, after the signed releases v0.1.0-rc.3, rc.4 and v0.1.0; `main`
had no protection at all. Since the policy accepted `release.yml@refs/heads/main`, write access to `main` was
enough to obtain a release signature without a tag. And the manual path, which tagged the head of `main` with
the job's `GITHUB_TOKEN`, would now fail at that step: the token is not a bypass actor of the ruleset.

1. **A release starts only from its tag.** The maintainer pushes the tag `v<SemVer>` (the ruleset allows the
   admin), which starts `release.yml`. The workflow no longer creates or pushes a tag and has no `tag` input.
   `workflow_dispatch` stays only to re-run the release of an existing tag, and the run must be started from
   that tag (`github.ref == refs/tags/<tag>`): the preflight refuses any other ref, and the release job runs only
   when `github.ref` starts with `refs/tags/v`. Every new signature therefore names
   `release.yml@refs/tags/v<SemVer>`.
2. **Tag identities only.** Decision 5's expression becomes
   `^https://github\.com/zerorayhq/zeroray/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`
   (`sign_plan.py IDENTITY_REGEXP`, the documented commands, `verify.sh`). The single-node `get.sh` and
   `install.sh` accept `refs/tags/<VERSION>` only; this replaces item 2 of the amendment of 2026-12-10.
3. **Narrow exception for the releases signed from `main`.** v0.1.0-rc.3, v0.1.0-rc.4 and v0.1.0 were started
   from the Actions tab and are signed as `release.yml@refs/heads/main` (their release notes print it). They are
   listed in `sign_plan.py LEGACY_MAIN_RELEASES`, and the main identity is accepted only when the release being
   verified is named and is one of them: `sign_plan.py policy --release <tag>`, `verify.sh --release <tag>`,
   and `release_identity_regexp` in `get.sh` and `install.sh`, whose output a test compares with
   `sign_plan.py` for legacy and other versions. The general expression without a release accepts no main
   identity, so a signature made from `main` today verifies only as one of those three releases. Release
   assets can be replaced and the tag ruleset does not protect them, so someone with write access to `main`
   could sign a new `SHA256SUMS` from `main` and upload it as one of those releases' assets. Therefore the
   sha256 of the `SHA256SUMS` each of them published is pinned (`sign_plan.py LEGACY_MAIN_SUMS`, the same
   values in `legacy_sums_sha256` of `get.sh` and `install.sh`, checked by `verify.sh --release <tag> --sums`;
   a test compares them): a replaced list is refused even with a valid signature from `main`. What remains
   for those three releases is the image and chart signatures from `main`, which `verify.sh --release` still
   accepts; their digests are listed in the pinned `SHA256SUMS` and the release notes, and a later signature
   would show in the Rekor log with a time after 2026-12-06.
4. **Repository settings (maintainer).** The tag ruleset as it is, and a branch ruleset on `main`: active,
   pull request required (zero approvals while there is one maintainer), required status checks (the `CI`
   jobs), force pushes blocked, deletion restricted.
5. **Release evidence in the preflight.** `ci/scripts/release_rules.py` reads, with the job's read-only
   `GITHUB_TOKEN`, `GET /repos/{repo}/rules/branches/main` (the active rules on `main`), `GET
   /repos/{repo}/rulesets?targets=tag&includes_parents=true` and `GET /repos/{repo}/rulesets/{id}`. It fails
   unless an active tag ruleset covers the release tag and every `v*` tag and restricts creation, update and
   deletion, and unless `main` has active `pull_request`, `required_status_checks` (with at least one check),
   `non_fast_forward` and `deletion` rules. Each missing setting is named; the rules found go to the job
   summary. Classic branch protection is not accepted, because its details need administration rights to read.
   Bypass actors are shown when the API returns them but not judged, since GitHub hides them from readers who
   cannot edit the ruleset.
6. **Workflow permissions (OP-14).** `ci/scripts/check_workflow_permissions.py`, run in `make test`, fails when a
   workflow or job grants `contents: write`, `packages: write` or `id-token: write` outside a per-job allow-list:
   `release.yml` job `release`, `signing-dry-run.yml` job `dry-run`, `website.yml` job `deploy` and
   `website-demo.yml`. The release workflow's write permissions moved from the workflow level to the `release`
   job; the preflight and the gates have `contents: read`.

Release steps: `docs/releases/<tag>.md` on `main` through a pull request, then `git tag <tag> <commit> && git
push origin <tag>` by the maintainer (ci/README.md, "Releases").
