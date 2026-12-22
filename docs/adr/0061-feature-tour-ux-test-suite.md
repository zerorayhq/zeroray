# ADR-0061: Feature tour UX test suite

- **Status:** accepted (owner approved the brief and the implementation, 2026-11-30)
- **Date:** 2026-11-30
- **Workstream:** WS13 (quality), with WS0 for the CI job and the shared paths
- **Issue:** #182

## Context

The Go end-to-end flows and the browser suite (`test/e2e/browser`) prove the main access paths in CI, but
nothing walks every user-visible feature of an installation the way its users do, and nothing runs against
an installation that already exists (a test installation, a customer-like single-node install, a release environment). The
owner wants such a suite to be parameterisable, to run against any installation, and later to gate releases
with agents fixing what it finds. New features must arrive with their scenario.

## Decision

1. **Two layers.** A YAML catalogue (`test/e2e/tour/catalogue/<area>.yaml`, JSON Schema
   `schema/catalogue.schema.json`) describes every user-visible feature in plain language: requirement IDs,
   roles, needed capabilities, level, steps, expectations, and the product surface it covers (Admin API
   operations, admin pages, portal routes). One Playwright spec per active feature implements it with one
   `step()` per catalogue step, so the report shows the catalogue's words. A role matrix or a data table
   turns one entry into one test per value or row.
2. **Any installation.** An install profile (`profiles/*.yaml`, overridable by `UXT_*` variables) says
   where the installation is and what it offers; a secrets file outside the repository holds the accounts
   by role. Capabilities that the profile, the secrets or the installation do not offer make the dependent
   features **not run**, never passed. Level `smoke` only reads and signs in; level `full` creates and
   deletes run-scoped objects (`uxt-<yyyymmddhhmm>-<hex4>-…`) and is refused unless the profile says
   `mutable: true`. A sweeper removes run-scoped objects older than 24 hours.
3. **Real sign-in.** The tour signs in through the identity provider with password and the second factor:
   a CDP virtual authenticator for security keys (CTAP2, USB, resident key, no user verification) in
   Chromium and Edge, TOTP elsewhere (`<role>@<browser>` accounts). A key registered on first sign-in is kept
   in the state directory; its signature counter starts at the current Unix time so that a reused credential
   never goes backwards at the identity provider. No direct grants, no back doors.
4. **No secrets in evidence.** The sign-in runs in a child process: inside a Playwright test worker every
   API call is recorded in the test's trace with its arguments, even from an untraced browser. Sessions are
   handed to the traced feature as storage state, cached per run (mode 600) and deleted at the end; IdP pages
   are never screenshotted; password inputs and issued tokens are masked; every secret value is masked in
   errors and logs.
5. **Triage-ready output.** Besides `report.md`/`report.html`, JUnit and Playwright JSON, each run writes
   `failures.json` (`zeroray.tour-failures/v1`) with the owning workstream and agent, the failed step,
   expected and actual values, a fingerprint stable across runs, evidence and optional component logs
   (`UXT_LOGS_CMD`). A failed start-up probe ends the run with every feature not run.
6. **Coverage guard.** `go run ./test/e2e/cmd/tourcoverage` (CI job `tour-coverage`, and part of `make
   test`) fails when an Admin API operation, admin page or portal route is in no feature's `covers`, when a
   V1 requirement is neither in a feature nor in `catalogue/excluded.yaml` with a reason, when an active
   feature has no spec or a spec no entry, when an entry does not match the schema or names an unknown
   requirement, when a quarantine has expired, or when a profile does not match its schema. Generated
   features (RBAC and navigation matrices from `operations.ts` and `nav.ts`) never count as coverage.
7. **Shared paths.** `test/e2e/tour/catalogue/` and `test/e2e/tour/scenarios/` are shared
   so that every workstream adds the scenario of its feature in its own pull request; the specification's
   definition of done requires it. The framework stays WS13's.

## Consequences

- Features the current environments cannot exercise (own ray containers, header-echo, WebSocket and
  CA-bundle targets, a second identity provider, Keycloak admin, break-glass) are catalogued as `planned`
  with a note; they become active with the tour kit below.
- The CI job is cheap (no browser, no installation). Running the tour itself is manual until the follow-ups.
- Follow-ups: a container image of the suite; a tour kit (own ray and targets, deployable next to any
  installation); a triage job that turns `failures.json` into issues for the owning agents; the tour as a
  release gate in the release pipeline; the shipped UI languages are checked as seven (ADR-0057), not eight
  as the brief assumed.

## Amendment 2026-12-05: features that need another installation (nightly jobs)

- **Workstream:** WS10 (observability-engineer) for the first use, with WS13 for the framework
- **Issues:** #158, #159; owner decision of 2026-12-05 (#155)

**Context.** Two catalogue features cannot run in the end-to-end workflow's k3d installation, and the owner
decided that each gets a nightly CI job with an installation that can run it. The first one is
`monitoring.prometheus-operator` (FR-MON-04, FR-MON-05): it needs the Prometheus Operator and Grafana in the
cluster and the chart with its monitoring switches on, which would add cost and risk to every end-to-end run.
The profile `k3d` has `expect_run: true`, and the strict gate counts every feature, so an active feature that
cannot run there would fail both; `allow_not_run` would excuse it from the not-run guard but still fail the
strict gate, and running the other job's tour with `--only` turns the gates off.

**Decision.**

1. A profile may have a **`scope`**: the active features it is for. `tour run` with that profile selects only
   them, and the reporter adds catalogue rows only for them. A scoped run is not a narrowed run: the
   not-run guard and the strict gate (`--require-all-pass`) apply to the scope as to a whole catalogue.
2. A profile may hand features to another profile with **`runs_elsewhere`** (feature ID to profile name).
   Its not-run guard and strict gate leave those features out and print a hint. The tour-coverage guard
   requires that the named profile exists in `profiles/`, lists the feature in its `scope`, has
   `expect_run` and does not hand it on again. A profile with a `scope` cannot use `runs_elsewhere` (the
   reporter ignores it there). Once any profile has `expect_run`, every active feature must be gated by at
   least one profile with `expect_run` that has no scope or lists it, and does not hand it on, so scoped
   profiles can only add to the whole-catalogue profile. `scope`, `runs_elsewhere` and `allow_not_run` have
   no `UXT_*` override: only a profile file decides what the gates count.
3. The capability **`prometheus-operator`** follows from the profile fields `prometheus_url` and
   `grafana_url` (the Prometheus that scrapes the installation, and a Grafana with its dashboard sidecar that
   allows anonymous viewing); the start-up probe requires both to answer when they are set.
4. The workflow **`Nightly on k3d`** (`.github/workflows/nightly.yml`) runs every night on `main`, on demand,
   from other workflows and on pull requests labelled `nightly-e2e`: `deploy/ci/k3d-install.sh` with
   kube-prometheus-stack installed before the chart (`PRE_INSTALL_HOOK`, `deploy/ci/nightly/`, pinned
   version and SHA-256) and the chart values of `deploy/ci/nightly/zeroray-monitoring.yaml`
   (`EXTRA_VALUES`), then the tour with profile `k3d-monitoring` at level `full` with the strict gate.
   `k3d` hands `monitoring.prometheus-operator` and `monitoring.security-metrics` to `k3d-monitoring`.

**Consequences.** A release shows "every feature passes" (NFR-QA-02) with two strict runs: the end-to-end
workflow with profile `k3d` and the nightly workflow with each scoped profile. The release workflow calls
both once the tour passes completely (#158). The next feature that needs another installation adds its own
scoped profile and job, or joins an existing scope when the installation fits.

## Amendment 2026-12-22: the tour in Firefox, WebKit and Edge (nightly)

- **Workstream:** WS13 (qa-security-engineer)
- **Issue:** #268; owner decision of 2026-12-10 that testing in several browsers is required for 1.0 (FR-ACC-01)

**Context.** The tour ran in Chrome only. A whole tour per browser on every pull request would add about
45 minutes to a k3d job that already takes about 50; a full tour per browser takes about 28 minutes, 15 of
them waiting for the expiry of a temporary grant, which is a server-side timer.

**Decision.**

1. The end-to-end workflow keeps the tour in Chrome. The nightly workflow's job `browsers` installs the
   same k3d environment once and runs flows A and B and the tour at level `full` in Firefox, WebKit and
   Edge, one browser after another, each as a run of its own (own run ID and report, shared state
   directory). The nightly workflow is part of the release gate.
2. A profile may **`extends`** another profile under `profiles/`: the top-level fields it sets replace the
   base's, one level only. The loader (`framework/profile.ts`), `bin/tour.mjs` and the tour-coverage guard
   resolve it the same way. Profile `k3d-browsers` extends `k3d` without the capability `long-running` and
   excuses `access-requests.expiry` in `allow_not_run`, so every other active feature must run in every
   browser.
3. A feature that cannot run in a browser says so in the catalogue (`browsers:`), and ends "not
   applicable" there; today only `login.portal-security-key`, which needs the virtual authenticator of the
   Chrome DevTools protocol (Chrome and Edge). Firefox and WebKit play a security key role with a TOTP
   account `<role>@<browser>`; the k3d install creates one for the allowed user.
4. WebKit on Linux, Playwright's build, stands in for Safari: Safari itself runs only on Apple systems,
   which the hosted Linux runners are not. Each browser is tested in one version, the current one (the
   Playwright build of the suite's Playwright version for Firefox and WebKit, the Edge of the runner
   image); FR-ACC-01 names the current and the previous major version, and the previous major version is
   not tested.
5. In WebKit the tour removes `Strict-Transport-Security` from the responses of the admin UI and the
   portal when that header would cover a plain-HTTP identity provider (`framework/hsts.ts`). In the k3d
   environment the admin UI is `https://localhost:18444` and Keycloak `http://keycloak.zeroray.localhost:8080`,
   a subdomain of `localhost`, so the admin UI's `includeSubDomains` makes a browser that notes it upgrade
   Keycloak to HTTPS on its plain-HTTP port, and no admin sign-in can finish. Chrome, Edge and Firefox
   ignore the header on these connections, whose self-signed certificates are errors they are told to
   ignore (RFC 6797 section 8.1); WebKit notes it anyway. The header is a property of the product
   (section 8.3) that the control plane's Go tests check; the conflict is one of the test environment.

**Consequences.** Every user-visible feature runs in the four browsers of FR-ACC-01 every night and before
every release, at the cost of one k3d job of about 70 minutes per night; pull requests keep one tour run.
The portal and admin UI suites against their fakes run in Chromium, Firefox and WebKit on every pull
request (`ci/README.md`, "Browsers").
