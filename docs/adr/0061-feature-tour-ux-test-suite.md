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
