# ADR-0012: End-to-end harness, simulated system and traceability evidence

- **Status:** proposed
- **Date:** 2026-11-23
- **Workstream:** WS13
- **Issue:** #39

## Context

Gate M1 (section 11) needs the end-to-end test of flows A and C (sections 4.3 and 4.5) to pass on k3d and
every requirement marked M to have a passing automated test that names it (NFR-QA-01). Section 10 asks WS13
to build against the fakes until the real components land, and section 9 names Go test, k3d and Playwright.
The specification does not say how the suite reaches an installation, how it runs before the components
exist, how the TOTP that the realm enforces is handled in automation, or what counts as a "passing test" in
the traceability report.

## Decision

1. **One suite, two targets.** The Go scenarios in `test/e2e` talk to a `harness.System`. With
   `ZERORAY_E2E_TARGET=live` it is a real installation described by `ZERORAY_E2E_*` variables (Admin
   API URL and token, portal URL, test users, a ray start command, host overrides for k3d). Without
   the variable it is the simulated system of `test/e2e/harness/sim`, so the scenarios run in `make test` on
   every pull request.
2. **The simulated system runs the real data plane and ray.** Amended for the second pull request of
   #39, once WS4 and WS5 merged. `sim` runs the WS4 edge (`internal/dataplane/edge`) with the WS5 tunnel server
   (`internal/dataplane/tunnelserver`) in process on a local TLS listener, and the WS5 ray binary
   (`cmd/ray`, built once per test run) as a child process that enrolls through the edge's IF-4 relay
   and opens its tunnels to the edge. Only the control plane and the identity provider are simulated: a small
   in-memory model (default deny, user and group rules, sessions, rays, a hash-chained audit list)
   answers the Admin API through `fakes.StartAdminAPI` and the Edge API through `fakes.StartEdgeAPI`, signs
   the ray configurations and access grants with a throwaway internal CA (`agenttest`), and builds the
   data plane's configuration snapshots. A minimal identity provider and an echo target complete it. The
   fakes validate every request of the real data plane and every answer of the model against IF-1 and IF-2,
   and the edge and ray check IF-3, IF-4, IF-5 and IF-6 as they do in production. The edge and tunnel server are
   connected as in `cmd/dataplane`, but without the portal build (the edge's built-in denied and error pages
   answer) and without edge links or a data plane identity. The tunnel host is `localhost`, because the
   ray is a separate process that resolves names itself. The model does not cover, and a passing
   simulated run therefore says nothing about: context binding of grants (`ctx` is a fixed value), idle and
   absolute session expiry, ray revocation and disabled rays, curve membership of the credential
   key, and the delivery of logout revocations to other replicas (with one replica the edge drops the session
   itself).
3. **Black-box scenarios.** The scenarios use IF-1 (configuration and audit checks), IF-4 (direct enrollment
   probe), IF-6 and the browser-visible redirects. They never read databases or internal packages of other
   workstreams; only `harness/sim` imports the components it runs.
4. **API-level browser plus real browsers.** Flow A runs in Go with a cookie-keeping HTTP client that
   follows redirects and records hops (single sign-on is asserted by the hops staying on the portal and
   application hosts). FR-ACC-01 is covered by the Playwright suite in `test/e2e/browser` with the projects
   chrome, firefox, edge (`msedge` channel) and webkit. `go run ./test/e2e/cmd/e2eprepare` configures the live
   installation for it and writes a fixture without secrets.
5. **TOTP in automation.** The harness completes the identity provider forms by field name (`username`,
   `password`, `totp`/`totpSecret` for the first-login enrollment, `otp`). On first login it enrolls with the
   secret the page offers (Keycloak's `totpSecret` field holds the raw secret, whose UTF-8 bytes are the HMAC
   key; the harness stores its base32 form) in `ZERORAY_E2E_TOTP_FILE` (mode 0600, outside the repository),
   which the Playwright suite shares. A code is never reused; the harness waits for the next period instead.
   Logout follows the identity provider end-session URL the portal returns, and checks after logout do not
   follow redirects, so an identity provider session cannot hide a still-valid application cookie. The
   Playwright suite takes no screenshots, so a failure on the TOTP setup page cannot capture the secret.
6. **Eventual consistency.** Configuration reaches data planes and rays asynchronously (section 5.1).
   Scenarios poll every positive state with a timeout (`ZERORAY_E2E_TIMEOUT`) and run negative checks that
   name a requirement after a positive control (the denied user after the member opened the same application),
   so an unknown hostname cannot pass for a deny.
7. **Evidence rules of the traceability report** (`go run ./test/e2e/cmd/tracereport`):
   - the requirement set is parsed from the tables of section 3 (`M` rows plus partial rows such as
     "V1 (user, group: M)"; `-gate V1` adds V1);
   - a Go test counts when its top-level function passed in the supplied `go test -json` output; skipped and
     failed tests do not, and a failure in any supplied run wins;
   - a test in `test/e2e/` counts only when it logged `zeroray-e2e-target=live`; runs with mode `sim` are
     listed but do not count unless `-allow-simulated` is given, and a test without the marker never counts,
     so the M1 report reflects real components only;
   - contract self-tests in `api/` and `internal/contracts/` (specification vectors, fakes) check the
     contracts, not the product; they are listed but count only with `-allow-contract`;
   - a Playwright test counts when it passed in every required browser project (`chrome`, `firefox`, `edge`,
     `webkit` by default), merged over all supplied reports with a failure winning.
   Requirement IDs are named only by tests that demonstrate them: the ray allow-list (FR-CON-04) and
   the container requirements (FR-CON-01) are left to WS5 and WS12, whose tests exercise them directly.
   The command exits 1 when a requirement of the gate has no counting test.

## Consequences

- The scenarios and the harness are exercised on every pull request long before M1; a contract change that
  breaks them shows up in `make test`.
- Simulated runs exercise the merged data plane, tunnel server and ray together on every pull request,
  but not the control plane, policy engine, identity integration or audit store, so they are still not gate
  evidence. The control plane model must stay small; behavior beyond the scenarios belongs in the
  workstreams' own tests.
- Running the live suite needs CI work outside WS13's paths (WS0 owns `.github/` and the `Makefile`): a k3d
  job after the WS12 install, the Playwright browsers, and the strict traceability step. These are requested
  on issue #39.
- The ray start command is a hook because the ray's configuration and deployment (WS5, WS12) are
  not fixed yet; the k3d job sets it.
