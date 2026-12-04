# ADR-0011: Portal build, asset paths and embedding in the data plane

- **Status:** proposed
- **Date:** 2026-11-23
- **Workstream:** WS8 (agreement needed from WS4)
- **Issue:** #35

## Context

Section 5.7 says the data plane serves the portal single-page application; issue #35 asks WS8 to agree the
build output path and the embedding with WS4. Section 8.3 requires a strict Content Security Policy without
inline script. IF-6 reserves `/.zeroray/` on application hosts for the denied and error pages the data
plane renders in English and German. The specification does not say where the portal files live, who sets
the security headers, or how the application host pages are rendered.

## Decision

1. **Build.** `npm run build` in `web/portal` (Vite) writes the build to `web/portal/dist/app/`. The output is
   not committed. `dist/README.md` stays committed so the Go package compiles without a build.
2. **Asset paths.** Every file of the build is served under `/.zeroray/` (Vite `base`), for example
   `/.zeroray/assets/index-<hash>.js`. The prefix is already reserved on application hosts, so the same
   build serves the portal host and the application host pages without touching application paths.
3. **Embedding.** The Go package `github.com/zerorayhq/zeroray/web/portal` embeds `dist/` with
   `go:embed` and exports:
   - `Handler()`: serves the embedded build: files under `/.zeroray/` (hashed `assets/` cached for a
     year), `index.html` for every other GET or HEAD path, 404 for unknown files under the prefix, status 403
     for `/.zeroray/denied`, 405 for other methods and 503 when the binary was built without a build;
   - `SetSecurityHeaders` and `ContentSecurityPolicy`: the strict CSP (`default-src 'none'`, scripts, styles,
     images, fonts and connections from `'self'` only, `frame-ancestors 'none'`, `base-uri 'none'`, Trusted
     Types required), `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, COOP and CORP.
4. **Mounting (WS4).** On the portal host the data plane routes `/api/portal/v1/` and `/remote/` to its own
   handlers and everything else to `portal.Handler()`. On application hosts it handles `/.zeroray/auth`
   and `/.zeroray/logout` itself and passes `/.zeroray/denied`, `/.zeroray/error` and
   `/.zeroray/assets/` (plus `/.zeroray/favicon.svg`) to `portal.Handler()`. HSTS stays with the TLS
   listener of the data plane.
5. **Release builds** run `npm ci && npm run build` in `web/portal` before `go build ./cmd/dataplane`
   (WS12 image build, WS0 CI).
6. **Portal error page.** When the identity provider callback fails, the data plane redirects to
   `/error?code=<code>&request_id=<id>` on the portal host. The portal shows a specific message for the codes
   `login_failed`, `login_expired` (the callback came without the login cookie, which lives as long as the login
   transaction: the sign-in took too long; the page offers to sign in again), `idp_error`, `invalid_state`,
   `ticket_expired`, `ticket_invalid` and `rate_limited`, and a
   generic one with the code for any other code matching `^[a-z][a-z0-9_]*$`.

## Consequences

- The data plane stays one binary with no file system dependency for the portal; the portal and its
  security headers are versioned together and tested together (Go handler tests and the Playwright flows,
  which serve the embedded build through `Handler()`).
- A data plane built without the portal build answers 503 on the portal host instead of failing to compile.
- The application host pages need no Portal API call; with reason `pending` the page waits and reopens `/`
  of the application host, which repeats the authorization.
- Revisit when WS6 adds the remote client: its assets join the same build and the same CSP; the IF-7
  WebSocket on the portal host is covered by `connect-src 'self'`.

## Update (2026-12-04, #178)

Application hosts also serve `GET /.zeroray/portal` in the data plane itself: a 302 to the portal launcher that
sets and clears no cookie (IF-6 `appHostPortal`). The denied and error pages link "Back to applications"
there instead of `/.zeroray/logout`.
