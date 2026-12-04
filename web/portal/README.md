# ZeroRay portal (WS8)

The user portal (specification section 5.7): login with identity provider selection, the application
launcher, the launch flow with the recording notice (FR-REC-02), the waiting page for pending decisions,
the denied and error pages, the remote session shell (FR-ACC-03), the session panel and logout. React,
TypeScript, Vite and TanStack Query; the Portal API (IF-6) through the generated client `@zeroray/api`
(`api/gen/ts`, ADR-0007); remote sessions (IF-7) through the WS6 remote client `@zeroray/remote-client`
(`web/remote-client`).

## Commands

```sh
npm ci --prefix ../../api/gen/ts   # the generated API client (types only)
npm ci
npm run build          # string check, type check, Vite build into dist/app
npm test               # unit tests (node --test): catalog completeness, session record, helpers
npm run e2e            # Playwright flows against the IF-6 fake (needs Go and a build)
E2E_BROWSERS=chromium npm run e2e
E2E_EDGE=1 npm run e2e # adds Microsoft Edge where it is installed
```

`npm run check` runs everything except the Playwright flows.

Both `@zeroray/api` and `@zeroray/remote-client` are built from source through aliases in
`vite.config.ts` and `tsconfig.json`; their own dependencies (`openapi-fetch`, `guacamole-common-js`) resolve
from this package, pinned to the same versions (`src/deps.test.ts`), so no install in `web/remote-client` is
needed. The aliases are regular expressions, so the package's subpath export `osk.css` resolves too. The
Apache Guacamole NOTICE (verbatim from guacamole-client 1.5.0) and license ship as
`public/licenses/guacamole-common-js.txt` (served under `/.zeroray/licenses/`). The remote session shell is
a separate chunk that loads only when a remote session opens.

## Layout

- `src/i18n/en.ts` plus `de.ts`, `it.ts`, `ru.ts`, `bg.ts`, `cs.ts` and `ro-MD.ts`: the catalogs
  ([ADR-0057](../../docs/adr/0057-additional-ui-languages.md)). Every visible string comes from them (FR-UI-01).
  The type check fails when a language misses or adds a key, `catalog.test.ts` compares placeholders, and
  `scripts/check-strings.mjs` fails the build on literal text in `.tsx` files.
- `src/api.ts`: IF-6 calls; `src/pages/`: one component per page; `src/router.ts`: a minimal history router.
- `assets.go`: the Go package the data plane mounts; it embeds `dist/` and sets the strict CSP
  ([ADR-0011](../../docs/adr/0011-portal-build-and-embedding.md)).
- `e2e/`: Playwright specs; `e2e/server/`: a Go test that serves the embedded build through `Handler()`,
  proxies the Portal API to `fakes.StartPortalAPI` and plays the identity provider and an application host.
  It runs only when `ZERORAY_PORTAL_E2E_ADDR` is set, so `make test` skips it. `e2e/server/remote_test.go`
  plays the IF-7 channel (data plane and target): channel ID, handshake size, status, recording notice and
  acknowledgement, a drawn screen, keepalive echo, and test controls under `/__e2e/remote/` for recording
  interruption, clipboard, files, the credential prompt and close codes.
- `src/pages/RemoteSession.tsx`: the remote session shell (ADR-0038): connection progress, the recording
  indicator from the start including `interrupted` (FR-REC-02), the credential prompt (FR-ACC-06), clipboard
  and file transfer only when the launch result allows them (FR-ACC-05), Ctrl+Alt+Del for RDP and VNC, the
  on-screen keyboard of the remote client (`@zeroray/remote-client/osk.css`, layout from the portal
  language) for touch devices, and a
  message for every IF-7 close code with "Connect again" where a retry makes sense (it launches again, so
  policy and the recording notice are checked again).
- `src/activity.ts`: the applications opened in this portal session, shown in the session panel (ADR-0038).
- `src/accessRequests.ts`: time-limited access requests (ADR-0069): the client-side rules of the request form
  (the IF-6 justification pattern and length, whole-minute durations within the maximum) and the messages of
  statuses and refusal codes. The launcher links to both request pages and shows "Access until" on a tile
  with `temporary_access_until`. `e2e/server/requests_test.go` plays the operations in the fake, with the
  scenarios `policy-changed` (a server-side maximum below the advertised one) and `no-requestable`.

## Routes

| Path | Page |
| --- | --- |
| `/` | login without a session (`return_to`, `binding` and `login_hint` from the query are passed to `auth/start`; `return_to` https only, `binding` only with its `return_to`, and `login_hint` also fills the email field; with one identity provider the page goes straight to it, at most once per two minutes so a failed sign-in cannot loop), launcher with one |
| `/launch/{id}` | launch flow: recording notice, opening, waiting page |
| `/denied?application=&reason=&request_id=` | access denied after a launch |
| `/session/{id}` | remote session shell (remote client, recording indicator, prompts, end messages) |
| `/requests/new?application=` | request time-limited access (FR-POL-09, ADR-0069): requestable applications, duration presets of 1, 2, 4 and 8 hours within the application's maximum or whole minutes from 15, justification with the hint not to enter secrets; checks follow the IF-6 schema, refusals (`not_found`, `access_active`, `request_pending`, `access_allowed`, `duration_out_of_range`, `validation_failed`) show inline |
| `/requests` | my requests: status, requested duration, decision deadline, the approver's comment, the access window of an approved request; pending requests can be cancelled (`request_not_pending` shows a message and reloads); reloaded every 30 s |
| `/error?code=&request_id=` | portal error page (also the target of a failed login callback) |
| `/logged-out` | after logout without an identity provider end-session URL |
| `/.zeroray/denied`, `/.zeroray/error` | application host pages, no API calls |

## Security

No inline script or style, no third-party request (system fonts, no CDN), Trusted Types enforced. `img-src`
allows `data:` and `blob:` because the remote display draws the images of the Guacamole stream that way;
`connect-src 'self'` covers the IF-7 WebSocket on the portal host. The
Playwright fixtures fail a test on any request to another origin, any CSP violation, any page error and any
Portal API call that violates the contract. `e2e/access-requests.spec.ts` also runs axe (WCAG 2.1 A and AA,
including contrast) on the launcher and the request pages in light and dark schemes and in German.

## Dependencies

Development only besides the runtime dependencies above: TypeScript, Vite, the React plugin and Playwright.

Weak-copyleft development tools, unmodified and never shipped in the build (licence exception in section
10 of the specification):

| Package | Licence | Use |
| --- | --- | --- |
| `@axe-core/playwright` 4.14.1 | MPL-2.0 | accessibility checks in the Playwright tests |
| `axe-core` 4.14.1 | MPL-2.0 | rule engine of `@axe-core/playwright` |
| `lightningcss` 1.33.0 | MPL-2.0 | CSS tool that Vite installs; used at build time only |
