# ADR-0031: Admin UI build, routing, embedding, help content and recording player

- **Status:** accepted (orchestrator, 2026-11-24, on !136)
- **Date:** 2026-11-24
- **Workstream:** WS7 (agreement needed from WS1 for mounting, WS6 for the player)
- **Issue:** #105

## Context

Section 5.8 says the control plane serves the admin single-page application, which uses only the Admin API
(IF-1). Every page needs context help in English and German from Markdown shipped with the product
(FR-ADM-01, FR-UI-01), and Auditors and System Administrators replay recordings in the admin UI (FR-REC-04,
IF-10). The specification does not say where the admin files live, how the control plane mounts them, how
help content is stored, how the UI learns what a role may do, or which code replays a recording. ADR-0011
settled the same questions for the portal; this ADR follows it where it can.

## Decision

1. **Build.** `npm run build` in `web/admin` (Vite, React, TanStack Query, the generated client
   `@zeroray/api` of ADR-0007) writes `web/admin/dist/app/`. The output is not committed;
   `dist/README.md` keeps the Go package compiling without a build. The build fails on a literal visible
   string in a `.tsx` file, on a catalog key missing in either language (type check and `catalog.test.ts`)
   and on a page without help in either language (`scripts/check-help.mjs`).
2. **Shared code.** `web/ui-kit` holds the components, design tokens, the IF-1 client helpers (CSRF header,
   RFC 9457 problems, `ETag` and `If-Match`), JSON merge patch and the safe Markdown renderer. It has no
   dependencies of its own and is consumed as source through the alias `@zeroray/ui-kit`.
3. **Asset paths and routing.** Every file of the build is served under `/ui/` (Vite `base`). The SPA owns
   every other path except `/api/`; deep links such as `/policies/{id}` load `index.html`.
4. **Embedding.** The Go package `github.com/zerorayhq/zeroray/web/admin` embeds `dist/` and exports
   `Handler()`, `NewHandler(fs)`, `SetSecurityHeaders` and `ContentSecurityPolicy`, with the same strict CSP
   and headers as the portal (section 8.3): files under `/ui/` (hashed `assets/` cached for a year), 404 for
   unknown files under `/ui/` and for anything under `/api/` that reaches it, `index.html` for other GET and
   HEAD paths, 405 for other methods, 503 without a build.
5. **Mounting (WS1).** On its management listener the control plane routes `/api/admin/v1/` (and the other
   `/api/` prefixes) to its handlers and everything else to `admin.Handler()`. HSTS stays with the TLS
   listener. Release builds run `npm ci && npm run build` in `web/admin` before `go build ./cmd/controlplane`
   (WS12 image build, WS0 CI).
6. **Role-aware UI.** `web/admin/src/generated/operations.ts` lists every IF-1 operation with its
   `x-zeroray-roles`, the same lists the control plane's RBAC is generated from. The UI shows a control
   only when one of the principal's roles may call its operation, and shows a permission page on direct
   navigation otherwise. `TestOperationsMatchContract` in `web/admin` fails when the file drifts from
   `api/openapi/admin.yaml`; `UPDATE_GENERATED=1` regenerates it.
7. **Help content.** One Markdown file per help page in `web/admin/help/{en,de}/<page>.md`, bundled at build
   time and rendered by the UI kit's Markdown subset into React elements (no `innerHTML`, so it works under
   Trusted Types).
8. **Policy document updates.** `PolicyUpdate` validates `document` as a complete `PolicyDocument`, and the
   control plane replaces the stored document with it. The UI therefore sends the whole document whenever it
   changed, not a nested merge patch.
9. **Recording player.** The admin UI replays the IF-10 dump (Guacamole protocol with ZeroRay header and
   `sync` timestamps) with its own small canvas renderer (`web/admin/src/recording/`), covering the drawing
   instructions guacd writes for SSH, telnet, VNC and RDP sessions (layers, `size`, `rect`, `cfill`, `img`
   with `blob` and `end`, `copy`, cursor position). It does not depend on `guacamole-common-js`: the Apache
   project publishes no official npm package, the npm copies are third-party repackages, and the WS6 client
   that adopts one (`web/remote-client`, merge request !109) was not merged when this was written. Replacing
   the renderer with the WS6 package's player is a follow-up the coordinator can schedule once that package
   is on `main`; the player's interface (`Player` with a recording ID) would not change.

## Consequences

- WS1 mounts `admin.Handler()` next to the Admin API and keeps `/ui/` free.
- WS0 adds an `admin` CI job like `portal` (`npm ci`, `npm run check`, Playwright) and the npm cache key for
  `web/admin/package-lock.json`.
- The player handles the instructions in the IF-10 samples; a recording that uses an instruction it does not
  draw still plays, with that instruction skipped.
