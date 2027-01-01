# ZeroRay UI kit (WS7)

Shared building blocks for the ZeroRay web applications (specification section 9, "one shared component
package"). The admin UI (`web/admin`) consumes it as source through the alias `@zeroray/ui-kit`; it has
no `node_modules` and no dependencies of its own, React and TanStack Query come from the consuming
application.

| Module | What |
| --- | --- |
| `src/i18n.ts` | language detection, `{name}` placeholders, catalog comparison helpers (FR-UI-01) |
| `src/markdown.tsx` | a small, safe Markdown subset rendered to React elements, for help content without `innerHTML` (strict CSP, Trusted Types) |
| `src/router.ts` | a minimal history router |
| `src/adminApi.ts` | the Admin API (IF-1) client: CSRF header, RFC 9457 problems, `ETag` and `If-Match` |
| `src/mergePatch.ts` | JSON merge patch (RFC 7396) between two documents, used for `PATCH` and for the `412` merge prompt |
| `src/clipboard.ts` | `copyText`, which writes to the clipboard and reports whether that worked |
| `src/components/` | buttons, form fields, tables, dialogs, alerts and badges, and `CopyButton` / `CopyField` (a copy button whose result is announced in a live region; a failed copy selects the text); every visible text is a prop |
| `src/styles.css` | design tokens (light and dark, WCAG 2.1 AA contrast) and component styles |

Components carry no text of their own: labels arrive as props from the application's catalog, so the
string check in `web/admin/scripts/check-strings.mjs` covers the kit too. Unit tests (`src/**/*.test.ts`) run with the admin UI's `npm test`.
