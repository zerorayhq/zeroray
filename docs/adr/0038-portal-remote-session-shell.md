# ADR-0038: Portal remote session shell and session panel record

- **Status:** accepted (orchestrator, 2026-11-24, review of !121)
- **Date:** 2026-11-24
- **Workstream:** WS8
- **Issue:** #112

## Context

Section 10 WS8 asks for a remote session shell that embeds `@zeroray/remote-client` (WS6, IF-7) and for a
session panel that shows "the current session and the applications in use". FR-REC-02 asks for a recording
notice before start and an indicator throughout. The specification does not say:

- how the portal consumes the WS6 package, which is a source-only TypeScript package with its own
  `guacamole-common-js` dependency;
- what the strict CSP of section 8.3 must allow for the remote display;
- what "reconnect" means for a remote session, given that IF-6 launch results are short-lived and the
  recording notice and policy are checked per launch;
- where the session panel gets "the applications in use": IF-6 has no call that lists the applications
  of a portal session.

## Decision

1. **Consuming the remote client.** The portal builds `web/remote-client/src` from source through an alias in
   `vite.config.ts` and a `paths` entry in `tsconfig.json`, like `@zeroray/api`. `guacamole-common-js`
   and its types are dependencies of the portal too and resolve from `web/portal/node_modules` (Vite
   `dedupe`); `src/deps.test.ts` fails when the versions differ from `web/remote-client/package.json`. The
   shell is loaded lazily as its own chunk, so the launcher does not download the Guacamole runtime.
2. **CSP.** `img-src` becomes `'self' data: blob:`: the Guacamole display draws `png`/`jpeg` instructions as
   data URIs and image streams as blob URLs or image bitmaps, and the cursor is a data URI. Scripts, styles
   and connections stay `'self'` only; `connect-src 'self'` covers the WebSocket on the portal host. A
   Playwright flow draws both kinds of image under the real CSP.
3. **Recording notice and indicator.** The notice is shown and accepted on the launch page (unchanged). The
   shell passes the accepted mode to the client, which acknowledges the in-band notice of IF-7 section 4
   without asking again; a notice for a different mode (the setting changed after launch) shows a dialog in
   the shell, with a text that names the mode even when the launch result carried no notice. The indicator
   is visible from the moment the shell opens for a recorded launch until the channel closes, and turns into
   "Recording interrupted" on `interrupted`, which only mode `on` sends; in mode `required` a recording
   failure ends the session (`4412`) without "Connect again".
4. **End of a session.** Every IF-7 close code has a localized message (the client's `EndReason`). Where the
   client reports that a retry makes sense, "Connect again" starts a new launch (`/launch/{id}`) instead of
   reusing the old WebSocket address: the launch result may have expired, and a new launch re-runs the policy
   check and shows the recording notice again. Leaving the shell closes the channel with `1000`.
5. **Prompts and transfers.** The credential prompt asks only for the names the target requested
   (`username`, `password`, `domain`), never stores them, and cancelling ends the session. Clipboard and file
   controls appear only when the launch result grants them, and incoming clipboard text and files are
   dropped when it does not; the data plane enforces the flags regardless (section 8.4). Text copied in the
   session goes to the clipboard panel, not to the system clipboard, which needs a user gesture. Downloads
   are re-wrapped as `application/octet-stream` (a blob URL is same-origin with the portal, so target content
   must never render there) and offered as links to blob URLs that are revoked when the shell closes.
6. **Session panel record.** The portal keeps the applications launched in the current portal session in
   `sessionStorage`: application ID, name, kind and launch time only, bound to the portal session ID and
   cleared on logout. Remote sessions open in the tab are marked "open now". It is a per-browser view, not an
   authoritative list; a server-side list of a session's applications would need an IF-6 addition, which is
   raised on #112 and not required for V1.

## Consequences

- WS6 changes to the remote client reach the portal build directly; the portal CI job must also run on
  changes under `web/remote-client/` (requested from WS0 on #112).
- The CSP is slightly wider for images only; no script, style or connection source is added.
- A session panel opened in another tab or browser does not see applications launched elsewhere.
