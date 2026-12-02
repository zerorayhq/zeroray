# ADR-0062: Logout hint and logged-out return at portal logout

- **Status:** accepted
- **Date:** 2026-11-30
- **Workstream:** WS2
- **Issue:** #192

## Context

FR-IDN-06 requires that logout ends the user's sessions. The portal logout sent the browser to the identity
provider's end-session endpoint with `client_id` and `post_logout_redirect_uri` = the portal root
(ADR-0018 decision 5). The feature tour smoke run (#192) found two problems:

- With a single identity provider the portal signs in automatically (!291), so returning to the portal
  root sent the user straight into a new login; the user could not stay logged out.
- Keycloak 26 shows a logout confirmation page when the request carries no `id_token_hint`.

Sending `id_token_hint` would put the user's ID token into `LogoutResponse.end_session_url`, which the data
plane relays to the browser. Section 6.2 (IF-2) says the data plane never sees identity provider secrets or
tokens. The owner decided on 2026-11-30 to keep that rule: no ID token is sent, and Keycloak keeps its
confirmation page.

Microsoft Entra ID documents `logout_hint` for its end-session endpoint: the value of the optional
`login_hint` claim, which lets Entra ID sign the user out without asking which account to use. The value is
an opaque identifier, not a token.

## Decision

1. **Return to `/logged-out`.** For portal sessions `post_logout_redirect_uri` is
   `<portal origin>/logged-out`, the portal page (WS8) that shows the logged-out message and a "sign in
   again" link and never starts a login. The identity provider client must allow that URI (or
   `<portal origin>/*`); the dev realm allows `<portal origin>/*`.
2. **No `id_token_hint`.** ADR-0018 decision 5 stands: the ID token is never stored or sent.
3. **`logout_hint` for Entra ID.** Migration 0026 adds `sessions.logout_hint` (text, empty by default). For
   portal sessions of an Entra ID provider it holds the `login_hint` claim of the login's ID token; a
   refresh whose ID token carries `login_hint` replaces it, other refreshes keep it. Logout adds
   `logout_hint` when it is set. It is empty for Keycloak and admin sessions.

## Consequences

- Single-IdP users stay logged out: the identity provider returns them to a page without automatic login.
- Keycloak users confirm the logout on Keycloak's page once; ZeroRay has already ended their session
  and revoked its grants before that page appears.
- Entra ID shows its account picker only when the app registration does not emit the optional
  `login_hint` claim; operators enable it to get a one-step sign-out.
- No new secret is stored, so the master key rotation re-wrapper (ADR-0046) is unchanged.
