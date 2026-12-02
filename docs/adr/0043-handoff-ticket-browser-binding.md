# ADR-0043: Handoff tickets are bound to the launching browser

- **Status:** accepted
- **Date:** 2026-11-24
- **Workstream:** WS0 (contracts-architect)
- **Issue:** #118 (raised by WS4 on #110 for #53); amends ADR-0022 decision 2

## Context

ADR-0022 decision 2 accepted for M1 that the cross-host handoff ticket (IF-6, `/.zeroray/auth`) is not
bound to a browser: a ticket URL that reaches another browser logs that browser in as the session owner
(login CSRF, session fixation on the application host, FR-IDN-05, section 8.3). The application host cannot
read portal-host cookies, so the binding must be a value the application host holds before the ticket is
issued. WS4 proposed a host-only cookie on the application host whose hash travels through `/auth/start`
and is sealed into the ticket.

## Decision

1. **Binding cookie.** Before redirecting to `/auth/start`, the application host sets
   `__Host-zeroray-handoff` (Secure, HttpOnly, SameSite=Lax, Path=/, Max-Age=600) to 32 random bytes,
   base64url. An existing well-formed cookie is reused, so parallel tabs do not invalidate each other.
   Max-Age covers an identity provider login with MFA.
2. **Binding parameter.** The redirect carries `binding = base64url(SHA-256(cookie))`. `/auth/start`
   requires it for a `return_to` on an application host (400 `handoff_binding_required`), keeps it with the
   login state across `/auth/callback`, and seals it into the ticket next to the session token, application
   and expiry (ADR-0022 decision 1 sealing).
3. **Redemption.** `/.zeroray/auth` sets the application cookie only when the request's handoff cookie
   hashes to the sealed binding (constant-time comparison), then clears the handoff cookie. It **consumes
   the ticket on every attempt**, matching or not, and sends a mismatch to `/.zeroray/error` with code
   `handoff_binding_mismatch`.
4. **Launch.** `POST /applications/{id}:launch` for an HTTP application returns the application URL on its
   own host instead of a ticket URL, so every handoff starts at the application host and is bound.
   `expires_at` stays in the result (no breaking change for WS8); for HTTP it is the end of the authorization
   the launch obtained.
5. **Hygiene.** The redirect to `/.zeroray/auth` and its responses send `Referrer-Policy: no-referrer`;
   redemption is rate limited per client IP; an application host with a valid application cookie never
   starts a handoff. Remote applications are unaffected (IF-7 runs on the portal host).

## Why consume on mismatch

`binding` is a query parameter, so anyone can make a victim's browser call `/auth/start` with a binding of
the attacker's own cookie. With a portal session the victim's browser then receives a ticket for the
victim's session bound to the attacker's cookie and redeems it at once; the binding fails. If a failed
attempt left the ticket valid, an attacker who learned the URL within 60 seconds (history, logs, a leaking
`Referer`) could redeem it with the matching cookie and act as the victim on that application host.
Consuming it on the first attempt closes this; the only cost is that a legitimate user whose cookie was
lost (cleared cookies, a different browser profile) starts the handoff again, which happens automatically
on the next request to the application host.

## Consequences

- Login CSRF and fixation through a ticket URL no longer work; FR-IDN-05's binding of the application
  session to the browser that authenticated holds across hosts.
- One-time use stays per replica (ADR-0022 decision 2): a ticket that an attacker obtains *and* presents
  with the matching cookie on another replica within 60 seconds of the victim's failed attempt would still
  be accepted there. That needs the attacker's binding sealed into a victim ticket and the URL leaked within
  60 seconds despite `no-referrer`; a cluster-wide one-time check would need the shared store the
  specification excludes.
- Script running on the application host's own origin can set the handoff cookie, but such script already
  controls that host; the data plane strips `__Host-zeroray-*` cookies from target responses and
  requests (section 8.3).
- WS4 implements the cookie, binding check and launch URL (#110, #53); WS8 only navigates to `url`.

## Rejected alternatives

- **Leave the ticket valid on mismatch** (first draft of the contract): enables the attack above.
- **Bind to the client IP or TLS session:** IPs change behind NAT and mobile networks, and the portal and
  application hosts terminate separate TLS connections.
