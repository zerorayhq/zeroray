# ADR-0044: Admin login, admin sessions, CSRF and the break-glass account

- **Status:** accepted
- **Date:** 2026-11-24
- **Workstream:** WS2
- **Issue:** #108

## Context

Section 5.2 says that admin login "uses the same OIDC machinery with a separate client and an IdP group to
role mapping" and that "one local break-glass System Administrator account (Argon2id password plus TOTP)
exists for IdP outages and is disabled by default after setup". IF-1 (`api/openapi/admin.yaml`) defines
`/auth/start`, `/auth/callback`, `/auth/break-glass`, `/auth/logout`, `/me` and the admin role mappings
(FR-ADM-02), and requires the session-bound CSRF token in `X-Zeroray-CSRF` on every non-GET call made
with the admin session cookie (section 8.3). ADR-0018 left these operations for a later issue; on the
assembled control plane they answered 501 (#107). The specification is silent on:

- where the admin redirect URI comes from,
- how the browser binding of the OIDC `state` reaches the strict Admin API handlers, which see no cookies,
- how the CSRF token is formed and who checks it,
- where the break-glass account's password hash and TOTP secret live, how lockout works and how its sessions
  are stored, given that the `sessions` table of migration 0007 requires a shadow user and an identity
  provider,
- when admin roles are computed.

## Decision

1. **Admin origin.** New setting `identity.admin_url` (an origin, `https` unless `allow_insecure_issuers`).
   The admin redirect URI is `admin_url + /api/admin/v1/auth/callback`; it must be registered as the admin
   client's redirect URI at the identity provider. Without `admin_url`, `/auth/login-options` lists no
   providers and `/auth/start` answers 400; API tokens and the break-glass account keep working.
2. **Request middleware.** `identity.AdminRequestMiddleware` wraps the Admin API handler (WS1,
   `cmd/controlplane`) outside the RBAC middleware. It stores the admin cookies, the CSRF header, the method
   and the peer address in the request context for WS2's handlers and authenticator. Without it no session
   cookie authenticates (fail closed).
3. **Cookies.** `__Host-zeroray-admin` (session) and `__Host-zeroray-admin-login` (browser binding
   of a pending login, lifetime `login_ttl`). Both are host-only, `Secure`, `HttpOnly`, `Path=/` and
   `SameSite=Lax`, so the identity provider's top-level redirect to the callback carries the login cookie.
   The callback clears the login cookie and sets the session cookie; logout clears the session cookie.
4. **CSRF.** The token is `base64url(SHA-256("zeroray/admin/csrf" || 0x00 || session token))`, returned
   as `csrf_token` by `GET /me`. It needs no storage, cannot be turned back into the session token, and a
   cross-site page cannot read it. `Authenticator.AuthenticateSession` rejects a non-GET/HEAD/OPTIONS call
   whose header does not match (403, constant-time comparison). Bearer tokens need no CSRF token. WS1
   removes its own fail-closed check for cookie calls in the same change that installs the middleware, so
   there is no window without CSRF protection.
5. **Admin OIDC sessions.** The callback runs the portal login code with kind `admin` and the provider's
   admin client. After the group sync, a user whose groups map to no role gets 403 and no session (audited
   as a failed login with reason `no_admin_role`). Admin sessions use the `sessions` table (kind `admin`),
   the same idle timeout, absolute lifetime, refresh and sweep as portal sessions, and never resolve through
   the Edge API (ADR-0018). Roles are computed on every request from the user's current groups and the
   mappings, as the union of all mapped groups, so a removed mapping or a group removed at the identity
   provider (after the next refresh) takes effect without a new login.
6. **Break-glass account.** Configured only through the environment (`env-only`):
   `identity.break_glass_password_hash` (Argon2id PHC string, at least m=19 MiB, t=1, 16-byte salt) and
   `identity.break_glass_totp_secret` (RFC 6238, base32, at least 128 bits, SHA-1, 30 s, 6 digits), set
   together; `identity.break_glass_username` defaults to `breakglass`. `identity.HashBreakGlassPassword`
   produces the hash (RFC 9106 second recommended parameters). The account can log in only while the
   system setting `break_glass.enabled` is true (default false). Lockout: five consecutive failures lock
   the account for 15 minutes across all replicas (singleton row `break_glass_state`, locked with
   `FOR UPDATE`), audited as `auth.lockout`; the per-IP failure limit of section 8.3 applies as well. A
   TOTP code is accepted once (the last accepted time step is stored), with one step of clock skew. The
   bootstrap break-glass bearer token of ADR-0018 is unchanged and independent.
7. **Break-glass sessions** live in `break_glass_sessions` (migration 0019), with the same timeouts. They
   end on logout, timeout, and when `break_glass.enabled` becomes false (reason `disabled`, at the next
   request or sweep). They are not listed by `GET /sessions`, which lists IdP user sessions (IF-1 `Session`
   requires a user).
8. **Last System Administrator.** Updating or deleting a System Administrator mapping answers 409 when no
   other System Administrator mapping exists and the break-glass account is not enabled (configured and
   setting on).

9. **No context binding for admin sessions.** The client address and user agent are stored with an admin
   session for audit, but a change does not end it: administrators reach the Admin API only from the
   management network (section 4.1) and move between addresses there. The idle timeout, the CSRF token and
   the per-request role check remain.
10. **Concurrency of the last-administrator rule.** Updates and deletes of role mappings take a transaction
    advisory lock (`pg_advisory_xact_lock`) before reading the mapping, so concurrent changes of the last two
    System Administrator mappings cannot both pass the check of decision 8.
11. **Rate limits.** Every failed break-glass attempt, including attempts while break-glass is disabled,
    counts towards the per-IP failure limit; the attempt that crosses it is audited as `auth.lockout` with
    `scope: client_ip`, later refused attempts in the same window are not audited (bounded audit volume).

## Consequences

- WS1: wrap the Admin API handler with `identity.AdminRequestMiddleware` and drop the fail-closed CSRF block
  in `cmd/controlplane/identity.go` in one change; keep passing `contracts.Principal.SessionID` through.
- WS12: set `identity.admin_url` in the chart and the k3d and demo profiles, register the admin redirect URI
  on the Keycloak admin client, and offer the break-glass hash and TOTP secret as Secret-backed environment
  variables.
- WS7: read `csrf_token` from `GET /me` and send it on every non-GET call; start login with
  `/auth/start?idp=...&return_to=/ui/...`.
- Known trade-off: wrong user names count towards the account lockout and the Argon2id check runs under
  the account row lock, so an attacker who can reach the Admin API can keep the break-glass account locked
  (five guesses per 15 minutes) during an identity provider outage. The Admin API is reachable from the
  management network only (section 4.1, chart NetworkPolicy); operators who fear this restrict
  `adminIngressFrom` further. Revisit with per-source lockout if the Admin API is ever exposed wider.
- Break-glass sessions are invisible in the sessions list; disabling break-glass is the way to end them all.
  Revisit if IF-1 gains a principal-only session representation.
