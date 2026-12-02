# ADR-0018: Identity sessions, refresh failures and the identity outbox

- **Status:** accepted
- **Date:** 2026-11-23
- **Workstream:** WS2
- **Issue:** #31

## Context

WS2 (specification section 10) delivers OpenID Connect login, sessions and Admin API authentication for the
M1 walking skeleton (FR-IDN-01, FR-IDN-03, FR-IDN-05, FR-IDN-06, FR-IDN-07, FR-AUD-01). The specification
leaves several points open:

- How a session end reaches `AuditSink` (IF-8) and `GrantRevoker` when either is unavailable at that moment.
  FR-AUD-01 requires an audit entry for every session end, and NFR-SEC-03 requires the grants of an ended
  session to stop working.
- What happens when the identity provider rejects a refresh or cannot be reached.
- Whether every refresh is audited, and how often a session's last activity is written.
- How the Admin API authenticates before WS1 has an admin login, and how the break-glass token of issue #31
  works.
- Which Admin API operations of the WS2 tags are part of M1.

## Decision

1. **Transactional outbox.** Every session change writes its audit events and revocations to the table
   `identity_outbox` in the same database transaction as the change. A dispatcher in `Service.Run` claims
   due rows in a short transaction (`FOR UPDATE SKIP LOCKED`, then a 1-minute lease on `next_at`), and
   delivers them outside any transaction: revocations to `GrantRevoker` first, then audit events to
   `AuditSink` in one batch, falling back to one event at a time when the batch is rejected (not when it
   times out), each call bounded by a 10-second timeout; after a timeout the rest of the round waits for
   the next one. Delivered rows are deleted; failed rows are retried with backoff from 1 second up to
   1 minute, and rows of a replica that dies are retried after the lease. Delivery is at least once;
   consumers already deduplicate by event ID and revocations are idempotent. Several control plane replicas
   can run the dispatcher at the same time. Delivery, the expiry sweep and claim refresh run as independent
   loops, so a slow identity provider never delays revocations or expiry.
2. **Admin audit events.** The WS2 Admin API handlers write their own `admin.*` events with before and after
   values (FR-AUD-02) through the same outbox, in the transaction of the change. Rotated secrets appear as
   `[redacted]`. The WS1 middleware must not write a second event for these operations; this is raised in the
   contract-change request on issue #31.
3. **Refresh failures.** A refresh that the token endpoint answers with 400, 401 or 403 (RFC 6749 section
   5.2, for example `invalid_grant`) is a rejection: the session ends with reason `refresh_failed`, is
   audited and its grants are revoked. Everything else is transient: transport errors, 429 and 5xx answers
   (with or without an OAuth error body), key set fetch failures during ID token verification, and
   failures to unseal the client secret or refresh token (key provider outage). A transient failure is
   retried after 1 minute, and the session ends only when the last successful refresh is older than twice
   the refresh interval. Group membership is taken from every login and refresh (a missing groups claim
   means no groups, FR-IDN-03); a change of groups revokes all grants of the user with reason
   `user_changed` so that the policy is evaluated again for every session of that user.
4. **Audit volume.** Every login, refresh, logout, expiry and termination is audited. Last activity is
   written at most every 5 seconds per session; the idle timeout is enforced with that granularity. A
   session lookup that changes nothing only reads.
5. **No `id_token_hint` at logout.** The ID token is never stored. The end-session URL carries `client_id`
   and `post_logout_redirect_uri`, which Keycloak 26 and Microsoft Entra ID accept.
6. **Secrets at rest.** Session tokens, API tokens, login state, browser binding and nonce are stored as
   SHA-256 hashes. The client secret, refresh tokens and the PKCE verifier are sealed with the platform
   envelope (NFR-SEC-04) using the additional data `zeroray/identity/<table>/<id>/<column>`.
7. **Admin API authentication in M1.** API tokens (`osat_` prefix) authenticate with their role. The
   break-glass bearer token comes from the environment only (`env-only`, at least 32 characters); it is
   compared by hash, every use is audited as `auth.login` with method `break_glass_token` under a constant
   principal ID (never derived from the token), and a use whose audit event cannot be queued is refused.
   Only failed bearer attempts count towards the per-IP limit, so automation with a valid token is not
   throttled. Admin sessions never resolve through the Edge API. Admin OIDC login, the break-glass account login, admin logout
   and admin role mappings answer 501 until M2. `Authenticator.AuthenticateBearer` returns
   `contracts.Principal` (issue #51), and the handlers read the caller with
   `contracts.PrincipalFromContext`, which WS1's middleware fills. CSRF token and session expiry stay
   internal to WS2 and arrive with admin sessions in M2.
8. **Sessions in the Admin API** list `applications` as empty in M1, because the application grants are held
   by the data plane and are not reported back yet.
9. **Microsoft Entra ID group overage** (FR-IDN-03, Microsoft Graph) is detected but not resolved until M2.
10. **Dependencies.** `github.com/coreos/go-oidc/v3` (Apache-2.0) for discovery and ID token verification and
    `golang.org/x/oauth2` (BSD-3-Clause) for the code and refresh exchanges.

## Consequences

- An unavailable audit store or data plane delays audit events and revocations but never loses them, and a
  logout never fails because of them. Operators see a growing outbox; WS10 can export its size as a metric.
- A short identity provider outage does not log users out; an outage longer than twice the refresh interval
  (30 minutes by default) does.
- The audit volume grows with one refresh event per active session every refresh interval.
- WS1 must call `Authenticator.AuthenticateBearer` from its Admin API middleware and must not duplicate the
  WS2 admin audit events. Revisit points 7 and 8 at M2.
