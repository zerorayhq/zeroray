# ADR-0022: Data plane handoff, application cookies and CSRF without shared state

- **Status:** accepted
- **Date:** 2026-11-23
- **Workstream:** WS4
- **Issue:** #33

## Context

Flow A (section 6) hands a portal session over to an application hostname: the portal host issues a
one-time ticket (IF-6, valid 60 seconds), the application host redeems it at `/.zeroray/auth` and sets
its own host-only cookie. The data plane runs several replicas behind a load balancer without a shared store
(section 5.4), and IF-2 has no call that issues or redeems a ticket, nor a key that all replicas share.
IF-6 requires a CSRF header on state-changing Portal API calls but does not say how it is derived. The
specification also does not say how the portal single-page application (WS8) is mounted, which WS8 proposes
in ADR-0011 on its branch.

## Decision

1. **Sealing key.** Every replica derives the same key from material it already shares: the private key of
   the server certificate that serves the portal host. That is the certificate from the configuration snapshot
   (IF-2 `ServerCertificate`) or, when the snapshot has none for the portal host, the static certificate
   (`server.tls`, the Kubernetes secret source of FR-CRT-01). When several snapshot certificates cover the
   portal host, every replica picks the same one: the route's certificate, else an exact name before a
   wildcard, then the latest expiry, then the lowest ID. The key is HKDF-SHA256 over the PKCS#8 DER encoding
   of that private key (as produced by Go's `x509.MarshalPKCS8PrivateKey`), with info
   `zeroray/edge-seal/v1`, giving an AES-256-GCM key. The self-signed fallback is generated per replica,
   so it supports a single replica only (development). Sealed values are
   `base64url(key id (4 bytes) ‖ nonce (12 bytes) ‖ ciphertext)`, with the purpose bound as additional data,
   so a ticket cannot be replayed as a cookie or the other way round. When the portal certificate is renewed
   with a new key, the previous key stays accepted until the next change, so tickets and cookies in flight
   survive one rotation.
2. **Handoff ticket.** The ticket seals the portal session token, the application ID and the expiry
   (60 seconds). One-time use is enforced per replica with an in-memory cache of redeemed tickets until their
   expiry. A ticket redeemed on two replicas within 60 seconds is accepted twice; each use still needs a valid
   portal session and an allow decision. A cluster-wide check would need a shared store, which the
   specification excludes. The ticket is not bound to the browser: the launch response hands its URL to the
   session owner, who could pass it to someone else, whose browser would then use the application as the
   owner (login CSRF). This is accepted for M1; binding the ticket to a browser-held value is a follow-up.
   *Amended by ADR-0043:* the ticket also seals the handoff binding of the launching browser, and
   `/.zeroray/auth` consumes it on every attempt, matching or not.
3. **Application cookie.** `__Host-zeroray-app` seals the portal session token and the application ID.
   It never reaches the target (section 8.3). Every request is still checked against `GetSession` and the
   access grant, so revoking the portal session ends every application cookie derived from it.
4. **CSRF token.** `X-Zeroray-CSRF` must equal `base64url(SHA-256("zeroray/csrf/v1" ‖ 0x00 ‖ token))`,
   where `token` is the portal session cookie value. The portal reads it from `GetMe` (`csrf_token`).
   Any replica can check it without state, and a cross-site page can neither read the cookie nor compute
   the header.
5. **Portal mounting** follows WS8 ADR-0011: `edge.Options.Portal` takes `web/portal.Handler()`. On the
   portal host it serves every path except `/api/portal/v1/` and `/remote/`. On application hosts the data
   plane keeps `/.zeroray/auth` and `/.zeroray/logout` and passes `/.zeroray/denied`,
   `/.zeroray/error` and other paths under the prefix to it. Until the portal build is wired in, the
   data plane renders its own English and German denied and error pages and a placeholder portal page. An
   identity provider callback failure redirects to `/error?code=<code>&request_id=<id>` on the portal host.

## Consequences

- No new state store and no contract change for M1. The handoff works across replicas and survives a
  replica restart.
- The sealing key is as sensitive as the portal certificate key and is rotated with it. Every configured
  replica must serve the same portal certificate, which IF-2 already guarantees. Anyone who holds the portal
  certificate key, for example an organization wildcard key that is also used outside ZeroRay, can read
  and forge application cookies and tickets; such keys should not be reused for the portal host.
- Revisit after M1: a dedicated handoff key in `EdgeSettings` (contract change through the coordinator)
  would decouple sealing from certificate rotation.

## Update (2026-12-04, #178)

Application hosts also serve `GET /.zeroray/portal` in the data plane itself: a 302 to the portal launcher that
sets and clears no cookie (IF-6 `appHostPortal`). The denied and error pages link "Back to applications"
there instead of `/.zeroray/logout`.
