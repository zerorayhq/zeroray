# ADR-0077: Access grants per client context in the data plane

- **Status:** accepted
- **Date:** 2026-12-05
- **Workstream:** WS4 (data plane edge and HTTP proxy)
- **Issue:** #197 (release blocker of v0.1.0, #155)

## Context

The strict `connectivity.ray-failover` tour feature on k3d sends one user's requests in concurrent bursts of six
and kills one of two rays of the group. More than half of the requests after the kill failed until sampling ended
20 seconds later, with `proxy request failed ... edge: grant revoked` on a data plane replica several times a
second, although nothing was revoked.

The PEP (`internal/dataplane/edge/pep.go`) kept one grant entry per session and application. A grant is bound to
the client context it was issued for (`ctx` claim, `api/spec/access-grant.md` section 2.1), so a request from
another client IP or user agent did what section 7.5 asks for, an immediate re-authorization, by tearing the entry
down: it closed all streams of the entry, marked it not ready while the decision ran, and spent one decision of
the per-session limiter (5 per second, burst 30, section 8.3).

On k3d the data plane Service uses `externalTrafficPolicy: Cluster`, so K3s ServiceLB replaces the client address
with an svclb pod or node address that differs between TCP connections (see `deploy/ci/k3d-install.sh`,
`keycloak_lb_sources`). One client with several keep-alive connections therefore alternates between client
contexts from request to request. Every change closed the streams of the other connections' requests, failed
their dials with `edge: grant revoked`, and once the limiter was empty the re-authorization itself failed with
`ResourceExhausted` on an entry that was not ready, which dropped the entry and answered 429. The state sustains
itself as long as the client sends more than five context changes a second. The ray kill only made it worse: the
requests that hung on the dead ray made the client open new connections, which brought more changes. The earlier,
sequential version of the feature used one connection and never changed context.

The same happens in production to a client whose connections leave through more than one address: a NAT pool, a
dual-stack client that switches between IPv4 and IPv6, a mobile client moving between networks while an old
connection is still open. The specification requires the re-authorization (section 7.5, section 8.4 "Stolen
session cookie replayed from another device") but does not say that the grant of the previous context must be
dropped.

## Decision

1. The PEP caches grants per session, application and client context (the context hash of
   `api/spec/access-grant.md` section 2.1). A request from a context the session holds no grant for still gets an
   immediate decision with that context, as section 7.5 requires; the grants, pooled connections and streams of the
   session's other contexts stay untouched. Alternating between contexts that are already authorized costs no
   decision.
2. A session keeps grants for at most four client contexts per application on one replica. A fifth drops the least
   recently used context with its streams. This bounds the memory a session can make a replica hold (each new
   context also needs a decision from the per-session limiter).
3. Everything that ended "the grant" of a session before applies to every context: revocations by session, user,
   application or grant, logout, a denied or failed renewal, and expiry. Each context renews with its own last
   request context, so `RenewGrant` re-evaluates the policy with that context.
4. When the decision limiter refuses a new context, the lockout audit event names the session of another context's
   grant, as it did before.

## Consequences

- One client's concurrent connections with different source addresses no longer tear down each other's streams, and
  a ray failure is visible to such a client only as long as the tunnel server needs to move new streams (FR-CON-03).
- A replayed cookie from another device is still evaluated with its own context and denied by a policy that does not
  allow it; the victim's grant and streams are no longer closed by the attacker's request. The attacker gains
  nothing, because the attacker's context has its own decision.
- A replica can hold up to four grants per session and application instead of one.
- `TestRayFailoverUnderConcurrentClientContexts_FR_CON_03` reproduces the tour's failure in process (two rays, one
  killed mid-traffic, three alternating client addresses); the per-context unit tests are in
  `ctxentries_internal_test.go`.
