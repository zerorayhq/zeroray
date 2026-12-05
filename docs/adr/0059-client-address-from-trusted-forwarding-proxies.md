# ADR-0059: Client address from trusted X-Forwarded-For proxies

- **Status:** accepted (owner go-ahead for #173, 2026-11-28)
- **Date:** 2026-11-28
- **Workstream:** WS4 (data plane edge), with WS12 (chart value)
- **Issue:** #173 (follow-up of the single-node deployment, MR !322, ADR-0058)

## Context

Section 8.3 and FR-POL-02 need the real client address for per-IP rate limits, IP range and country
conditions, and the grant `ctx` claim (IP change forces re-authorization). Behind a TCP load balancer the
data plane reads the address from a PROXY protocol header (#55). The single-node deployment (ADR-0058) puts a
Traefik front before the data plane that terminates TLS with Let's Encrypt certificates and opens a new TLS
connection to the data plane. Traefik cannot send a PROXY header before that backend TLS, so the data plane
saw only the front's pod address: every client shared one rate limit bucket and IP conditions were useless.

Options considered:

- (a) Trust `X-Forwarded-For` from configured proxy addresses, fail closed otherwise.
- (b) TLS passthrough for all hosts plus PROXY v2, with the data plane holding the public certificates.
  Rejected for now: it moves Let's Encrypt into the data plane for the single-node profile and changes
  the front design of ADR-0058.

## Decision

1. **Local setting.** The data plane configuration gets `server.forwarded.trusted_cidrs` (CIDR prefixes or
   single addresses). Empty, the default, ignores `X-Forwarded-For` from everyone. Prefixes that cover every
   address are refused at startup. This is local YAML, not an IF-2 change.
2. **Scope.** Only portal and application requests use it. The tunnel host (ray TCP passthrough) and
   the edge and peer listeners never read the header.
3. **Client address.** For a request whose peer is in the prefixes, the client address is the rightmost
   `X-Forwarded-For` hop that is not itself in the prefixes. It replaces the peer address for the request,
   so rate limits, the IF-2 request context (and with it the grant `ctx` claim) and the `X-Forwarded-For`
   sent to targets all use it.
4. **Fail closed.** A trusted peer that sends no usable address (no header, only trusted hops, a hop that is
   not an IP address, an IPv6 zone) gets 400 and no authorization call. The header from any other peer is
   ignored (and stripped before proxying, !292).
5. **SNI must equal Host.** The front passes the tunnel host through untouched, so a client can reach the
   data plane from the front's address with its own TLS and its own `X-Forwarded-For`. The front sets the
   backend TLS server name to the routed host, so a trusted request is accepted only when the TLS server
   name equals the `Host` header; otherwise it gets 421.
6. **Combinable with PROXY protocol.** When both are set, the address from the PROXY header is the peer that
   is checked against `server.forwarded.trusted_cidrs`.

## Consequences

- The front must overwrite client-supplied forwarding headers: Traefik `forwardedHeaders.trustedIPs` stays
  empty on its entry points.
- WS12 sets the value only in the single-node profile. The prefix must be narrower than the K3s pod CIDR (the
  front's pods only), or a NetworkPolicy must ensure that only the front reaches the data plane's public
  port; otherwise any pod in the prefix could choose its client address.
- Enrollment and other requests on the passthrough route (the tunnel host) still see the front's address,
  so they share one rate limit bucket. Follow-up if needed: PROXY v2 from the front on the passthrough route.
- Requests from a trusted proxy with an SNI that differs from `Host` (HTTP/2 connection coalescing across
  hosts through the front) are refused; the front opens one backend connection per routed host, so this
  does not occur in the supported setup.

## Amendment (2026-12-05, #197: the client address on k3d)

The k3d gate environment published 443 through k3d's load balancer, which spreads connections over all
nodes. K3s ServiceLB replaces the client address with the address of its pod on the node a connection
enters (in both traffic policies), so the data plane saw one browser change its address from connection to
connection. Each change re-authorized the session's grant and closed its streams (section 7.5), which made
concurrent requests fail and ran the session into its decision limit; it also made `ip_range` and country
conditions meaningless there.

- No k3d topology preserves the real client address: k3d's load balancer is a TCP proxy without a PROXY
  header, and ServiceLB rewrites the source. PROXY protocol (#55) would need a header from a proxy the data
  plane trusts, and trusting node or pod ranges lets anything there choose its address (README of the chart).
- `deploy/ci/k3d-install.sh` therefore publishes the host ports on the server node instead of the load
  balancer. All host clients enter on one node and the data plane sees one stable address for them. The k3d
  profile keeps `externalTrafficPolicy: Cluster`, because the server node need not run a data plane replica.
- Production keeps the chart default `Local`, and the single-node profile uses this ADR's
  `X-Forwarded-For` path; both are unchanged.
- The grant model is unchanged: a changed client context still forces re-authorization, and the data plane
  now also honours `GetSessionResponse.context_changed` by dropping the session's other cached grants.
