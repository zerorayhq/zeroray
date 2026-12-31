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

The k3d gate environment published 443 through k3d's load balancer to every node. With the k3d profile's
`externalTrafficPolicy: Cluster`, K3s replaces the client address with an address of the node a
connection enters. A browser's connections were spread over both nodes, so the data plane saw the
browser's address change from connection to connection. Each change re-authorized the session's grant
and closed its streams (section 7.5). Concurrent requests then failed and the session ran into its
decision limit. It also made `ip_range` and country conditions meaningless there.

Measured on the CI cluster (one server and one agent node; 16 host connections to a whoami pod on each
node; run 47484273213):

| Entry | Policy | Addresses seen by the pods |
| --- | --- | --- |
| load balancer to both nodes | Cluster | `10.42.0.0`, `10.42.0.1`, `10.42.1.0`, `10.42.1.1` (flannel.1 and cni0 of both nodes) |
| load balancer to both nodes | Local | `172.18.0.4` only (k3d's load balancer) |
| load balancer to the server node | Cluster | `10.42.1.0`, `10.42.1.1` (flannel.1 for the remote pod, cni0 for the local pod) |
| load balancer to the server node | Local | `172.18.0.4` only |

- **The real client address is not available on k3d.** k3d's load balancer is a TCP proxy without a
  PROXY header. The best any setting keeps is the load balancer's own address (`Local`).
- **PROXY protocol (#55) is no way around it.** It needs a header from a proxy the data plane trusts, and
  trusting node or pod ranges lets anything there choose its address (README of the chart).
- **Why the k3d profile keeps `Cluster`.** `Local` would give one address for the whole cluster, but it
  drops connections that enter a node without a ready data plane replica. The data plane kill and
  restart scenarios create exactly that state.
- **The change.** `deploy/ci/k3d-install.sh` publishes the host ports with the `server:0` node filter, so
  k3d's load balancer forwards them to the server node only. Each data plane replica now sees one address
  for all host clients: the server node's cni0 address for a replica on that node, its flannel.1 address
  for the other. Requests of one session that reach different replicas carry different addresses, so
  the control plane can report `context_changed` when a session's decisions move between replicas.
- **Other deployments are unchanged.** Production keeps the chart default `Local`, and the single-node
  profile uses this ADR's `X-Forwarded-For` path.
- **The grant model is unchanged.** A changed client context still forces re-authorization. The data
  plane now also honours `GetSessionResponse.context_changed` by dropping the session's other cached
  grants.
- **Keycloak allow-list on k3d.** Keycloak's NetworkPolicy (issue #102) also admits k3d's load balancer address. When Keycloak runs on the server node, the policy sees a host connection before the node port's masquerade, with the load balancer's address. Before this change, k3d's load balancer retried a refused connection on the other node, which hid this case (run 47488302533).

## Amendment (2026-12-29, #262: `Local` behind a load balancer)

The three-node job `existing-cluster` (PR #403) corrects the claim above that `Local` drops connections
on a node without a ready data plane replica. With K3s ServiceLB, such a node still accepts the
connection and forwards it to a replica on another node through a node address. In the replica-loss
drill, one session then reached a surviving replica from two client addresses, so every request was
re-authorized and concurrent ones failed with `edge: grant revoked`.

- **Production `Local`.** A load balancer in front of the nodes must check the data plane Service's
  `healthCheckNodePort` (`GET /healthz`, 200 only on a node with a ready local replica), not TCP 443
  (`docs/operations/install.md`, `values-ha.yaml`). The cloud run's HAProxy does
  (`deploy/ci/cloud/runner.sh`).
- **k3d.** k3d's load balancer has no such check, so `existing-cluster` publishes on the first server and
  uses `Cluster`, as every k3d install does (`deploy/ci/nightly/values-k3d-three-servers.yaml`). The
  replica-loss drill with `Local` and the health check runs only in the manual cloud run.
- **Closing a marked-down node's connections.** Connections opened between the loss and the check
  marking the node down (about 3 s with a 2 s interval) also keep a node address as client address until
  they close; the first cloud run's drill failed on them (#406). The load balancer therefore closes a
  node's connections when it marks it down (HAProxy `on-marked-down shutdown-sessions`, 1 s interval).
  This trades the graceful drain of a replica that stops while the node has no other ready replica (its
  node's connections close about 2 s after it starts terminating) for NFR-HA-01.

### Amendment 2026-12-31: closing connections and graceful stops measured (#408)

`deploy/ci/cloud/runner.sh rolling` ran the load of `TestUpgradeUnderLoad_NFR_OPS_01` (eight sessions, a
request every 250 ms each, no failure allowed) behind the cloud run's HAProxy with both settings, on main
plus #422, runs zr-2404-12310632 and zr-2404-12310724 on Ubuntu 24.04:

| Step | Closing (`shutdown-sessions`) | Draining |
| --- | --- | --- |
| Three rolling restarts of the data plane | 0 of 5,673 and 0 of 5,562 failed | 0 of 5,910 and 0 of 5,709 failed |
| A node cordoned, its only replica deleted with the normal grace period | 0 of 3,520 failed | 0 of 3,528 failed |
| Replica-loss drill (NFR-HA-01) | passed in `verify` | 0 of 1,416 and 0 of 1,430 failed after the failover window |

In the rolling restarts the load balancer marked no node down, because each node kept a ready replica. In
the graceful stop it marked the node down about 2 s after the replica started terminating, with four and
five sessions on it, and up again 46 s later. In the closing run, that stop also moved the CloudNativePG
primary off the cordoned node (a switchover). No request failed there either. Both settings passed every
step. The documented setting stays the closing one: it is what the drill of #406 needed, and the runs
found no cost for short requests.

The test's sensitivity is low. It sends short GETs, so a connection is mostly idle when it is closed, and
Go's HTTP client retries a GET on a reused connection that the server closed. Long-lived connections
(downloads, form posts, remote desktop WebSockets) were not covered. On a node that loses its only replica,
they are closed after about 2 s instead of at the end of the drain: requests in flight on them fail, and
remote sessions end early and are offered a reconnect. Since the runs, `stop-node-replica.sh` picks a
replica outside the database primary's node, which is meant to keep the step from moving the primary. That
has not yet been exercised in a cloud run.
