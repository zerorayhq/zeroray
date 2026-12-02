# ADR-0039: Data plane peer relay

- **Status:** accepted
- **Date:** 2026-11-24
- **Workstream:** WS4
- **Issue:** #110

## Context

Section 5.4 says that a data plane replica without a tunnel to the needed ray group relays the stream
to a peer replica over mutual TLS on port 8444, using the cluster-wide tunnel map (ADR-0017). NFR-HA-01 and
the WS4 criterion "with two replicas and the tunnel on only one, requests arriving at the other succeed
through the peer relay" depend on it. The IF-3 README (open points) expects WS4 to reuse the IF-3 framing and
the `StreamOpen` header, but neither the specification nor a contract defines the peer protocol: the
ray group is not part of `StreamOpen`, and nothing says how peers authenticate each other, how a peer is
chosen, or how relay loops are avoided.

## Decision

1. **Listener.** Each replica serves a peer listener (`edge.peer_listen_addr`, port 8444 by convention, since
   ADR-0017 advertises the dialed edge link address with port 8444). TLS 1.3 only, ALPN
   `zeroray-peer/1`, required and checked.
2. **Authentication.** Both sides present the replica identity (`spiffe://zeroray/dataplane/<replica>`,
   issued by the join and renewal with server and client usages). Each side verifies the other's chain
   against the component CAs of the current trust bundle, requires the `dataplane` role and refuses revoked
   serials. Before the first configuration with a trust bundle and its revocation list, every peer is refused
   (default deny). The dialing side also requires the replica name the tunnel map names for the address it
   dialed.
3. **One TLS connection per relayed stream.** The dialing replica writes two IF-3 frames (4-byte length
   prefix, `tunnelframe`): a `google.protobuf.StringValue` with the ray group ID (at most 1 KiB), then
   the unchanged `StreamOpen` (at most `MaxStreamHeaderFrame`). The peer answers with one `StreamOpenResult`
   frame and, on accept, the connection carries the raw stream bytes in both directions. Headers must arrive
   within 10 seconds; the peer bounds its own stream open to 8 seconds, so it gives up before the dialer
   moves on to the next peer. No multiplexing: relayed streams are the exception (a replica without a
   tunnel), and a connection per stream keeps closing and revocation trivial.
4. **No loops.** A peer serves a relayed stream only from its own tunnels (the WS5 tunnel server), never by
   relaying again.
5. **When to relay.** The edge asks its own tunnel server first. Only when that fails without a ray
   answer (no tunnel to the group, or every ray unreachable) does it relay. A ray reject
   (policy, grant, allow-list, draining, overloaded) is final and returned as it is. Candidate peers are the
   replicas in the tunnel map, other than itself, with at least one tunnel to a ray of the group whose
   reported status is ready or degraded, ordered by the sum of open streams (least load, section 5.5), then
   by replica ID. The edge tries them in that order, with a 5-second dial and handshake timeout each, and returns the first
   ray answer.
   *Amended 2026-11-26 (#110, !129 review follow-up):* a `DRAINING` or `OVERLOADED` reject is not final:
   another replica's ray of the same group may take the stream, so the edge tries the candidate peers
   as above and returns the first other answer; when every peer fails or also answers draining or
   overloaded, the local answer is returned. This keeps a ray rollout on one replica from failing
   requests another replica could serve. All other rejects stay final. The peer listener caps concurrent
   peer connections (1024, so also relayed streams) and refuses beyond the cap at once, with a Warn at most
   every 10 seconds; an unauthenticated connection holds a slot for at most the 5-second handshake timeout;
   listeners back off on temporary `Accept` errors instead of stopping the process; failed peer handshakes
   are logged at Debug.
6. **Enforcement stays where it is.** The grant travels inside `StreamOpen` and the ray verifies it as
   for a direct stream. The relaying replica keeps the PEP role: its stream tracking, revocation and idle
   handling close the peer connection, and the peer closes the tunnel stream when the peer connection ends.
   The peer replica logs relayed streams with the request ID but makes no access decision.

## Consequences

- Any replica can serve any user request as long as one replica holds a tunnel to the group, so a load
  balancer needs no stickiness for tunnels (NFR-HA-01).
- A relayed stream costs one extra TLS hop inside the DMZ and one handshake per stream; if relaying turns out
  to be common, a multiplexed peer link can replace decision 3 without a contract change.
- Port 8444 must be reachable between replicas (chart network policy, WS12).
- The format is internal to WS4; if a contract is ever wanted, the frames above can move to `api/` unchanged.
