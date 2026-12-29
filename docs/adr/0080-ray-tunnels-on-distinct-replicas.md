# ADR-0080: Ray tunnels on distinct data plane replicas

- **Status:** proposed (owner review on the pull request)
- **Date:** 2026-12-10
- **Workstream:** WS5 (`internal/ray/tunnelclient/`)
- **Issue:** #281

## Context

Section 5.5 says the ray "opens two tunnels by default through the load balancer" and that "the data plane
balances new streams to the least-loaded healthy ray in the group". Section 5.4 says a replica relays a
stream to a peer replica only when it has no tunnel to the needed ray group (ADR-0039). Together this means
that a replica balances a group's streams only across the rays it holds a tunnel to itself. A replica that
holds a tunnel to ray B but none to ray A of the same group sends every new stream of that group to B.

Nothing made a ray's tunnels reach different replicas: each tunnel is a separate TCP connection that the
load balancer places on its own. With two replicas, both tunnels of a ray land on the same replica half of
the time. Issue #281 shows the effect: in the k3d feature tour `connectivity.ray-failover` (FR-CON-03) all
60 requests before the kill went to ray B, while an earlier run on the same code had 17 of 60 on ray A.
The same placement also defeats the purpose of two tunnels for availability (NFR-HA-01): a restart of the
one replica takes both tunnels down at once.

## Decision

1. **The ray prefers a replica no other tunnel of it holds.** HelloAck names the replica
   (`replica_id`). When a new tunnel names a replica that another open tunnel of the same ray holds, and
   that tunnel is neither draining nor being rotated, the ray sends Close with `CLOSE_CODE_SHUTDOWN`
   ("ray already holds a tunnel to this replica") and redials after a pause with jitter that starts at
   `BackoffMin` (500 ms by default) and doubles with each further rejection in a row, up to 5 seconds
   (or `BackoffMax` when lower), so that many rays redialing at once do not storm one replica. The
   counter of rejections runs from the slot's last established tunnel; ordinary connect failures use the
   normal backoff and neither reset nor extend it. The check and the registration of the new tunnel
   happen under one lock, so two slots that reach one replica at the same time keep exactly one tunnel
   there.
2. **Bounded attempts.** After 4 such redials in a row (`SpreadAttempts`) the tunnel is kept, so a
   deployment with one replica, or a load balancer that always picks the same replica, still gets all its
   tunnels, after 4 to 7.5 seconds of redials (pauses of up to 500 ms, 1 s, 2 s and 4 s). With two replicas
   and a random load balancer the chance that the second tunnel still shares a replica after 4 redials is
   1 in 16; the recheck below moves it within about 30 seconds. More attempts would delay a
   single-replica ray's second tunnel by half a minute on every start.
   A tunnel that replaces one the data plane drained (Drain from the data plane, as in a rollout) is
   kept wherever it lands; spreading it is left to the later recheck, so a rollout does not add redials
   against the replicas that are taking over.
3. **Later move, make-before-break.** While a tunnel shares its replica with a tunnel registered before it,
   the slot tries once every 30 seconds (`SpreadRecheck`, doubling up to 10 minutes after each attempt that
   lands on a replica already held) to open a tunnel to a replica no other tunnel holds. When that works,
   the old tunnel is retired like a rotated one: it gets Drain, takes no new streams, and closes with
   `CLOSE_CODE_SHUTDOWN` ("replaced by a tunnel to another replica") once its streams have ended.
4. **No contract change.** IF-3 already carries the replica in HelloAck and allows the ray to close a
   tunnel with Close at any time; the data plane treats such a tunnel like any other that ends, and a
   stream opened on it in the short window before the Close arrives fails over to the next ray
   (`OpenStream` retries transport failures on the next tunnel).

## Consequences

- With two replicas (the k3d and reference installations), every ray holds a tunnel to each replica after
  it has settled, so each replica balances the group's streams across all its rays.
- With more replicas than tunnels per ray, a replica can still hold tunnels to only some rays of a group
  and balance across those. Balancing across every ray of the group from every replica needs the data
  plane to choose among rays reached through peers too, which section 5.4 does not provide; that is left
  to a follow-up decision.
- Starting a ray costs up to 4 extra short-lived tunnel handshakes, and a single-replica deployment sees one
  extra handshake per recheck (at most every 10 minutes once settled). The data plane logs these tunnels as
  connected and closed.
- `SpreadAttempts` below zero turns the behaviour off (tests and diagnostics); the ray binary uses the
  defaults.
- The feature tour waits until both rays of `connectivity.ray-failover` hold tunnels to min(online data
  plane replicas, tunnels per ray) distinct replicas, which is every replica on k3d, before it measures the
  spread of requests.

## Amendment (2026-12-29, issue #290: more replicas than tunnels)

The follow-up decision named above is taken: the owner chose to document the rule for 1.0 instead of changing
the data plane. Operators give every ray at least as many tunnels as data plane replicas (`ray.tunnels`, in
Compose `ZERORAY_RAY_TUNNELS`, at most 8); with this decision's spreading, every replica then holds a tunnel to
every ray. Section 5.5 and FR-CON-03 of the specification state the condition, `docs/operations/rays.md`
explains it, and `values-ha.yaml` (three replicas) points to it. With fewer tunnels the group keeps working and
failing over, only the balance across the group can be uneven. Opening a tunnel to every replica
automatically, or balancing over rays reached through peers, stays open for a later release.
