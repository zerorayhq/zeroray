# ADR-0084: Data plane drain and the wait for a ray tunnel

- **Status:** accepted
- **Date:** 2026-12-11
- **Workstream:** WS5 (tunnel server), with WS4 (edge, data plane binary) and WS12 (chart)
- **Issue:** #259

## Context

NFR-OPS-01 asks for rolling upgrades, and the WS12 acceptance criterion asks for zero failed requests in a load
test during one. The rolling upgrade job of #259 saw every load lane get a `502` at the moment the last old data
plane pod stopped. At SIGTERM the data plane closed all its ray tunnels at once, while its listener was still
finishing requests and Kubernetes was still sending it traffic, and the other replicas could not yet relay to a
tunnel of the ray (rays before ADR-0080 do not spread their tunnels across replicas).

IF-3 already defines `Drain`: "Sent by the ray on SIGTERM, or by the data plane before it shuts down. After Drain
no new data streams are opened on the tunnel; existing streams continue until they end or the deadline passes."
A ray answers a data plane `Drain` by opening a replacement tunnel first (make-before-break, every released ray).
The data plane never sent it. The specification does not say how long a replica keeps serving after SIGTERM, or
what a replica does with a request while a ray moves its tunnel to it.

## Decision

1. **Drain on stop.** When the data plane stops, each ray tunnel gets `Drain` with a deadline of
   `DrainTimeout` (10 s, the edge's remote channel drain). The replica opens no new stream on it and closes it
   with `SHUTDOWN` once its own streams on it have ended, at most at the deadline. A tunnel whose control stream
   is blocked by a stalled ray is closed at once, without `Drain`.
2. **Serve on while leaving the load balancer.** `server.shutdown_delay` keeps a replica serving after SIGTERM,
   with readiness already false, before it starts to stop. The chart sets 5 s and raises
   `terminationGracePeriodSeconds` to 35 (delay, the 20 s shutdown grace, 10 s margin). This is done in the
   binary, not with a preStop `sleep`, because the chart supports Kubernetes 1.29, where that action is alpha,
   and the image has no shell.
3. **Wait briefly for an expected tunnel.** When neither the local tunnels nor a peer replica (ADR-0039) can
   take a stream because there is no tunnel or the ray is draining, the edge tries again (after 100 ms, doubling
   up to 800 ms, failed peers logged at debug level) for up to `TunnelWait` (5 s), but only when a tunnel is
   expected:
   - a tunnel of the group is open on this replica but still in its handshake, or
   - the group's last tunnel on this replica ended within the last minute, or
   - the tunnel map lists a tunnel of the group on some replica to a ray that is active in the configuration and
     reports ready, degraded or draining. A disabled or unhealthy ray stays connected but takes no stream, so it
     is not waited for.

   A group with no tunnel anywhere (an offline application), a group the configuration does not have, and
   every group on a stopping replica fail at once, as before. An overloaded ray is not waited for.

## Consequences

- A rolling update of the data plane hands rays over instead of cutting them off. Requests that arrive during
  the handover wait up to 5 s instead of failing. Remote sessions and WebSockets on a stopping replica still
  end with it, and the browser reconnects.
- A replica takes up to 5 s longer to stop, and the chart's termination grace is 5 s longer.
- When a ray goes offline, requests for its applications can wait up to 5 s for about a minute (until the
  tunnel map drops it and the "recent tunnel" window ends) before the error page. After that they fail at once.
  A disabled or unhealthy ray never causes a wait.
- From a release before this one, the old replicas stop the old way: during the upgrade from 0.1.0, requests
  in flight on the last old replica can still fail. The upgrade job (`deploy/ci/k3d-upgrade.sh`) measures this.
