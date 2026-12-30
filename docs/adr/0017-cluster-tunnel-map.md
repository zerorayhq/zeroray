# ADR-0017: Cluster-wide tunnel map from stored replica reports

- **Status:** accepted
- **Date:** 2026-11-23
- **Workstream:** WS1
- **Issue:** #30

## Context

Every data plane replica must know which replica holds a tunnel to which ray, so it can relay streams
over the peer link (section 5.4). Each data plane replica reports its tunnels over
`TunnelRegistryService.ReportTunnels` to one control plane replica (any healthy link), but every control plane
replica distributes configuration over `WatchConfig`. The specification does not say how control plane replicas
share the reports, nor what the `TunnelMap.generation` counts.

## Decision

1. WS1 owns the table `dataplane_tunnel_reports`, with one row per data plane replica: the merged full report,
   the peer relay address, the receiving control plane replica and `updated_at`. The receiving replica merges
   incremental reports into the full state of the stream, so the first report on a stream must be full.
   Closed tunnels are dropped after being reported once. Every write takes `nextval('tunnel_map_generation')`
   and sends `NOTIFY zeroray_tunnels`.
   *Amendment (ADR-0091, #409):* a report stream skips reports that change nothing in the map, so only
   stored reports take `nextval`, and `nextval` and `NOTIFY` run in a statement after the upsert has
   committed, so a new generation is never visible before its data.
2. Every control plane replica listens on that channel, and also polls every 5 seconds. It rebuilds the map
   from all rows and pushes it as a `ReplaceTunnelMap` delta that keeps the configuration revision. The map
   generation is the sequence value, so every control plane replica distributes the same generation for the
   same content.
3. The peer relay address is the address of the dialed edge link, with port 8444.
4. When a report stream ends, the receiving replica backdates the row so it expires 30 seconds later
   (section 6.2). The singleton job `tunnel-report-cleanup` deletes rows older than 45 seconds every
   5 seconds, bumping the generation. A crashed control plane replica's reports therefore age out the same
   way. Data planes report at least every 10 seconds (section 5.5), so a live replica never ages out.
5. The Admin API derives the ray state (online, draining, offline) and the tunnels per ray from
   the same map.

## Consequences

- Any control plane replica can serve any data plane, and the map converges within the notification latency
  (well under a second), or the 5-second poll if a notification is lost.
- A data plane replica that loses all links disappears from the map 30 to 45 seconds after its last report.
- One row per data plane replica keeps writes proportional to report frequency. If report volume grows beyond
  that, revisit with per-tunnel rows.
