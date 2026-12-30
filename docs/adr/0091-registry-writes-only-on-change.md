# ADR-0091: Component registry and tunnel report writes only on change

- **Status:** accepted
- **Date:** 2026-12-30
- **Workstream:** WS10 (component registry), with WS1 (tunnel registry service)
- **Issue:** #409 (three-node load test of #264)
- **Amends:** ADR-0017 decision 1 (every write takes `nextval`)

## Context

The third three-node run of #409 sampled `pg_stat_activity` every second. Component registry writes dominated
the samples, not policy decisions: `INSERT INTO component_tunnels` in about 280 samples and
`INSERT INTO components` in about 85, mostly in open transactions and holding every transactionid wait. WAL
reached 10.6 M records for about 13,000 decisions. Decision commits wait for a synchronous replica, so this
write load sits on the same commit path.

A data plane replica sends a full tunnel report when a stream opens, at least every 10 s, and after every ray
health message (100 ms coalescing). A ray sends health every 10 s on each tunnel. At the NFR-PERF-01 sizing
(50 rays, 3 replicas, 3 tunnels per ray) each replica holds about 50 tunnels and receives about 5 health
messages a second, so the three replicas send about 12 reports a second. Each report ran, per replica:

- in the component registry, one transaction of about 104 statements and 103 round trips: the replica's
  `components` upsert, a `DELETE` of all its tunnel rows, one `INSERT` per tunnel and one `components` upsert
  per ray; about 150 row writes, almost all rewriting unchanged rows with a new `last_seen_at` or
  `updated_at`;
- in the tunnel registry service, three autocommit statements (report upsert, `nextval`, `pg_notify`), each
  committing and waiting for the synchronous replica, and a map rebuild on every control plane replica.

That is about 75,000 statements and 110,000 row writes a minute, nearly all repeating the previous report:
a health message changes only the health time and the open stream count, which neither table stores.

## Decision

1. **Write only what changed (WS10).** `ReportTunnels` sends three statements in one `pgx.Batch`, so one round
   trip and one implicit transaction: one `components` upsert for the replica and all rays, one `DELETE` of
   the tunnels that are no longer listed or are reported closed, and one `component_tunnels` upsert from
   `unnest` arrays. Each upsert first joins the stored rows without a lock and passes on only the rows that
   are new or differ in a stored field, so an unchanged report neither locks nor writes a row and gets no
   transaction ID. `ReportComponentState` and the control plane's own row use the same statement. Rows keep
   one global order (kind, external key; tunnel ID), so the deadlock fix of #289 holds.
2. **`last_seen_at` granularity (WS10).** An otherwise unchanged component's `last_seen_at` is rewritten
   only when it is older than `ReportStale / 6` (5 s by default). A replica that reports at least every 10 s
   therefore never has a `last_seen_at` older than about 15 s, well within `ReportStale` (30 s), so
   freshness, down detection and replacement matching (ADR-0030) see no difference. The control plane's own
   row is written every `PublishInterval`, so `PublishInterval` must stay below five sixths of `ReportStale`;
   the observability service refuses other thresholds at start. Rays already count as fresh by their
   tunnels, not by `last_seen_at`. `component_tunnels.updated_at` is not read; it now means the time of the
   last change.

   The pre-read that decides whether a row changed takes no lock and runs under READ COMMITTED. Two
   concurrent reports for the same component can therefore both see the old row: one writes its change, the
   other sees no difference to the old row and skips, although its own value is the newer one (a lost
   update). The stored row then holds the older report's status, version or revision until the next write of
   that row, at the latest the next `last_seen_at` refresh, which writes every reported field. The error
   heals itself within `ReportStale / 6` plus one report interval. Locking the rows to rule it out would
   bring back the lock and write load this decision removes. Concurrent reports for one component are rare:
   a data plane replica reports over one stream, and a ray's state arrives from the replicas it has tunnels
   to.
3. **Skip unchanged tunnel reports (WS1).** A report stream stores its merged full report only when it differs
   from the last one it stored in more than the observation time and the tunnels' health times, or when the
   last store is at least the refresh old. The refresh is `TunnelReportMaxAge - StreamEndGrace` minus the
   longest report interval (10 s, section 5.5) minus a one-second margin, so 4 s. The stored row is then at
   most 14 s old when the stream ends, younger than `TunnelReportMaxAge - StreamEndGrace` (15 s), so the
   expiry at the end of the stream still leaves the full 30 s grace of section 6.2. The refresh is timed from
   before the store, so the row's `updated_at` is never older than the stream assumes. Every report is still
   forwarded to the component registry.
4. **Generation after commit (WS1), amending ADR-0017 decision 1.** ADR-0017 had every write of a report take
   `nextval('tunnel_map_generation')`; with this decision a report that is skipped takes none, since it
   changes nothing in the map. A stored report is written with two autocommit statements instead of three:
   the upsert, then `SELECT nextval(...), pg_notify(...)`. `nextval` is not transactional, so it must not
   run in the transaction of the upsert: other replicas would see the new generation before the report it
   stands for is committed and could build two maps under one generation (ADR-0017 decision 2, IF-4
   `TunnelMap.generation`). After the upsert commits, a new generation is visible only with its data. A
   replica that rebuilds between the two statements may still distribute the new data under the previous
   generation, as before this decision; the next generation follows within one round trip and the
   notification triggers the rebuild.

## Consequences

- A repeated report costs one read-only round trip in the registry and none in the tunnel registry service; a
  stored report costs two commits instead of three.
  At the sizing above the row writes fall from about 110,000 to about 650 a minute (each component's
  `last_seen_at` every 5 s) plus real changes. Tunnel reports whose open stream counts change are still
  stored, since the tunnel map carries them.
- The dashboard's `last_seen_at` of a component may lag by up to `ReportStale / 6` plus one report interval,
  and after concurrent reports a stored field may lag the same way (decision 2).
- The data plane still sends a report after every health message. Reporting only when a field the control
  plane stores changes would cut the remaining read load further; that is a data plane (WS4) change and is
  not part of this decision.
- No contract in `api/` or `internal/contracts/` changes.

## Amendment of 2026-12-30: open stream counts wait for the refresh

The fourth three-node load run (#409, 500 sessions) showed that the tunnel report skip hardly worked under load:
the open stream count of some tunnel changes with nearly every request, so about 10 reports a second were still
stored, each rewriting the whole report (mostly its TOAST rows). They made up about 56% of the WAL records in the
measured phase.

The tunnel registry service now treats a report whose only change is an open stream count like an unchanged
one: it is stored with the next refresh (`DefaultTunnelReportRefresh`, 4 s), and that store carries the current
counts. A change of a tunnel's state, status, membership, ray, group or connection time is still stored at
once.

The counts in the tunnel map are a load hint: peer relay orders the other replicas by them (ADR-0039 decision
5), and the Admin API shows them for a ray. Each replica balances its own new streams over its own tunnels with
the counts from the rays' health messages (section 5.5), which this amendment does not touch. A stored count can
now be up to the refresh plus one report interval (14 s) old; for a hint that orders relay candidates this is
acceptable, and the first candidate still has to answer the relay. The rays themselves report their counts every
10 s (section 5.5), so the hint was never fresher than that. No contract changes.
