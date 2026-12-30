# ADR-0091: Component registry and tunnel report writes only on change

- **Status:** proposed
- **Date:** 2026-12-30
- **Workstream:** WS10 (component registry), with WS1 (tunnel registry service)
- **Issue:** #409 (three-node load test of #264)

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
   therefore never has a `last_seen_at` older than about 10 s, well within `ReportStale` (30 s), so
   freshness, down detection and replacement matching (ADR-0030) see no difference. Rays already count as
   fresh by their tunnels, not by `last_seen_at`. `component_tunnels.updated_at` is not read; it now means
   the time of the last change.
3. **Skip unchanged tunnel reports (WS1).** A report stream stores its merged full report only when it differs
   from the last one it stored in more than the observation time and the tunnels' health times, or when the
   last store is 5 s old. The stored row then stays younger than `TunnelReportMaxAge - StreamEndGrace`
   (15 s), so the expiry at the end of the stream still leaves the full 30 s grace of section 6.2. Every
   report is still forwarded to the component registry. The store itself is one statement (upsert,
   `nextval` and `pg_notify` in one CTE) instead of three autocommits.

## Consequences

- A repeated report costs one read-only round trip in the registry and none in the tunnel registry service.
  At the sizing above the row writes fall from about 110,000 to about 650 a minute (each component's
  `last_seen_at` every 5 s) plus real changes. Tunnel reports whose open stream counts change are still
  stored, since the tunnel map carries them.
- The dashboard's `last_seen_at` of a component may lag by up to `ReportStale / 6` plus one report interval.
- The data plane still sends a report after every health message. Reporting only when a field the control
  plane stores changes would cut the remaining read load further; that is a data plane (WS4) change and is
  not part of this decision.
- No contract in `api/` or `internal/contracts/` changes.
