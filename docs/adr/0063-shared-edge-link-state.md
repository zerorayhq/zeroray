# ADR-0063: Shared edge link state for the data plane status

- **Status:** proposed
- **Date:** 2026-11-30
- **Workstream:** WS1 (control plane core), consumed by WS11 (Data planes area)
- **Issue:** #190 (follow-up of ADR-0049 and #128)

## Context

IF-1 reports for each data plane replica a `state` (`online` while at least one control plane replica holds
an edge link to it), its `edge_links` (control plane replica and `connected_since`) and `last_seen_at`.
WS11 builds these from `pki.Deps.DataPlaneStatus`, which ADR-0049 assigns to WS1, because WS1 holds the edge
links. Each control plane replica dials every data plane replica itself (section 5.13), so one replica only
knows its own links, and the Admin API request can land on any replica. Without a source every replica was
shown `offline` with `last_seen_at` null on play, while the dashboard showed it healthy.

The specification does not say how the replicas share link state. Options considered:

- (a) Each replica records its links in PostgreSQL every few seconds; readers combine the rows.
- (b) Fan out each Admin API request to every control plane replica. Rejected: the replicas have no
  replica-to-replica API, and a request would depend on every replica being reachable.
- (c) Derive the status from WS10's component registry. Rejected: it records what a data plane reports
  about itself (through any replica), not which control plane replicas hold links, so `edge_links` could
  not be filled, and it would tie the IF-1 state to the observability tables.

## Decision

1. **Table.** WS1 adds `edge_links` (migration 0025): one row per data plane replica and control plane
   replica, with `up`, `connected_since` and `updated_at`.
2. **Reports.** Every control plane replica writes its established links (`edgelink.Dialer.Links`: the data
   plane replica name from the peer certificate and the time the link was established) every 10 seconds in
   one statement. Several links to the same data plane replica (two addresses reaching one pod) are one row,
   connected since the earliest. Rows of links it no longer holds are set `up = false` and keep `updated_at`.
   When a replica stops, it marks all its rows down. `updated_at` is set from the database clock (`now()`),
   so clock skew between control plane replicas does not matter.
3. **Reading.** A link is held when its row is up and `updated_at` is at most 30 seconds old (three report
   intervals) by the database clock, so the links of a replica that died without marking them down disappear
   within 30 seconds. `last_seen_at` is the latest `updated_at` of any row of the data plane replica: the
   last time any control plane replica held a link to it.
4. **Retention.** Rows not updated for 30 days are pruned by the reports, except the newest row of each data
   plane replica, so `last_seen_at` stays known for as long as the replica is listed.

## Consequences

- The Data planes area shows the same state on every control plane replica, at most about 10 seconds behind
  link changes and 30 seconds behind a crashed control plane replica.
- Each replica writes one statement per 10 seconds; the table holds at most data plane replicas times
  control plane replicas rows; old rows are pruned except one per data plane replica.
- The Data planes area keeps listing a replaced data plane replica as `offline` with its `last_seen_at` for as
  long as WS11 lists it, while the dashboard forgets it after 15 minutes (WS10 !339). The two views answer
  different questions: the dashboard shows current health, the Data planes area shows the known replicas.
- Revocation does not depend on this table: links are still closed by WS1's link checks and the
  `DataPlaneLinkCloser` (ADR-0049).
