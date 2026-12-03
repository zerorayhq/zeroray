# ADR-0067: Active remote sessions from audit events

- **Status:** proposed
- **Date:** 2026-12-03
- **Workstream:** WS1 (control plane core), with WS10 (observability)
- **Issue:** #114 (follow-up of #43)

## Context

The dashboard (FR-ADM-04, IF-1 `Dashboard.sessions.active_remote` in `api/openapi/admin.yaml`) shows the
number of open remote sessions, and WS10's `observability.Options.Remote` is its source. Nothing set it, so
the dashboard always showed 0. The specification does not say where the count comes from.

The data plane does not report its IF-7 channels over IF-2. It does write IF-8 events for every channel:
`access.session_start` when the channel starts and `access.session_end` when it ends, both with the portal
session (`session_id`), the application (`target`) and a per-channel `details.channel_id`
(`internal/dataplane/remote/relay.go`, `api/schema/audit-event.json`). They reach WS9's audit store, which
the control plane already reads for the dashboard's recent denials.

Two options were considered:

1. **Derive the count from IF-8 events in the audit store.** No contract change, and the store is shared by
   all control plane replicas and fed by all data plane replicas. A data plane that crashes writes no
   `session_end`, so the count needs a bound.
2. **Report the count over IF-2 telemetry**, as a documented key in `ComponentState.details` or an additive
   field. Exact per replica, but it needs a `contract-change` issue and work in WS4.

The bound for option 1 comes from the grant rules. A remote channel closes when its access grant expires
(`api/spec/remote-channel.md` section 3.2, the relay's watch loop), it renews the grant before expiry, every
grant lives at most 300 seconds (`api/spec/access-grant.md` section 2), and WS3 writes the `access.allow`
event of every grant and renewal before the grant takes effect (FR-AUD-01, `internal/controlplane/policy`).
So a channel that is open now has an `access.allow` for its session and application from the last 300
seconds. Degraded grace (ADR-0042) does not extend a remote channel, because the relay closes at `exp`.

## Decision

1. **Option 1.** The control plane counts active remote sessions from IF-8 events in WS9's audit store
   (`cmd/controlplane/remotesessions.go`, plugged as `observability.Options.Remote`). It reads them through
   WS9's audit list handler, as the recent denials do, so the queries and their indexes stay WS9's and no
   migration is added: section 7.1 lets a workstream read another's tables only through Go interfaces.
2. **Open channel.** A channel is open when its `access.session_start` from component `dataplane` has no
   `access.session_end` with the same `details.channel_id`. Events without `channel_id` (optional in the
   schema) are counted per session and application as starts minus ends.
3. **Lifetime window.** Only starts from the last absolute session lifetime (IF-1
   `Settings.session.absolute_lifetime_seconds`, default 10 hours, section 5.2) plus the live window are
   read. A channel cannot outlive its portal session: when the session ends, renewals are denied and the
   channel closes with 4403.
4. **Live window: 6 minutes.** An open channel counts only while its session and application got an
   `access.allow` within the last 6 minutes: the 300-second maximum grant lifetime plus 60 seconds for the
   clock skew between control plane replicas (30 seconds, as in grant verification) and decision latency.
   The channels of a crashed data plane stop renewing and leave the count within 6 minutes, although their
   `session_end` never arrives.
5. **Cap per session and application.** A session and application counts at most as many open channels as
   it has `access.allow` events in the live window, because every live channel holds its own grant and every
   grant has its own event. This never undercounts, and it keeps leftovers of crashed channels on a session
   and application that still has a live channel to at most one per live channel (a renewing channel has one
   or two allows in the window), however often the data plane crashed.
6. **Cache, off the request path.** Each control plane replica keeps one count. A count younger than 30
   seconds (the Admin UI's dashboard poll interval) is served as is. An older one, up to 150 seconds, is
   served at once while a single background refresh runs, detached from the request that started it and
   bounded to 20 seconds. Only without a usable count does a request wait for the refresh in flight, until
   it ends or the request's own context does. A failed refresh fails every request waiting on it with the
   same error, the dashboard request fails as it does for a failing denial source, and no new refresh starts
   for 5 seconds, so a failing audit store is not rescanned once per caller.
7. **Cost.** Each refresh reads the starts and ends of the lifetime window in pages of 200 and one page of
   allows per open session and application (bounded by that portal session's events on the `session_id`
   index). WS9's migration 0030 adds the index `audit_events_class_action_time_idx` on
   (class, action, time, seq) (#127), so each page of starts or ends is a range scan over the events of that
   action inside the window only: the time window and the keyset cursor (`seq < cursor`) are both index
   conditions, and the at most window-sized result is sorted by `seq`. The index cannot also give the
   `seq` order, because the list filters on a range of `time`; the sort costs at most the matching rows.
   WS9's list handler plans every page with its actual values (pgx `QueryExecModeExec`): a cached
   statement would switch to a generic plan after five executions, and that plan walks the primary key
   backwards and filters, reading the whole table on the last page. Measured on 2 million audit events with
   about 70,000 events and 1,490 starts in a 10-hour window: before, a page combined the `time` index (all
   70,000 events of the window) with the (class, action, seq) index (all 40,000 starts ever), 24 ms per
   first page, and the generic plan filtered 1.9 million rows in 640 ms on the last page; after, the first
   page reads only the 1,490 starts of the window (8 ms cold) and the last page reads only the rows below
   the cursor (under 1 ms). A page of allows stays under 0.1 ms. Decision 6 keeps this off the request path
   and bounds how often it runs.

## Consequences

- `active_remote` reflects the channels of all data plane replicas without a contract change, with a delay of
  about one poll interval plus one refresh plus the data plane's audit delivery delay (up to 150 seconds
  while refreshes fail).
- After a data plane crash the count can be too high for up to 6 minutes. When the user reopens the same
  application in the same portal session, the leftover channel stays counted whenever the new channel has two
  allows in the window (most of the time), until the new channel ends or the portal session ends. A shorter
  cap window cannot fix this without undercounting, because a channel that retries a failing renewal goes up
  to 300 seconds between allows. The count never misses a live channel.
- If the absolute lifetime is lowered, channels of portal sessions created under the longer lifetime that are
  older than the new value drop out of the count early.
- Revisit when the data plane reports its channels over IF-2 (option 2), if the cost of a refresh shows up in
  WS10's dashboard latency, or if WS3 stops writing an `access.allow` for every renewal or WS4 starts keeping
  remote channels open past grant expiry: either change breaks decisions 4 and 5.
