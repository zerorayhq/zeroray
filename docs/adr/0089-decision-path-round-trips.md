# ADR-0089: Database round trips and commits of a policy decision

- **Status:** proposed
- **Date:** 2026-12-29
- **Workstream:** WS3 (policy engine), with WS1 (settings and application readers), WS2 (session touch),
  WS9 (audit group commit) and WS11 (signer key)
- **Issue:** #409 (three-node load test of #264)

## Context

NFR-PERF-03 requires a policy decision under 10 ms at the 95th percentile, webhook rules excluded. In the
three-node HA profile (CloudNativePG, `synchronous: any 1`, `dataDurability: required`) a round trip to
PostgreSQL costs about 0.5 ms and every commit about 3 ms more, because it waits for a synchronous replica.
After #410 and #411 a decision as the data plane makes it (GetSession with touch, then Authorize) still took
16 round trips and 2 commits, and 21 round trips and 3 commits when the session touch was due, which happens
for about one decision in five under the load of NFR-PERF-01 (touches are written at most every 5 seconds per
session). That is about 17 ms and 23 ms before any CPU time. The measurement is
`cmd/controlplane/decisionpath_test.go` (`TestDecisionPathRoundTrips`), which runs the real WS1, WS2, WS3, WS9
and WS11 code on PostgreSQL and counts round trips and commits with a pgx tracer.

The specification is silent on caching and on how the components share transactions. The decisions below keep
IF-2, IF-5 and IF-8 unchanged and keep every revocation and audit guarantee exact, with the staleness bounds
named in decisions 1 and 4.

## Decision

1. **Settings cache in the WS1 reader, for the session limits only.** `adminapi.Reader.GetCachedSettings`
   serves a copy of the settings for at most `SettingsCacheTTL` (2 seconds). An update through the same
   server's `UpdateSettings` invalidates it at once; an update made on another control plane replica is seen
   there at the latest 2 seconds later. Exactly one read uses it: WS2's `sessionLimits` (idle timeout and
   absolute lifetime), which runs on every session touch and login and is not a security control of its own
   (a limit lowered on another replica applies to sessions touched there up to 2 seconds later). Every other
   settings read goes through `contracts.SettingsReader.GetSettings`, which `adminapi.Reader` serves from the
   database each time: among them WS2's break-glass login switch (`breakGlassEnabled`, section 5.2), whose
   disablement must apply at once, WS2's portal origin and approver provider delete guard, WS3's approver
   identity provider (`approver_idp.go`, the self-approval control of ADR-0069) and access request timeout,
   and WS9's retention settings. The Admin API `GET /settings` always reads the database.
2. **Deferred session touch (WS2).** A due touch that changes neither the request context nor ends the
   session is queued in memory, answered at once with the extended idle expiry, and written by the
   identity service's `Run` loop within 1 second, all queued touches of the replica in one transaction. A
   written touch never moves `last_seen_at` back, never touches an ended session and caps the idle expiry at
   the absolute expiry. A touch is written synchronously as before when the stored idle expiry is less than
   30 seconds away (so no replica's expiry sweep can end a session whose extension is still queued), when the
   request context changed, when the session has expired, and when `Run` is not running. The local expiry
   sweep writes the queued touches first; when that write fails, the failure is logged and the sweep still
   runs, so a session whose extension is still queued can only end early, which fails safe. The write locks
   the sessions and then their users in ID order, so replicas writing overlapping touches at the same time
   cannot deadlock. A replica that stops abruptly loses at most one second of touches. A lost touch is
   repeated by the session's next request only when that request comes before the stored idle expiry;
   otherwise the session ends at the stored idle expiry, earlier than the lost touch would have allowed, and
   the user has to log in again. That fails safe: a lost touch never extends a session.
3. **Database clock read with the application (WS1, WS3).** `adminapi.Reader.GetApplicationAt` returns the
   application and `now()` of the same statement. `now()` is taken when the statement starts, before it reads
   the application, so it keeps the guarantee of ADR-0050 decision 5 (the recorded issue time of a grant is a
   database clock reading taken before the decision reads the application) without the separate `SELECT
   now()`. The PDP falls back to `Store.Clock` and `GetApplication` with any other reader.
4. **Signer key cache (WS11).** `pki.Service` keeps the published signer keys and the key store's signer of
   the active key for at most 10 seconds (`signerCacheTTL`), far below the 60 second propagation delay. A
   cached key whose `sign_from` passes takes over at once; a key whose window ends within a grant lifetime
   plus the cache TTL is never served from the cache; a rotation on the replica and a failed signature empty
   the cache. So a replica uses a key published by another replica at the latest 10 seconds after its
   `sign_from`, and every grant it signs verifies against the published key set (IF-5). This also removes
   the PKCS#11 object search of every signature, which ran under the key store's single mutex. `GrantKeys`
   still reads the database.
5. **Grant record in the audit transaction (WS3, WS9).** `audit.Store.AppendWith` stores records like
   `Append` and also runs statements the caller queued, before the records, in the same group transaction.
   The PDP queues the `access_grants` insert of an allow there (when the audit sink offers `AppendWith` and
   the store is `PGStore`), so a decision commits once, and a grant record never exists without the audit
   event of its decision (FR-AUD-01). The statements run only when every record of the call is valid; a
   failing statement fails only its own caller (the group is then written batch by batch, as for an event
   that cannot be chained), and nothing of that call is stored. Only a data or integrity error (SQLSTATE class
   22 or 23) counts as the caller's own; any other database error (a deadlock, a cancellation such as 57014,
   a read-only database such as 25006, a lost connection) fails the whole group at once, without retrying
   each caller in turn, and the batch-by-batch retry skips callers that stopped waiting meanwhile. As in
   the ADR-0020 amendment, only a caller that gives up while its group is already committing can still be
   recorded; its retry skips the duplicate. A decision whose audit transaction fails answers
   `UNAVAILABLE` and issues no grant, as an audit failure did before; earlier, a failed grant insert was
   answered with a denial (reason error) instead. The data plane (`internal/dataplane/edge/pep.go`,
   `controlPlaneUnreachable`) counts that `UNAVAILABLE` as an unreachable control plane, so an established
   session whose cached grant has the same request context keeps using it in degraded mode (NFR-HA-02) up to
   the degraded-mode limit, while a request without a grant fails closed. That is acceptable: a grant insert
   fails only when the database fails, the case degraded mode exists for; an audit failure already answered
   `UNAVAILABLE`; the grant served was issued by an earlier allow, and revocations still end it through the
   revocation stream. Grants that depend on a temporary grant keep their own
   transaction (ADR-0069 decision 7).

   The group transaction itself now takes two round trips instead of six: one pipeline opens it, takes the
   chain lock, runs the callers' statements and reads the stored IDs and the chain head; a second inserts the
   new events with `INSERT ... SELECT FROM unnest(...) WITH ORDINALITY ORDER BY ord`, so `seq` follows chain
   order, and commits (amendment of ADR-0020).
6. **Concurrent reads in Authorize (WS3).** Authorize reads the session, the application with the clock, and
   the policy assigned to the application (`PGStore` reads it by application ID) concurrently. The policy
   read this way is used only when its ID is the policy the application read names; otherwise the policy is
   read again by that ID, so a reassignment between the two reads cannot mix them.
7. **Session and groups in one statement (WS2).** Resolving a session for GetSession reads the session row
   and the user's groups in one statement.

The duplicate session resolution (the data plane calls GetSession, then Authorize resolves the session again)
stays: reusing a recent resolution would let a decision follow a session end on another replica within the
reuse window. The data plane already runs at most one decision per session and application at a time and
limits decisions per session and per user (`internal/dataplane/edge/pep.go`), so no backoff was added there.

## Consequences

- A decision takes 6 round trips, of which 4 are sequential, and one commit, with or without a due touch
  (`TestDecisionPathRoundTrips` checks at most 6 round trips and 1 commit). On the development VM with 0.5 ms
  per round trip and 3 ms per commit added, the modeled p95 fell from 18.8 ms (touch not due) and 24.8 ms
  (touch due) to about 9.3 ms and 9.8 ms. The margin under 10 ms is small and depends on the database's own
  statement time; the three-node load test must confirm it.
- Session limit changes made on one replica reach the others within 2 seconds, every other setting at once;
  a new signer key is used within 10 seconds of its `sign_from`; idle expiry extensions are stored within about one second.
- WS3's `PGStore` reads WS1's `applications` table (decision 6), and WS3 passes SQL to WS9's store (decision
  5). Both are internal to the control plane binary; a change of the `applications.policy_id` column or of
  the audit store's transaction handling must keep them working.
- Revisit when a decision must also be cheaper under the touch-near-expiry and context-change paths, which
  still commit synchronously, or when the reference machine of NFR-PERF-03 is measured.

## Amendment of 2026-12-30 (ADR-0093)

This ADR reads NFR-PERF-03 as the whole decision, including the synchronous commit of the grant and its audit
event. By owner decision of 2026-12-30 (#409, ADR-0093) NFR-PERF-03 now covers policy evaluation only (10 ms
at p95), and the whole decision this ADR budgets is NFR-PERF-04 (50 ms at p95 at the NFR-PERF-01 sizing). The
decisions above stand; the round-trip and commit budget of `TestDecisionPathRoundTrips` now serves NFR-PERF-04.
