# ADR-0020: Audit store storage, chain serialization and append semantics

- **Status:** accepted
- **Date:** 2026-11-23
- **Workstream:** WS9
- **Issue:** #36

## Context

Phase 1 needs a minimal audit store for FR-AUD-01 (issue #36). Section 5.10, section 7.1 and
`api/spec/audit-cef-mapping.md` fix the event model, the hash chain over RFC 8785 canonical JSON and the
runtime role's privileges (ADR-0006 item 9). They do not say how the store keeps the exact hashed bytes,
how several control plane replicas agree on one chain order, what `AuditSink.Append` does with an invalid
record in a batch, or how migrations grant privileges in databases without the runtime role. Chain
verification is listed for phase 2, but `contracts.AuditEventsHandlers` already includes
`VerifyAuditChain`.

## Decision

1. **Storage.** `audit_events` stores the canonical JSON of every event, including `prev_hash` and `hash`,
   as `text` in the column `event`. It is not `jsonb`, because `jsonb` does not keep the exact bytes. The
   other columns (`id`, `time`, `class`, `action`, `outcome`, actor, target, `session_id`, `request_id`,
   `component`, `prev_hash`, `hash`) are copies for filtering and linking. `seq` (identity) is the chain
   order.
2. **Hashes from the start.** The store computes `prev_hash` and `hash` when it appends, already in phase 1.
   Phase 2 then adds checkpoints and pruning without rewriting rows.
3. **One chain order.** An append takes the transaction-level advisory lock `pg_advisory_xact_lock`
   (key `0x6f70616c61756474`, "opalaudt"). Under that lock it reads the chain head, skips IDs that are
   already stored, links the batch in batch order and inserts it with `COPY`. The lock needs no table
   privilege, so the runtime role keeps exactly `INSERT` and `SELECT`. A rolled-back append leaves a gap in
   `seq` but not in the chain, because the chain links by `prev_hash` and not by `seq`.
4. **Append semantics.** Every record is validated against IF-8. The record must not contain `prev_hash`
   or `hash`, its `event_id` must equal the JSON `id`, duplicate member names are refused, and numbers
   must be integers within ±(2^53 − 1). Input that conforms to the schema but cannot be stored unchanged is
   also invalid:
   - invalid UTF-8 and lone surrogate escapes, which RFC 8785 refuses;
   - U+0000 anywhere, which PostgreSQL `text` cannot hold;
   - a `time` that Go cannot represent, such as a leap second;
   - an event larger than 1 MiB or nested deeper than 32 levels.

   Every conversion the insert makes is checked before the insert, so no single event can fail a whole
   batch. Invalid records are counted in
   `zeroray_controlplane_audit_events_total{outcome="failure"}` and logged with their ID and the JSON
   Pointers of the violations, never the values. They are reported in a `*audit.RejectedError` after the
   valid records of the same batch are committed. Callers must not retry because of a `RejectedError`. Any
   other error means that nothing from the batch was stored, so the caller retries. Duplicate IDs are
   skipped and the first stored version wins.
5. **Defense in depth.** On top of the missing privileges, a trigger refuses `UPDATE`, `DELETE` and
   `TRUNCATE` for every role, including the owning migration role. Retention pruning in phase 2 replaces
   the `DELETE` part with a rule bounded by checkpoints, in a new migration.
6. **Conditional grant.** Migration 0002 grants `INSERT, SELECT` to `zeroray_app` only when that role
   exists. Deployment (WS12) and `make dev` create the role before migrations run. Unit tests that run all
   migrations as one superuser (`cmd/controlplane`, `internal/platform/migrate`) have no such role. Without
   the grant the runtime role has no access at all, so the check fails safe.
7. **Responses are returned as stored.** `GET /audit-events` and `GET /audit-events/{id}` write the stored
   canonical JSON directly. Re-encoding through `adminapi.AuditEvent` would rewrite `time` (Go drops
   trailing zero milliseconds), and a client could no longer recompute the hash. Cursors are base64url of
   `{"before":<seq>}`. Pages are ordered newest first by `seq`.
8. **Verification in phase 1.** `VerifyAuditChain` recomputes every hash and checks every link over the
   contiguous `seq` range that covers the time bounds. It starts from the stored predecessor of that range,
   or from `ZeroHash`. It reports the first broken event as `hash_mismatch` (changed content, hash column
   or stored text that is not canonical) or as `prev_hash_mismatch` (a missing or reordered predecessor).
   `checkpoint` is always `null` until phase 2 adds checkpoints. Removing the newest events cannot be
   detected yet, because no later event refers to their hashes. The WS9 criterion "deleting any stored
   event makes verification fail" is met only once phase 2 exports signed checkpoints and the chain head to
   the SIEM.

## Consequences

- WS1 hosts the store. `audit.New(pool, audit.Options{Logger, Metrics})` returns one value that implements
  both `contracts.AuditSink` and `contracts.AuditEventsHandlers`. WS1's `TelemetryService` should treat a
  `RejectedError` as acknowledged.
- Producers (WS2, WS3 and later others) build events with `audit.Event` and `Event.Record()`. Record
  validates the event against IF-8, so a malformed event already fails the producer's own tests. A test
  fails when the Go type and the schema disagree on a member.
- **Same transaction as the change (FR-AUD-02).** Section 9 asks WS1 to write an admin change's audit
  event in the same transaction as the change. `contracts.AuditSink.Append` has no transaction parameter,
  and the store opens its own transaction. Joining WS1's transactions would also hold the chain lock for the
  whole change and serialize all admin writes. FR-AUD-02 is a V1 requirement, so this does not block M1.
  Before admin auditing starts in phase 2, the coordinator decides on a `contract-change`. Options are an
  `Append` variant that takes a `pgx.Tx`, or an outbox table written in the change's transaction and
  chained by the store afterwards. The outbox avoids holding the lock.
- The advisory lock serializes all appends. The 1,000 events per second criterion of phase 2 relies on
  batching through `COPY`. Revisit this decision if the load test shows lock contention.
- A database restored without the runtime role keeps the runtime role locked out of the audit table until
  the role exists and the grant runs again. That requires a new migration or a manual `GRANT`.

## Amendment of 2026-12-29: group commit of `Append` (#409)

The load test of the three-node installation (#264) showed the lock contention that the consequences above
warned about. Every policy decision appends one event. With one transaction per `Append`, concurrent
decisions each held a pool connection while they queued for the chain lock, and each paid a full commit,
which waits for a synchronous replica in the HA profile.

1. **One writer per store.** `Append` (not `AppendTx`) validates its records as before, then queues the
   valid batch. A single writer goroutine per `Store`, started when the queue gets work and stopped when it
   is empty, takes everything queued (at most 1,000 events, never splitting a caller's batch) and stores
   it in one transaction under the chain lock. That gives one lock hold, one commit and one pool connection
   per group. Chain order is queue order. An ID that two queued callers deliver is stored once.
2. **Durability is unchanged.** `Append` returns only after its group commits. A database error reaches
   every caller of the group, and nothing of the group is stored. If one event cannot be chained (or the
   writer panics), each batch of the group is written alone, so the failure reaches only its own caller.
3. **A caller that stops waiting is not written.** A caller whose context ends returns its context error at
   once. When the writer takes the caller's batch from the queue and finds that context ended, it drops the
   batch, because the caller has already reported failure: a decision issued no grant, and its "allow" must
   not appear later (FR-AUD-01). Only a batch abandoned while its group is already committing can still be
   stored. Its caller's retry then skips the duplicate. This is the same window as a commit interrupted by
   a cancelled context before.
4. **Bounded queue.** The writer gives each group its own 30 second timeout, independent of the callers. At
   most 20,000 events wait (a single larger batch is still accepted into an empty queue). Beyond that, `Append` fails at once with `audit.ErrBusy`, which, like every
   error but a `RejectedError`, means nothing was stored. A database outage therefore cannot build a
   backlog that delays every decision after recovery.

Decision 4's rule "any other error means that nothing from the batch was stored" now has the exception in
item 3. `AppendTx`, checkpoints and pruning are unchanged and still take the chain lock in their own
transaction.

## Amendment of 2026-12-29: two round trips per group and caller statements (#409, ADR-0089)

1. **Two round trips.** A group transaction is one pipeline (`BEGIN`, the chain lock, the callers'
   statements, the stored IDs, the chain head) and a second one that inserts the new events and commits. The
   events are inserted with `INSERT ... SELECT FROM unnest(...) WITH ORDINALITY ORDER BY ord`, so `seq`
   follows chain order as with `COPY` before. `AppendTx` is unchanged.
2. **`AppendWith`.** A caller may queue statements that run in the group transaction before its events, so
   a change and its audit event commit together with one commit (the policy engine records issued grants
   this way, ADR-0089 decision 5). The statements run only when every record of the call is valid. A
   statement that fails with a data or integrity error (SQLSTATE class 22 or 23) is handled like an event
   that cannot be chained: each batch of the group is written alone, so the failure reaches only its own
   caller, and nothing of that call is stored. Any other database error fails the whole group without that
   retry. A caller that stopped waiting is not written, statements included, neither in the group nor in
   the batch-by-batch retry (item 3 of the previous amendment).
