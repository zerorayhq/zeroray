# ADR-0040: Audit retention pruning bounded by signed checkpoints

- **Status:** proposed
- **Date:** 2026-11-24
- **Workstream:** WS9
- **Issue:** #113

## Context

Section 5.10 makes the audit retention configurable (default 400 days; settings `audit.retention_days`, 30 to
3650) and requires that pruning keeps the chain verifiable through a signed checkpoint.
`api/spec/audit-cef-mapping.md` section 2 says pruning deletes only events up to and including a checkpoint's
`through_event_id`, and verification then starts from the first remaining event, whose `prev_hash` must
equal the checkpoint's `through_hash`. ADR-0033 implemented that verification. Open questions: how events get
deleted when the runtime role has no `DELETE` (a WS9 acceptance criterion) and a trigger refuses deletes for
every role; which clock decides an event's age; how large one deletion is; what happens when the chain is
already broken; and how pruning is recorded.

## Decision

1. **One deletion path.** Migration 0018 adds `audit_prune(checkpoint uuid)`, a `SECURITY DEFINER` function
   owned by the migration role; the runtime role gets `EXECUTE` on it and still no `DELETE`. The function
   deletes the events with `seq` up to the checkpoint's `through_seq` and the `audit_checkpoints` rows among
   them, after checking that the checkpoint row matches its event in the chain, that the through event (if
   still present) has the recorded hash, and that the first event after it links to `through_hash`. The
   append-only trigger lets `DELETE` through only while the function's transaction-local flag
   `zeroray.audit_prune` is set; a role without `DELETE` privilege gains nothing from setting the flag.
   `UPDATE` and `TRUNCATE` stay refused for every role. Because the function runs with the owner's rights,
   it schema-qualifies every object and sets `search_path = pg_catalog, public, pg_temp`, so a caller cannot
   shadow a table with a temporary one. The runtime role can insert `audit_checkpoints` rows, so the
   function also requires the indexed event to be a `system.checkpoint` of the chain whose
   `details.through_event_id`, `through_hash` and `event_count` match the row, and the row to cover only
   events before the checkpoint (`through_seq < event_seq`).
2. **Age by the database clock, with a floor.** An event's age is `stored_at`, which a new `BEFORE INSERT`
   trigger now sets to the database's `statement_timestamp()` (not the transaction start), so a caller cannot backdate events. The function refuses
   checkpoints stored less than 30 days ago (the settings minimum), and checkpoints that cover any event
   stored less than 30 days ago, whatever retention the caller computes: a compromised control plane can at
   most delete events older than 30 days, and only up to a checkpoint. The same trigger rejects a `seq` the
   caller chose (`INSERT ... OVERRIDING SYSTEM VALUE`): `seq` must equal the identity sequence's `currval` in
   the session, so a forged checkpoint cannot be placed ahead of the chain to cover newer events.
3. **Step by checkpoint.** `Store.Prune` picks every checkpoint whose event was stored before the database's
   `now() - retention` and that covers still-present events, oldest first, and calls `audit_prune` once per
   checkpoint. With hourly checkpoints (ADR-0033) one step deletes about one hour of events, and the chain
   is verifiable after every committed step. Appends are not blocked: the deleted rows are old.
4. **Prove before deleting.** Before pruning, the store runs the incremental verification; a chain that
   does not verify is not pruned (`ErrChainBroken`), so pruning never removes the evidence of tampering.
   Each checkpoint's signature is verified against the component CA roots before it is used; pruning stops
   at the first checkpoint that does not verify. Without trust anchors or without a checkpoint signer
   nothing is pruned: section 5.10 requires pruning to write a signed checkpoint. The database
   function cannot verify Ed25519 signatures, which is why the floor in item 2 exists.
5. **Recording.** A run that deleted events appends `system.prune` with `details.checkpoint_id` (the
   checkpoint the chain now starts from), `through_event_id`, `deleted_events` and `retention_days`, then
   writes a new signed checkpoint that covers it. Both reach the SIEM like any
   other event.
6. **Schedule.** `Store.Run` prunes every 6 hours (`Options.PruneInterval`). Every replica may run it:
   concurrent calls of `audit_prune` for the same checkpoint delete the rows once, a run that finds its
   checkpoint already pruned by another replica skips it quietly, and only the run that deleted rows writes
   `system.prune`.
7. **Verification job.** When the incremental verification finds its last position pruned (below the first
   remaining event and covered by a checkpoint), it verifies the whole remaining chain from the checkpoint
   instead of reporting a missing event.
8. **Retention source.** `Options.Settings` (WS1's settings reader) gives `audit.retention_days`; without it
   `Options.RetentionDays` or the default 400 applies; values are clamped to 30 to 3650.

## Consequences

- The WS9 criterion "the application database role cannot UPDATE or DELETE the table" still holds; the only
  delete path is bounded, checked and audited.
- A SIEM destination whose cursor is older than the pruned range skips the pruned events; with a 400-day
  retention that requires a destination stuck for over a year, which the backlog metric reports long before.
- The 30-day floor is fixed in the migration; lowering the settings minimum needs a new migration.
- Recording retention (ADR-0034) is separate and unchanged.
