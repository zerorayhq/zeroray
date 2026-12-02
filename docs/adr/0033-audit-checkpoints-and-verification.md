# ADR-0033: Audit checkpoints, chain verification and the verification job

- **Status:** accepted (accepted by orchestrator 2026-11-25)
- **Date:** 2026-11-24
- **Workstream:** WS9
- **Issue:** #113

## Context

Section 5.10 and `api/spec/audit-cef-mapping.md` section 2 ask for signed checkpoints, a verification job and
`GET /audit-events:verify`, which must name the first broken entry when any stored event is modified or
deleted (FR-AUD-03, WS9 acceptance criteria). ADR-0009 fixes the checkpoint signature. ADR-0020 item 8 left
open that removing the newest events could not be detected. The specification does not say which events a
checkpoint may cover, who may write one, how often checkpoints and verification run, what "since the last
checkpoint" in the IF-1 description of the endpoint means, or how verification finds the checkpoint a
pruned chain starts from.

## Decision

1. **Only the store writes checkpoints.** `Store.WriteCheckpoint` writes the `system.checkpoint` event.
   `AuditSink.Append` rejects that action as invalid (a `RejectedError`), so a component cannot place a
   checkpoint in the chain and break verification.
2. **A checkpoint covers the whole chain before it.** The writer takes the chain lock, reads the head and
   signs while it holds the lock, so the checkpoint directly follows the event it covers:
   `details.through_event_id` is its predecessor, `details.through_hash` equals its own `prev_hash`, and
   `details.event_count` is the number of chain events up to and including the predecessor, pruned events
   included. Verification requires exactly this of every checkpoint it passes (reason `missing_event`
   otherwise) and checks its signature (reason `checkpoint_signature`). Signing under the lock is bounded by a
   10 second timeout; it happens once per interval.
3. **Index table.** Migration `audit_checkpoints` keeps one append-only row per checkpoint (event ID and
   sequence, covered event and sequence, `through_hash`, `event_count`, the checkpoint's own hash), written in
   the same transaction as the event. The runtime role has `INSERT` and `SELECT`; the same trigger as
   `audit_events` refuses changes. Counting the chain starts from the newest row instead of counting all
   events.
4. **Verification range.** Without bounds, `GET /audit-events:verify` checks the whole stored chain. The
   "last checkpoint" of the IF-1 description is the checkpoint the stored chain starts from after pruning.
   When the first stored event's `prev_hash` is not the zero hash, verification looks up the checkpoint whose
   `through_hash` equals it, verifies its signature and reports it in `checkpoint`; when there is none, the
   first stored event is broken with `missing_event`. With bounds, the range starts from the stored
   predecessor as in ADR-0020, and the chain count before it comes from the database.
5. **Removing the newest events.** Without an upper bound, verification also checks that the newest indexed
   checkpoint is still in the chain with its recorded hash (`missing_event` otherwise). The periodic job is
   incremental: it remembers the last position it verified and fails with `missing_event` when that event
   has disappeared or changed. Together with the checkpoints exported to the SIEM, this closes the gap of
   ADR-0020 item 8 up to the newest checkpoint or the newest verified event.
6. **Jobs.** `Store.Run` writes a checkpoint every hour (`Options.CheckpointInterval`) when a signer is
   configured and skips it when the head is already a checkpoint, so several replicas may run it. It
   verifies the events appended since its last run every 15 minutes (`Options.VerifyInterval`); the first
   run after start checks the whole chain, and after a failure the next run starts over. A broken chain is
   logged at error level with the first broken event's ID and reason. No new metric is added: a metric for
   chain state needs an entry in `api/spec/observability.md` first.
7. **Trust anchors.** The store verifies signatures against `Options.TrustAnchors`, the component CA roots
   (`pki.Service.ComponentCAPool`). Without anchors every checkpoint fails verification, which fails safe.
   Verifying root rotations through `system.key_rotate` (audit-cef-mapping.md section 2.1) needs the old
   roots; the current pool holds the roots WS11 keeps, and this ADR does not add a separate root history.

## Consequences

- WS1 wires the store: `auditStore.UseCheckpointSigner(pkiService, pkiService.ComponentCAPool)` once WS11's
  service exists, and `auditStore.Run(ctx)` as a background job. Until then, verification works for chains
  without checkpoints and no checkpoints are written.
- FR-AUD-02 can rely on `GET /audit-events:verify` for admin events.
- Retention pruning (next WS9 slice) deletes events only up to a checkpoint's covered event; the chain then
  verifies from that checkpoint as in decision 4.
- A full verification of a very long chain is linear in its length. The job is incremental, so only the
  endpoint without bounds and the first job run after start pay that cost. Revisit when retention keeps
  hundreds of millions of events.
