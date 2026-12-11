# ADR-0081: External anchoring of audit checkpoints

- **Status:** proposed (review on the pull request)
- **Date:** 2026-12-11
- **Workstream:** WS9 (with the WS10 issue detector and the WS1 command entry point)
- **Issue:** #279

## Context

Section 5.10, FR-AUD-03 and ADR-0033 make the audit log a hash chain with hourly signed checkpoints, exported to
the SIEM together with every other event (ADR-0037). The specification's trust boundary table (section 8.1)
counts on "audit chain checkpoints exported to SIEM" to make tampering by a compromised control plane
detectable. An external security review (issue #279) pointed out that nothing checks that such a copy exists,
and nothing compares the stored chain with it: a control plane or database owner can rebuild the chain, sign
fresh checkpoints with the token they control and pass `GET /audit-events:verify`. The specification does not
say how the external copy is monitored or compared.

## Decision

1. **The SIEM is the external anchor.** No second export channel is added. A `tcp_tls` SIEM destination
   receives every checkpoint whatever its class filter (ADR-0037). Write-once storage is the SIEM's (or its
   archive's) job, for example a retention lock or object lock; the documentation asks for it. UDP
   destinations never count as an anchor, because their cursor moves without confirmed delivery.
2. **Issue `audit_anchor`.** The detector (ADR-0030) raises one warning issue, without a subject, when at
   least one checkpoint exists and either no enabled `tcp_tls` destination exists, or the newest checkpoint is
   older than `Thresholds.AnchorLag` (default 15 minutes) and no enabled `tcp_tls` destination's cursor has
   reached its sequence. It resolves when the condition clears. It reads `audit_checkpoints`, `siem_destinations`
   and `siem_cursors`; no metric and no contract change are needed (the issue category is free text in IF-1).
3. **Command `controlplane audit verify-anchors FILE|-`.** It runs in the control plane container (database and
   token for the trust anchors, like `controlplane pki trust-bundle`) and reads a copy exported from the SIEM:
   one event per line in the IF-8 key-value format, CEF (with or without the RFC 5424 header) or IF-8 JSON.
   It keeps the distinct `system.checkpoint` events (IDs compared in lower case; a line that names a checkpoint
   but cannot be read is a mismatch) and, in one read-only snapshot, first verifies the whole stored chain
   (ADR-0033), then for each requires either an `audit_checkpoints` row with the same event ID and hash whose event is still in `audit_events` (same ID
   and sequence) with that hash, and, where the copy carries complete `details`, the same `through_hash` and
   `event_count`. Retention deletes index rows together with their events (`audit_prune()`), so an index row
   without its event is tampering. A checkpoint the store no longer holds counts as pruned only when it lies
   before the pruning checkpoint that chain verification accepted (its signed event, with signature valid)
   and before every checkpoint of the copy that is still anchored, by `event_count` when the copy carries it,
   else by time; retention only removes the oldest part of the chain, so a missing checkpoint newer than an
   anchored one is always tampering. The positions and times used for this come from signed events (the
   accepted pruning checkpoint and the anchored checkpoints), never from index rows alone. A copy without
   `details` (CEF with truncated `msg`) can only be ordered by the signed times, which come from the control
   plane's clock: if that clock stepped backwards, a deleted checkpoint signed after the step could be taken
   for a pruned one. Exports that carry `details` (key-value, IF-8 JSON) are ordered by `event_count` and do
   not have this limit. It prints a JSON report (`valid`, `checked`, `anchored`, `pruned`, `mismatches`, `newest_anchored_id`,
   `newest_anchored_time`, `unanchored`, `chain`) and exits 1 unless at least one checkpoint is anchored,
   nothing differs or is missing, and the chain verifies.
4. **Hash comparison is enough.** A checkpoint's hash covers its signature, its covered event, hash and count,
   so an equal hash for the same event ID proves that the stored chain up to that checkpoint is the one the
   SIEM saw; the chain verification then proves the rest is consistent. CEF copies, whose `msg` may be
   truncated, are compared by ID and hash only.

## Consequences

- Tampering after the fact is detected for every part of the chain up to the newest checkpoint the SIEM
  received. Events after it (at most one checkpoint interval plus the export delay) remain covered only by
  the internal chain; the report's `unanchored` says how many checkpoints that is.
- Operators must keep the checkpoints in the SIEM for the audit retention, in storage the ZeroRay
  administrators cannot change. The guide `docs/operations/siem.md` describes the procedure.
- A comparison through the Admin API (upload of the copy) would need an IF-1 change; revisit when an
  operator needs it without access to the control plane container.
