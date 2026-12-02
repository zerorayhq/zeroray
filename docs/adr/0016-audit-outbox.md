# ADR-0016: Transactional audit outbox in the control plane

- **Status:** accepted
- **Date:** 2026-11-23
- **Workstream:** WS1
- **Issue:** #30

## Context

FR-AUD-02 and the WS1 criteria (section 10) require every mutating Admin API request to write its audit event
in the same transaction as the change. The audit store (WS9) is reached through the `contracts.AuditSink`
interface, whose `Append` returns only after events are durable in the hash-chained store, in its own
transaction. A sink call inside the change transaction cannot make both commits atomic, and the audit store may
not exist yet (WS9 merges later) or may be temporarily unavailable. TelemetryService must also persist each
batch of data plane and ray events before acknowledging it (section 6.2, ADR-0003 decision 4).

## Decision

1. WS1 owns the table `audit_outbox` (`seq` identity, `event_id` UUID unique, `event_json` bytea, `created_at`).
   Every Admin API mutation inserts its IF-8 event (without `prev_hash` and `hash`) into the outbox inside the
   change transaction. If either write fails, neither commits.
2. TelemetryService inserts each batch's audit records into the same outbox in one transaction before reading
   the next batch. Duplicates by event ID are ignored (at-least-once delivery). The event JSON is stored byte
   for byte as received.
3. A singleton job, `audit-forward`, runs every 2 seconds, and earlier when telemetry stores events. It holds
   an advisory lock, so only one replica runs it at a time. It reads the outbox in `seq` order, calls
   `AuditSink.Append` in batches and deletes exactly the forwarded rows (by `seq`, never a range, because sequence values are assigned at insert and an earlier value can commit later) only after `Append` returns. A failed `Append`
   leaves the rows in place for the next run. `Append` is idempotent per event ID, so a crash between
   `Append` and the delete only causes a retransmission.
4. When the audit store accepts a batch except for records that can never be stored (they do not conform to
   IF-8), those rows stay in the outbox with `rejected_at` and the reason, are logged with their event IDs at
   error level, and are no longer forwarded, so they neither block later events nor get lost. How the sink
   reports such a partial rejection is supplied by the composition root (`cmd/controlplane`), because
   `contracts.AuditSink` defines no error for it; a contract sentinel would remove that coupling.
5. Until WS9's sink is plugged in, events stay in the outbox and the control plane logs a warning at startup.

## Consequences

- An admin change is never committed without its audit event, and no event exists for a change that rolled
  back. This is verified by a failure-injection test (`TestAuditInSameTransaction`).
- The order in the audit store follows the outbox order of one forwarder, which is commit order per writer
  but not a global commit order across concurrent transactions. WS9 chains in the order it receives events.
- An audit store outage delays audit export but blocks no admin change. Monitoring of outbox depth belongs to
  WS10 (issue detection). This ADR adds no metric.
- WS9 must keep `Append` idempotent per event ID, as `contracts.AuditSink` already requires.
