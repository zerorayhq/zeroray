# ADR-0054: Interim use of the Admin API audit outbox by WS11

- **Status:** accepted (orchestrator, 2026-11-26, #128)
- **Date:** 2026-11-26
- **Workstream:** WS11 (pki-engineer), with WS1 (Admin API audit outbox)
- **Issue:** #128 (Data planes area, ADR-0049); superseded once #141 lands

## Context

ADR-0049 decision 2 and FR-AUD-02 require that `POST /dataplanes/{id}:revoke` writes `admin.invoke`, and that
`DELETE /dataplanes/{id}` writes `admin.delete`, in the same transaction as the change. A change without its
audit entry, or an entry without its change, must not be possible.

WS1 meets this for its own areas with the audit outbox of ADR-0016: handlers append to `audit_outbox` in their
transaction with `core/adminaudit.New` and `Append`, and a forwarder moves committed events to
`contracts.AuditSink`. `contracts.AuditSink` is not transactional, and `internal/contracts` has no interface for
appending an admin event inside a caller's transaction. Section 7.1 lets a workstream use another workstream's
code and tables only through a contract.

## Decision

1. Until a transaction-aware admin audit interface exists in `internal/contracts` (the option named in
   ADR-0020), WS11 calls WS1's `core/adminaudit.New` and `adminaudit.Append` inside its own revoke and delete
   transactions. The events go to `audit_outbox`, and WS1's forwarder delivers them like its own.
2. WS1 does not change the signatures of `adminaudit.New`, `adminaudit.Append`, `adminaudit.Event` and
   `adminaudit.Target`, or the columns of `audit_outbox`, without notifying WS11 on #141 (acknowledged by WS1 on
   !239).
3. WS11 tests read the outbox scoped to events with target type `dataplane` and never modify it.
4. Contract-change issue #141 adds a transaction-aware admin audit interface to `internal/contracts`. When that lands, WS11 moves to it and this ADR is superseded.

## Consequences

- Revoke and delete are atomic with their audit entries now, without waiting for a contract change.
- The PKI package imports one WS1 package and writes one WS1 table, a coupling that decision 2 and the
  follow-up issue limit to an interim period.
- The runtime role already has INSERT on `audit_outbox` (WS1 migration 0005), so no grant changes.

## Rejected alternatives

- **Append to `contracts.AuditSink` after the commit.** A failed append, combined with the idempotent retry
  of revoke, could lose the audit entry for good.
- **A WS11 outbox and forwarder.** That duplicates WS1's outbox, needs a new migration and job wiring, and
  would be replaced by the contract anyway.
