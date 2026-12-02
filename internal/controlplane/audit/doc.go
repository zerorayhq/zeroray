// Package audit is the ZeroRay audit store (workstream WS9,
// specification sections 5.10 and 6.8, contract IF-8).
//
// Phase 1 scope (issue #36): the append-only, hash-chained audit_events
// table (migration db/migrations/ws9/0002_audit_events.sql), the
// contracts.AuditSink that validates events against IF-8 before storing
// them, the Event type emitters build events with, and the Admin API
// audit handlers (contracts.AuditEventsHandlers): list, get and a chain
// verification without checkpoints. Checkpoints, retention and SIEM export
// follow in phase 2. See README.md and ADR-0020.
package audit
