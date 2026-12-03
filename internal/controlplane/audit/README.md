# internal/controlplane/audit

The audit store of workstream WS9. It covers specification sections 5.10 and 6.8 and contract IF-8. The
decisions behind it are in [ADR-0020](../../../docs/adr/0020-audit-store-phase-1.md).

## Phase 1 scope (issue #36)

| Part | Where |
| --- | --- |
| Append-only, hash-chained `audit_events` table. The runtime role has `INSERT` and `SELECT` only, and a trigger refuses `UPDATE`, `DELETE` and `TRUNCATE` | [`db/migrations/ws9/0002_audit_events.sql`](../../../db/migrations/ws9/0002_audit_events.sql) |
| `contracts.AuditSink`: IF-8 validation, deduplication by event ID, chain linking | `store.go` |
| IF-1 `AuditEventsHandlers`: `GET /audit-events`, `GET /audit-events/{id}`, `GET /audit-events:verify` (without checkpoints) | `handlers.go` |
| `Event`, the type emitters build events with | `event.go` |
| RFC 8785 canonical JSON and the chain hash | `jcs.go` |

## Phase 2 (issue #113)

| Part | Where |
| --- | --- |
| Signed checkpoints (`system.checkpoint`, ADR-0009) written only by the store, index table `audit_checkpoints` | `checkpoint.go`, [`db/migrations/ws9/0013_audit_checkpoints.sql`](../../../db/migrations/ws9/0013_audit_checkpoints.sql) |
| `GET /audit-events:verify` with checkpoint signatures, the pruned chain start and the newest checkpoint | `verify.go` |
| Background jobs: hourly checkpoint, incremental verification every 15 minutes, retention pruning every 6 hours | `job.go` |
| Retention pruning (default 400 days, settings `audit.retention_days`) bounded by signed checkpoints, `system.prune`; the database function `audit_prune()` is the only way to delete events | `prune.go`, [`db/migrations/ws9/0018_audit_retention.sql`](../../../db/migrations/ws9/0018_audit_retention.sql) |
| SIEM export over syslog (CEF, key-value), destinations API (ADR-0037) | [`siem/`](siem/README.md) |

`GET /audit-events` filtered by class, action and a time window (WS1's active remote session count, ADR-0067
decision 7) reads only the matching events of the window through `audit_events_class_action_time_idx`
([`db/migrations/ws9/0030_audit_events_class_action_time_idx.sql`](../../../db/migrations/ws9/0030_audit_events_class_action_time_idx.sql),
issue #127). The handler runs the list query without a cached prepared statement, so every page is planned
with its actual filter values.

The decisions are in [ADR-0033](../../../docs/adr/0033-audit-checkpoints-and-verification.md) and
[ADR-0040](../../../docs/adr/0040-audit-retention-pruning.md). WS1 passes the settings reader as
`Options.Settings` so the configured retention applies.

## Hosting (WS1)

```go
// AuditEvents comes from WS10's metric set, which owns its registration (ADR-0030).
store, err := audit.New(pool, audit.Options{Logger: app.Logger, AuditEvents: cpMetrics.AuditEvents})
// store implements contracts.AuditSink and contracts.AuditEventsHandlers.
handlers := contracts.AdminHandlers{AuditEventsHandlers: store /* , ... */}
```

Once WS11's service exists, give the store the checkpoint signer and the component CA roots, and run its jobs:

```go
store.UseCheckpointSigner(pkiService, pkiService.ComponentCAPool)
go store.Run(ctx) // checkpoints and the verification job (ADR-0033)
```

`pool` connects as `zeroray_app`. `Append` returns after the valid records are committed. A
`*audit.RejectedError` lists the records that did not conform to IF-8. The rest of the batch is stored, so
the caller must not retry it. Any other error means that nothing was stored.

## Emitting events (WS2, WS3 and others)

```go
rec, err := audit.Event{
    ID: audit.NewEventID(), Time: time.Now(),
    Class: audit.ClassAccess, Action: "deny", Outcome: audit.OutcomeFailure,
    Actor:     audit.Actor{Type: "user", ID: userID},
    Target:    &audit.Target{Type: "application", ID: appID, Name: hostname},
    Component: audit.ComponentControlPlane,
    Details:   map[string]any{"decision_id": decisionID, "reason": "policy_denied"},
}.Record()
// err is a *audit.ValidationError when the event breaks IF-8, for example a deny without a reason.
err = sink.Append(ctx, []*commonv1.AuditRecord{rec})
```

Reuse the event ID when you retry. Events larger than 1 MiB, nested deeper than 32 levels, or containing
U+0000, invalid UTF-8 or lone surrogates are rejected. The schema fixes which members and `details` each action requires.
Replace secret values with `[redacted]` before emitting.

## Tests

`go test ./internal/controlplane/audit/` runs the unit tests and, with Docker, the PostgreSQL tests:

- The chain reproduces the IF-8 test vectors, including the access request and temporary grant examples in
  `api/schema/examples/audit-event/temporary-access/` that continue it (ADR-0069).
- Every invalid example (both directories) is rejected, and the `Event` members match the schema.
- The runtime role cannot change the table.
- Tampering is detected and the first broken event is named.
- Concurrent appenders produce one chain.
- Checkpoint signatures reproduce `api/spec/testdata/audit-checkpoint/vectors.json`; checkpoints are written,
  counted and verified; deleting the newest events, forging or changing a checkpoint and pruning without a
  checkpoint are detected.
- The Admin API contract suite passes for the audit operations.
- A time-windowed list of one class and action uses `audit_events_class_action_time_idx` and reads only the
  matching rows on every page and refresh (EXPLAIN ANALYZE on a seeded table), and the handler leaves no
  prepared statement that could switch to a generic plan.
