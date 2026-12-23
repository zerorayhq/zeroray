# SIEM export (WS9)

Exports the audit chain (IF-8) to SIEM systems over RFC 5424 syslog and serves the `siem-destinations`
area of the Admin API (FR-AUD-04, section 5.10, `api/spec/audit-cef-mapping.md` sections 3 to 5,
ADR-0037).

## Wiring (WS1)

```go
siemSvc, err := siem.New(siem.Deps{
    Pool: appPool, Audit: auditStore, Version: version.Version,
    Logger: log, Backlog: cpMetrics.SIEMBacklog, // WS10 metric set (ADR-0030)
    LockSessions: cfg.SIEM.LockSessions,         // siem.lock_sessions, 0 = 8
})
// Admin API: siemSvc implements contracts.SIEMDestinationsHandlers.
// Background, every replica (one exporter per destination via an advisory lock):
go siemSvc.Run(ctx)
```

## Behaviour

- Transports `tcp_tls` (RFC 5425 octet counting, TLS 1.3, TLS 1.2 with AEAD suites only with `Deps.AllowTLS12`, default port 6514) and `udp`
  (RFC 5426, default port 514, best effort). A destination's own CA bundle and server name override the
  defaults.
- Formats `cef` (ArcSight CEF, section 4) and `kv` (key-value, section 5). The key-value format carries the
  complete event including `prev_hash` and `hash`, so a SIEM can re-verify the chain.
- Delivery is at least once and in chain order from a cursor per destination; the cursor moves only after a
  batch was written and the connection checked. A new destination starts at the chain head.
- The export lock of a destination is a session advisory lock on a connection of a lock pool built from
  `Deps.Pool`'s configuration (hooks included) and capped at `Deps.LockSessions` (default 8; control plane
  setting `siem.lock_sessions`). A destination that is idle or retrying holds no `Deps.Pool` connection; event
  reads and bookkeeping borrow one per statement. Destinations beyond the cap wait for a free lock session.
  A destination takes one of `Deps.LockSessions` slots before it takes a session, so waiting while other
  destinations use or are still opening their sessions is never recorded as an error (issue #219).
  Lock session failures are logged and audited when they start and recorded as the destination's last error.
  Sizing against PostgreSQL `max_connections`: [docs/operations/siem.md](../../../../docs/operations/siem.md).
- `system.siem_delivery` events mark the start and the end of a delivery failure;
  `zeroray_controlplane_siem_backlog_events{endpoint}` gives the backlog per destination.
- Destination changes are audited (`admin.create`, `admin.update`, `admin.delete`, target type
  `siem_destination`).

## CEF signature IDs, names and severities

The CEF header uses `<class>.<action>` as the signature ID, and the name and severity come from the table in
`api/spec/audit-cef-mapping.md` section 4, which `names` in `format.go` copies.
`TestNameTableMatchesContract_FR_AUD_04_FR_AUD_05` fails when the two differ. An action that is in neither (an
emitter added before this table) is still exported, with the signature ID as its name and severity 5 for
success or 7 for failure (ADR-0037 item 13).

Access requests and temporary grants (ADR-0069, issue #54) add eight actions of class `access`. All are
written with outcome `success`, target type `application` and `details.access_request_id`, which ties the
events of one request together in the SIEM. In CEF the application is `dhost` and `cs6` (target ID), and
`details` with the request ID is the JCS string in `msg`; the key-value format carries `details` in full
(sections 4.1 and 5):

| Signature ID | Name | CEF severity | Syslog severity |
| --- | --- | --- | --- |
| `access.request_create` | Access requested | 3 | 6 (informational) |
| `access.request_approve` | Access request approved | 5 | 5 (notice) |
| `access.request_reject` | Access request rejected | 3 | 6 (informational) |
| `access.request_cancel` | Access request cancelled | 2 | 6 (informational) |
| `access.request_expire` | Access request expired | 3 | 6 (informational) |
| `access.grant_revoke` | Temporary access revoked | 5 | 5 (notice) |
| `access.grant_expire` | Temporary access expired | 3 | 6 (informational) |
| `access.grant_use` | Temporary access used | 4 | 5 (notice) |

The `access.allow` that a temporary grant permits carries `details.temporary_grant_id`, and the IF-5 grants
ended by `grant_revoke` or `grant_expire` follow as `access.revoke` with reason `temporary_access_ended`; both
keep their existing signature IDs. The SSH host key actions `system.host_key_pin` (4 / 7) and
`system.host_key_mismatch` (8 / 8) are in the table as well.

## Tests

`go test ./internal/controlplane/audit/siem/` (PostgreSQL via Docker). The tests check the CEF name table
against the contract's table, render the contract's vectors (top-level and `temporary-access/` examples),
parse every output with an independent CEF parser and a Splunk-style key-value extractor, run a TLS syslog
receiver through an outage (no loss, order kept), check the class filter, UDP, the destinations API, one
exporter per destination across two replicas, that destinations retrying an unreachable receiver leave the
shared pool free, the lock session cap, that waiting for slowly opening lock sessions is not a failure,
visible lock session failures, and a 5,000-event burst above 1,000 events/s.

`TestRealReceiverTLS_FR_AUD_04` exports to real syslog-ng and rsyslog daemons (upstream images pinned by digest)
over TLS with the configurations in `testdata/receivers/`, which
[docs/operations/siem-integration.md](../../../../docs/operations/siem-integration.md) shows: both formats arrive
in order, the receiver's file anchors the chain (`audit.VerifyAnchors`, as `controlplane audit verify-anchors`),
a changed copy does not, and a wrong CA or server name delivers nothing.
