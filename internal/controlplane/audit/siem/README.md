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
  Lock session failures are logged and audited when they start and recorded as the destination's last error.
  Sizing against PostgreSQL `max_connections`: [docs/operations/siem.md](../../../../docs/operations/siem.md).
- `system.siem_delivery` events mark the start and the end of a delivery failure;
  `zeroray_controlplane_siem_backlog_events{endpoint}` gives the backlog per destination.
- Destination changes are audited (`admin.create`, `admin.update`, `admin.delete`, target type
  `siem_destination`).

## Tests

`go test ./internal/controlplane/audit/siem/` (PostgreSQL via Docker). The tests render the contract's
vectors, parse every output with an independent CEF parser and a Splunk-style key-value extractor, run a
TLS syslog receiver through an outage (no loss, order kept), check the class filter, UDP, the destinations
API, one exporter per destination across two replicas, that destinations retrying an unreachable receiver
leave the shared pool free, the lock session cap, visible lock session failures, and a 5,000-event burst
above 1,000 events/s.
