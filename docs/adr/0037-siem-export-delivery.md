# ADR-0037: SIEM export: delivery cursor, ordering, connection check and replicas

- **Status:** proposed
- **Date:** 2026-11-24
- **Workstream:** WS9
- **Issue:** #113

## Context

Section 5.10 and `api/spec/audit-cef-mapping.md` sections 3 to 5 fix the syslog framing, the CEF mapping and
the key-value format of the audit export (FR-AUD-04): RFC 5424 over TLS (RFC 5425) with UDP (RFC 5426)
optional, at least once, with a persistent cursor per destination. The WS9 acceptance criteria add that a
destination down for 10 minutes loses no event and keeps the order, and that 1,000 events per second are
exported without backlog growth. The specification leaves open where a new destination starts, when the
cursor moves, how a dead receiver is noticed on a TCP connection that still accepts writes, how replicas
share the work, how the class filter interacts with the cursor and how delivery failures are reported.

## Decision

1. **Package and hosting.** `internal/controlplane/audit/siem` implements `contracts.SIEMDestinationsHandlers`
   (IF-1 `siem-destinations`) and the exporter in one `Service`. WS1 hosts the handlers and runs `Service.Run`
   in the background of every control plane replica.
2. **Tables** (migration 0017). `siem_destinations` holds the settings with `version` as the ETag;
   `siem_cursors` holds one row per destination: `last_seq` (an `audit_events.seq`), the last event ID, the
   last send time and the last error. The runtime role has full DML on both; neither holds a secret (the CA
   bundle is public material).
3. **Starting point.** A new destination's cursor is the chain head at creation: it receives the events
   appended from then on, starting with its own `admin.create` event. Back-filling history is out of scope;
   the Admin API audit endpoints and the verification endpoint serve history.
4. **Chain order.** Events are read by `seq`. Appends hold the chain advisory lock until commit, so a reader
   never sees a higher `seq` before a lower one commits and the cursor never skips an event.
5. **Cursor movement.** The exporter reads up to 500 events after the cursor, renders those of the
   destination's classes, writes them in one flush and only then moves the cursor, with a compare-and-set on
   the old value. Events filtered out by class still move the cursor. A failed batch is retried from the
   unchanged cursor with exponential backoff from 1 s to 30 s, on a new connection. Delivery is therefore at
   least once and in order; a receiver can see an event twice after a failure, never out of order or missing.
   An event that cannot be read or rendered stops delivery at the cursor (nothing is skipped) and is handled
   like a failed batch: the error is recorded on the cursor and reported as in item 8.
6. **Connection check.** A TCP write to a receiver that has gone away usually succeeds into the local socket
   buffer. After each flush the exporter reads from the connection with a 2 ms deadline: a timeout means the
   receiver still holds the connection; EOF or a reset means it closed it before the batch reached it, so
   the batch counts as failed and is resent. This makes a receiver that is stopped or restarted lose
   nothing. A receiver process that dies after its kernel accepted the data but before it handled it can
   still lose that batch: syslog has no acknowledgements. UDP is best effort and not checked.
7. **One exporter per destination.** A replica exports a destination only while it holds the session
   advisory lock `(0x6f736965, fnv32a(destination id))`; other replicas retry every 5 s, so a replica that
   dies hands over within seconds and the cursor carries over. A changed destination (new `version`) restarts
   its worker; a deleted or disabled one stops it. The lock lives on a session of a small lock pool built
   from the shared pool's configuration (connection hooks included) and capped at `siem.lock_sessions`
   (default 8) connections per replica, separate from the shared pool, so an idle or retrying destination holds
   no shared pool connection and the export adds a bounded number of database connections (issue #65). Event
   reads borrow a shared pool connection per statement. A destination beyond the cap waits for a free lock
   session; a replica that does not get the lock returns the session to the lock pool at once. A failure to
   open the lock session or take the lock is logged and audited when it starts, recorded as the last error and
   retried with exponential backoff. Because the lock lives on one session, delivery is
   fenced to that session: the cursor is read and moved on the lock session, the lock is re-checked there
   (`pg_locks` for its own backend) before every send, and a cursor compare-and-set that matches no row
   stops the worker. A replica whose lock session ended (connection drop, database restart) therefore stops
   before its next write and goes back to acquiring the lock after the poll interval. On shutdown the lock is
   released with a 5 s timeout; if that fails the session is closed, which releases it. Writes are interrupted
   when the worker's context ends.
8. **Reporting.** The cursor row records the last error; the Admin API returns `delivery.lag_events`,
   `last_error`, `last_event_id` and `last_sent_at`. `zeroray_controlplane_siem_backlog_events{endpoint}`
   (label: destination ID) is the chain head minus the cursor, for WS10's SIEM backlog issue. Delivery that
   starts failing writes one `system.siem_delivery` event with outcome `failure` and the error; the first
   success after that writes one with outcome `success`. Repeated retries write nothing more.
9. **Destination changes** are audited as `admin.create`, `admin.update` and `admin.delete` with target type
   `siem_destination` and before and after (without the delivery state), in the request's actor context.
   The event is appended in the transaction of the change (`audit.Store.AppendTx`), so both commit or neither
   does, and no second pool connection is needed while the destination row is locked.
10. **Hostname and version.** HOSTNAME is the configured name or `os.Hostname()`, reduced to printable
    US-ASCII; the CEF device version is the control plane version. Facility is 13 (log audit). UDP datagrams
    longer than 65,000 bytes are cut at a UTF-8 character boundary.
11. **TLS.** `tcp_tls` destinations use TLS 1.3 only (NFR-SEC-01, section 8.2). For legacy receivers the
    control plane setting `Deps.AllowTLS12` allows TLS 1.2 with ECDHE AES-GCM and ChaCha20-Poly1305 suites
    only, for all destinations. IF-1 `SiemDestination.tls` has no per-destination setting; adding one is a
    contract change (WS0), after which the opt-in moves to the destination.
12. **Clearing trust settings.** `PATCH` bodies are JSON merge patches, but the generated request type cannot
    tell `"tls": null` from an absent member. An empty `tls` object therefore clears both settings, and an
    empty string clears one of them. Names are 1 to 100 characters, as in the contract.
13. **Actions not in the name table.** An event whose class and action the CEF name table
    (`api/spec/audit-cef-mapping.md` section 4) does not list yet is rendered with `class.action` as its
    name and severity 5 (success) or 7 (failure), so a new emitter that lands before the table is updated
    never stalls a destination. The table test keeps the table complete for every schema example.
14. **Signed checkpoints reach every destination.** `system.checkpoint` events are exported to every
    destination whatever its class filter, so each SIEM holds the signed checkpoints that let it prove the
    chain without trusting the database (section 8.4, threat T7). The key-value message carries the complete
    `details.signature` (`api/spec/audit-cef-mapping.md` section 2.1); a test verifies a checkpoint taken
    from a receiver with `audit.VerifyCheckpointSignature`. Writing checkpoints needs the signer wired into
    the audit store (`UseCheckpointSigner` and `Store.Run`, WS1).

## Consequences

- No event is lost while a receiver is down, for any length of outage that the database can hold; the
  backlog metric and the delivery events show the outage. The 10-minute outage and the throughput criteria
  are tested with a real TLS receiver. The 10-minute 1,000 events/s run is WS9's opt-in
  `load_test.go` (`ZERORAY_SIEM_LOAD_DURATION=10m`, passed locally with 600,000 events and no backlog);
  WS13 owns running it in the load suite for release gates.
- Throughput is bounded by one flush per 500 events and one cursor update per batch; locally the exporter
  sustains several thousand events per second, well above the 1,000 events/s target.
- Receivers must tolerate duplicates after failures; the event ID (`externalId` in CEF, `id` in key-value)
  identifies them.
- A cursor that falls behind retention pruning would skip pruned events; the pruning follow-up (WS9) decides
  whether pruning waits for enabled cursors or reports the gap.
