# ADR-0015: Tunnel server and ray implementation choices

- **Status:** accepted
- **Date:** 2026-11-23
- **Workstream:** WS5
- **Issue:** #34

## Context

IF-3 (`api/proto/zeroray/tunnel/v1/README.md`), IF-4 and IF-5 fix the wire formats, but sections 5.4, 5.5
and 6.3 of the specification leave several implementation points open: the Go interface between the edge
(WS4) and the tunnel server, how the data plane picks a ray and notices a dead one (FR-CON-03), how a
ray unknown to the configuration is treated, how the ray stores its identity (FR-CON-02), who
originates TLS toward HTTPS targets, and how rejected streams are audited.

## Decision

1. **Edge interface (agreed with WS4 on #33).** `internal/dataplane/tunnelserver` exports
   `New(Options{ReplicaID, EdgeAPI, Logger})`, `ServeTunnel(ctx, *tls.Conn)` for tunnel-host connections that
   negotiated ALPN `zeroray-tunnel/1` with a verified ray certificate, `OpenStream(ctx,
   rayGroupID, *StreamOpen) (net.Conn, *StreamOpenResult, error)`, `ApplyConfig(*ConfigSnapshot)` with
   the full materialized snapshot of every revision, `ApplyRevocations([]*Revocation, replayComplete)` and
   `Run(ctx)`, which reports `ReportTunnels` and relays ray `Events` through `ReportEvents` on the
   given Edge API connection; `Run` is called once per server (a second concurrent call returns
   `ErrRunning`). The IF-4 relay on the tunnel host stays in WS4.
2. **Ray selection.** `OpenStream` uses one tunnel per ray and picks the ray with the
   lowest load, the larger of its reported `open_streams` and the streams this replica holds on it; ties
   are broken at random. Tunnels with a configuration update still queued on this replica come after the
   others (decision 3), because their ray may not know a newly assigned application yet; this is a
   per-tunnel, per-replica preference, and such a ray rejects what its signed allow-list does not
   cover. Transport failures and `DRAINING` or `OVERLOADED` rejects move the stream to the next ray;
   every other reject is returned. Only rays in state `ACTIVE`, whose tunnel has sent its initial
   `Revoke`, and that do not report `UNHEALTHY` or `DRAINING` are used.
3. **Dead rays and slow links.** A closed TCP connection removes the tunnel at once. For a host that
   vanishes without closing, the server sets yamux `StreamOpenTimeout` to 3 seconds: a stream the ray
   does not acknowledge closes the whole tunnel, and the stream is retried elsewhere, well inside the 5
   seconds of FR-CON-03. The 45-second keepalive remains the backstop for idle tunnels, and yamux
   `ConnectionWriteTimeout` is set to it, because it bounds every frame of the session, data included, and
   must cover draining a full send queue on a slow link. Control frames share that queue and the control
   stream's send window with data, so the two kinds of control traffic are treated differently:
   - **Revocations** (grants, scopes, ray revocation, revoked certificates, removal from the
     configuration) are sent to all tunnels in parallel; a tunnel that has not taken them within 5 seconds
     is closed, so a stalled host delays neither the others nor the next update (FR-CON-05, NFR-SEC-03). A
     ray revocation takes the ray out of selection before anything is written to it. A
     revocation that arrives while a configuration frame still holds the control stream waits behind it and
     therefore also closes the tunnel after 5 seconds; under heavy load a busy tunnel on a slow link can
     thus still be closed, which is the intended fail-safe.
   - **Configuration updates** close a tunnel only after a 45-second deadline: each frame is written with the
     keepalive timeout as deadline (a large configuration may need several send windows), `ApplyConfig`
     waits for it at most 5 seconds and lets it finish in the background, and a frame overtaken by a newer
     revision before its turn is dropped, since the ray applies only the newest revision. Until the
     frame is written the ray keeps enforcing its current signed configuration, and selection prefers
     other tunnels (decision 2). With an honest data plane this lets a slow ray keep trusting a grant
     key that left the configuration for up to about 90 seconds (a frame queued behind another slow one)
     instead of about 5. The configuration sent during the handshake uses the same path; the tunnel takes
     no streams before its initial `Revoke` anyway.
4. **Handshake.** After `HelloAck` the server sends the group's signed configuration (when the revision
   differs), then the initial `Revoke` once `replay_complete` was seen. A second full `Revoke` right after the
   first covers revocations applied while the first was being written; entries are idempotent. A ray
   absent from the configuration (for example just enrolled) is held until the handshake timeout and then
   gets `CLOSE_CODE_SHUTDOWN`, so it retries; a ray dropped from a later snapshot is closed the same
   way. `CLOSE_CODE_REVOKED` is reserved for revoked rays, which stop for good: the ray writes its
   `revoked` marker on a `Revoke` with `ray_revoked` and on any `REVOKED` close. A tunnel whose
   certificate serial appears later in `TrustBundle.revoked_certificate_serials` is closed with `SHUTDOWN`;
   the check at TLS time stays with the edge (WS4). Serials are compared in lower case without leading
   zeros, since the contract does not pin byte-wise or numeric hex.
5. **Ray reject order.** Header checks come first (`GRANT_MISSING`, `UNSUPPORTED_STREAM_TYPE`, request
   ID), then the ray's own state (revoked, draining), then the per-tunnel gate "initial `Revoke` not yet
   received" (`REVOKED`), then the nine IF-5 steps, then the stream type against the application protocol. A
   stream without a grant is therefore reported as `GRANT_MISSING` even before the initial `Revoke`, as the
   IF-3 conformance suite expects; it is rejected either way.
6. **HTTPS targets.** For `APPLICATION_PROTOCOL_HTTPS` the ray originates TLS to the target (TLS 1.2
   AEAD or 1.3, `tls_server_name`, `tls_verify` against the system roots plus `upstream_ca_certificates`,
   FR-ACC-07, FR-CRT-03). The data plane writes plain HTTP/1.1 into the stream for both HTTP and HTTPS
   applications.
7. **State directory.** `/var/lib/zeroray/ray` by default (`ZERORAY_STATE_DIR`, owned by UID 65532 in
   the image; names agreed with WS12 on #38). `tls.pem` holds certificate chain and key together so they are replaced
   atomically; `identity.json`, `ca.pem`, `credkey-<kid>.key` and `config.pb` complete it, all mode 0600.
   Credential keys are kept until the certificate issued with them expires (ADR-0003 decision 9). A
   `revoked` marker stops a restarted ray from reconnecting (FR-CON-05); a new token re-enrolls it.
   The accepted configuration is stored as its payload and loaded without re-verification (IF-5 section 3).
   The CA bundle received at enrollment is the trust anchor (ADR-0003 decision 5), and the issued
   certificate must chain to it. A renewal response is relayed by the data plane, so it cannot move the
   anchor (NFR-SEC-03): the renewed certificate must chain to the anchors already held (NotBefore may lie
   up to 5 minutes ahead of the ray clock), and the held bundle is kept unchanged; intermediates
   arrive with each certificate chain. A renewed certificate that does not chain is a permanent failure:
   the ray stops renewing and logs an error instead of minting more certificates. The control plane
   has already recorded that certificate as the newest, so the ray then needs re-enrollment.
   Replacing the internal root therefore needs re-enrollment until the specification defines a signed
   root rotation.
   A newly received configuration's signing key must be one of the grant keys of the new or the current
   configuration and inside its validity window.
8. **Auditing rejected streams.** The specification defines no ray event. A rejected stream is sent
   as an IF-8 `access.deny` event with `component: ray`, the grant's user as actor when the grant
   parsed (otherwise `system` with the ray ID), the application as target, `reason: policy_denied` and
   `details.reject_code` with the exact `StreamRejectCode`. `DRAINING` rejects are not audited. WS9 may refine
   the mapping; the coordinator is asked on #34. Unacknowledged event batches are kept by the tunnel
   server (up to 20,000 events) and sent again after a failed `ReportEvents` stream.
9. **Scope of M1.** The ray announces only `stream.tcp` and rejects remote streams with
   `UNSUPPORTED_STREAM_TYPE` until WS6 adds its protocol gateway.
10. **Tuning.** yamux keepalive is off (IF-3), the per-stream window is 1 MiB and the accept backlog 1,024.
    An established data stream has no idle timeout; it lasts until either side closes it, a revocation
    covers its grant, or its application leaves the allow-list.

## Consequences

- WS4 calls `Run` and wires `ServeTunnel`, `OpenStream`, `ApplyConfig` and `ApplyRevocations`; it writes plain
  HTTP into streams for HTTPS applications.
- WS6 adds remote streams behind the existing checks and announces its capabilities.
- WS9 sees ray rejects as `access.deny` with `component: ray`; revisit decision 8 if it needs a
  dedicated action, which is a contract change of IF-8.
- Revisit decision 3 if real networks show false positives from the 3-second acknowledgement timeout or
  the 5-second write bound.
- Enrollment is trust on first use through the data plane: a data plane already compromised at enrollment
  can hand over a rogue CA bundle, and any data plane can send an unsigned `Revoke` with
  `ray_revoked`, which forces re-enrollment. Both are raised with the coordinator on #34.

## Amendment of 2026-12-31: signed ray trust (issue #26, ADR-0094)

ADR-0094 adds signed messages that answer the two points raised under Consequences. Once WS5 implements them:

- **Decision 4.** The ray writes its `revoked` marker only for a `RayRevocation` it verified, from
  `Revoke.ray_revocation` or `Close.ray_revocation`. A `ray_revoked` or `CLOSE_CODE_REVOKED` without one ends only
  that tunnel, which the ray reconnects with backoff. The tunnel server sends `ray_revoked` together with
  `ray_revocation` and puts `ray_revocation` on the `CLOSE_CODE_REVOKED` close of a revoked ray. After `HelloAck` it
  sends `TrustUpdate` before `ConfigUpdate` to rays with the capability `trust.root-rotation`.
- **Decision 7.** The anchors are still never moved by a relayed renewal. They change only through the
  enrollment pin (`ZERORAY_ENROLLMENT_CA_FINGERPRINTS`, which keeps only the pinned roots of the bundle) and through
  signed `RootRotation` messages verified against a root already held. The ray persists them, with the applied phase
  per root, before it uses them. "Replacing the internal root therefore needs re-enrollment" no longer holds for a
  ray that implements ADR-0094.
