# IF-3 Tunnel protocol (`zeroray.tunnel.v1`)

The tunnel connects a ray in the internal network with a data plane replica in the DMZ (specification
sections 4.5, 5.4, 5.5, 6.3, FR-CON-01 to FR-CON-05, NFR-SEC-01 to NFR-SEC-03). The messages are in
`control.proto` (control stream), `stream.proto` (data stream header) and `signed.proto` (payloads the control
plane signs and the ray verifies).

## Transport

1. The ray dials `tunnel.<base-domain>:443` (outbound TCP 443 only, FR-CON-01) and is the **TLS
   client**. TLS 1.3 only, mutual authentication: the ray presents its internal-CA certificate with the
   URI SAN `spiffe://zeroray/ray/<ray_id>`; it verifies the data plane's public certificate
   for `tunnel.<base-domain>` against the system roots.
2. ALPN is `zeroray-tunnel/1`. A connection that negotiates no ALPN or another value is closed. The ALPN
   identifies the framing defined here; message-level evolution uses the version negotiation below, so the
   ALPN changes only for an incompatible change of framing or multiplexing.
3. On the TLS connection runs [yamux](https://github.com/hashicorp/yamux). The ray is the **yamux
   client**, the data plane the **yamux server**. yamux's own keepalive is disabled; the `Ping`/`Pong`
   messages below are authoritative. Flow control is yamux's per-stream window; window sizes are local tuning
   (WS5), not part of the contract.

## Framing

Every Protobuf message on a stream is one **frame**:

```text
+----------------------------+---------------------------------+
| length: uint32 big-endian  | length bytes: Protobuf message  |
+----------------------------+---------------------------------+
```

- `length` counts the message bytes only, not the 4-byte prefix. A length of 0 is a protocol error.
- Maximum frame size: **4 MiB** (4194304 bytes) on the control stream, **64 KiB** (65536 bytes) for the
  `StreamOpen` and `StreamOpenResult` frames on data streams. A receiver that reads a larger length closes
  the tunnel (control stream, `CLOSE_CODE_PROTOCOL_ERROR`) or the stream (data stream) without reading the
  body.
- Messages use the binary Protobuf wire format. Unknown fields are ignored, so fields can be added without a
  version change.

## Control stream

The specification calls it "stream 0". yamux reserves ID 0 for session-level frames, so the control stream is
the **first stream the ray opens**, immediately after the yamux session starts (yamux ID 1). Every
frame on it is a `ControlMessage` envelope with exactly one `oneof` case set.

| Message | Direction | When |
| --- | --- | --- |
| `Hello` | ray to data plane | First frame. Supported versions, ray ID, software version, capabilities, current config revision. |
| `HelloAck` | data plane to ray | Answer to `Hello`: selected version, tunnel ID, replica ID, keepalive values. |
| `ConfigUpdate` | data plane to ray | After `HelloAck` when the ray's revision differs, and on every change. Carries a control-plane-signed `RayConfig`. |
| `Health` | ray to data plane | Every 10 seconds: status, version, open streams, config revision, target probes. |
| `Ping` / `Pong` | either direction | Keepalive. |
| `Drain` | either direction | Graceful drain: no new streams, existing ones until the deadline. |
| `TrustUpdate` | data plane to ray | Control-plane-signed component CA root rotations (`RootRotation`, ADR-0094). Only to rays with the capability `trust.root-rotation`; right after `HelloAck`, before `ConfigUpdate` and the initial `Revoke`, when any rotation is listed, and again whenever the list changes. |
| `Revoke` | data plane to ray | Revoked grants (`jti`), revoked sessions, users and applications (`RevokedScope`), and ray revocation (FR-CON-05) with its control-plane-signed form `ray_revocation` (ADR-0094). Sent in full right after `HelloAck`, before any data stream and even when empty, then as revocations arrive; the ray rejects streams until it has the first one. |
| `Events` | ray to data plane | Audit events (IF-8) for relay through the Edge API `TelemetryService`. |
| `Close` | either direction | Last frame before closing the tunnel, with a `CloseCode`. |

The data plane checks that `Hello.ray_id` equals the ID in the client certificate, that the ray is
active (Edge API configuration) and that its certificate is not revoked, and sends `Close` otherwise. No data
stream is opened before `HelloAck`.

### Keepalive

Each side sends `Ping` every **15 seconds** and answers every `Ping` with a `Pong` carrying the same nonce. A
side that has received no `Pong` for **45 seconds** sends `Close` with `CLOSE_CODE_KEEPALIVE_TIMEOUT` (best
effort) and closes the tunnel. The ray then reconnects with exponential backoff and jitter
(section 5.5).

### Version negotiation

- The current protocol version is **1**.
- `Hello.supported_versions` lists every version the ray speaks. The data plane supports the current and
  the previous version (section 6.3) and answers with the highest common version in
  `HelloAck.selected_version`. Without a common version it sends `Close` with `CLOSE_CODE_VERSION_UNSUPPORTED`.
- Both sides then use only the messages and semantics of the selected version. Clusters are upgraded first,
  rays afterwards, so a ray one version behind still connects (WS5).

### Capabilities

`Hello.capabilities` is a list of strings; unknown values are ignored. Registry for version 1:

| Capability | Meaning |
| --- | --- |
| `stream.tcp` | Accepts `STREAM_TYPE_TCP`. |
| `stream.remote` | Accepts `STREAM_TYPE_REMOTE`. |
| `remote.rdp`, `remote.vnc`, `remote.ssh`, `remote.telnet` | Its protocol gateway supports that protocol. |
| `trust.root-rotation` | Accepts `TrustUpdate` and applies signed `RootRotation` messages (ADR-0094). A ray without it decodes `TrustUpdate` as an unset `oneof` and closes the tunnel, so the data plane never sends it one. |

New capabilities are added to this table by a contract change.

## Data streams

The **data plane** opens every data stream. Sequence:

1. The data plane writes one `StreamOpen` frame: stream type, application ID, the complete access grant
   (IF-5 PASETO token), request ID, and for `remote` streams the signed `RemoteConnectionParameters`.
2. The ray verifies the grant with the steps of `api/spec/access-grant.md` section 3 (key from its
   signed configuration and inside that key's validity window, signature, expiry with 30 seconds skew, `app`
   equals `application_id`, `cg` equals its own group, application in its allow-list, not revoked by `jti` or scope),
   for remote streams the signed parameters and, in stored-credential mode, opens its copy of
   `SealedCredentials`; then it dials the target from its own configuration (FR-CON-04, NFR-SEC-03).
3. The ray writes one `StreamOpenResult` frame: `StreamAccept`, or `StreamReject` with a
   `StreamRejectCode`, after which it closes the stream. A rejected stream is audited through `Events`. Each
   IF-5 rejection code has its own `StreamRejectCode` (`key_not_valid` is `STREAM_REJECT_CODE_KEY_NOT_VALID`);
   `STREAM_REJECT_CODE_CREDENTIALS_UNAVAILABLE` means the ray found no `SealedCredentials` copy it can
   open, and the data plane re-authorizes once (`api/spec/remote-channel.md` section 6.1).
4. After an accept the stream carries raw bytes in both directions until either side closes it: TCP payload
   for `tcp`, Guacamole protocol instructions (IF-7) for `remote`.

The ray closes running streams whose grant is revoked (`Revoke`). Grant renewal does not touch
running streams; the data plane closes them when renewal fails (section 4.3 step 9).

## Signed payloads

`ConfigUpdate.config` and `StreamOpen.remote_parameters` are `zeroray.common.v1.SignedMessage` envelopes.
The ray verifies the signer certificate chain against the internal CA bundle it received at enrollment
(IF-4 `ca_bundle_pem`), the URI SAN `spiffe://zeroray/signer/grant` with id-kp-documentSigning as the only
extended key usage (the signer certificate is not a TLS identity), the payload type and the Ed25519 signature
over `"zeroray.signed.v1" || 0x00 || payload_type || 0x00 || payload`. See ADR-0003, decision 5.
A ray rejects a `RayConfig` for another group or with a revision lower than the one it runs.

### Ray trust anchors (ADR-0094)

The roots a ray validates signer chains against are its **trust anchors**: the roots of IF-4 `ca_bundle_pem` it
took at enrollment, only the pinned ones when it was given CA fingerprints from the enrollment token (IF-1
`EnrollmentToken.ca_fingerprints`), plus roots added by signed root rotations. A relayed IF-4 renewal never changes
them (ADR-0015 decision 7). Two signed payloads change what a ray trusts or does without trusting the data plane:

- **`RayRevocation`** in `Revoke.ray_revocation` and `Close.ray_revocation`. A verified one makes the ray stop for
  good (persistent `revoked` marker). It validates the signer chain at its own `issued_at`, so it still verifies when
  the ray reconnects later. A `ray_revoked` or `CLOSE_CODE_REVOKED` without a verified `ray_revocation` only ends
  that one tunnel; the ray reconnects it with backoff. Rays built before ADR-0094 act on `ray_revoked` and the
  close code as before, which is why the data plane always sends both forms.
- **`RootRotation`** in `TrustUpdate`. PUBLISHED and SWITCHED add the new root, verified against the root it
  replaces (`previous_root_sha256`), which the ray must already hold; RETIRED, verified against the new root, keeps
  only the roots in `trusted_root_sha256` (the live roots when it was signed) and roots added by later-issued rotations; WITHDRAWN removes a new root that
  never signed. The ray applies the entries of a `TrustUpdate` in ascending `issued_at` order and skips entries that
  fail. After the switch the control plane signs these messages with an endorsement signer certificate from the
  previous root (identity `spiffe://zeroray/signer/root-endorsement`, accepted for `RootRotation` only), so a ray
  that was offline during the publish window still catches up. `TrustUpdate` comes before `ConfigUpdate` and the
  initial `Revoke`. `signed.proto` lists the exact checks; `internal/contracts/raytrust` implements them,
  `contracttest.RunRayTrust` tests an implementation of the rules, and `contracttest.RunTunnelRay` with
  `WithRayTrust` tests a ray's tunnel behaviour.
- **Limits.** None of this repairs a compromised root: while a root is compromised, a ray reachable through a
  compromised data plane can be captured for good and must be enrolled again after the emergency rotation. A
  revocation signed after a switch cannot be verified by a ray that missed the switch and is refused during the
  handshake. ADR-0094 lists these residual risks.

## Stored credentials

Stored target credentials never appear in plain text in `RemoteConnectionParameters`. The control plane
encrypts `RemoteCredentials` into `SealedCredentials`: one AES-256-GCM ciphertext under a fresh content key,
and that key sealed with HPKE (DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM) to the credential key each
ray of the group reported at enrollment or renewal (IF-4). Every copy is bound to the grant `jti`, the
application ID and the ray ID. The data plane relays the envelope but cannot open it. Details:
`api/spec/remote-channel.md` section 6.1 and ADR-0003 decision 9; vector:
`api/spec/testdata/remote-credentials/vectors.json`.

## Open points

- **Peer relay** between data plane replicas on port 8444 (section 5.4) is not part of IF-3. WS4 is expected
  to reuse the framing and `StreamOpen` header defined here; the specification is silent.
