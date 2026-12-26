# ADR-0003: Reversed gRPC on the edge link and Protobuf contract conventions

- **Status:** accepted
- **Date:** 2026-11-23
- **Workstream:** WS0
- **Issue:** #5

## Context

Section 6.2 requires the Edge API (IF-2) to be served by the control plane while the control plane opens the
TCP connection to every data plane replica on port 8443 (sections 4.1, 5.4, 5.13, NFR-SEC-05): the RPC
direction is data plane to control plane, the TCP direction the opposite. The specification does not say how
gRPC runs over a connection that the server dialed, nor how the data plane join (`POST /join/v1/join` on
8443, section 6.10) fits that direction.

Writing the IF-2, IF-3 and IF-10 Protobuf files surfaced further points where the specification is silent or
contradicts itself:

- The proto locations `api/proto/edge/v1` and `api/proto/tunnel/v1` do not pass buf's
  `PACKAGE_DIRECTORY_MATCH` with prefixed package names.
- `WriteChunks` is called a client stream (section 6.10), but the server must acknowledge every sequence
  number and mode required waits for the first acknowledgement (section 5.12). A client stream has only one
  response, at the end.
- `ConfigUpdate` and the remote connection parameters are "control-plane-signed" (sections 4.5, 6.3), but no
  signature format, signing key or trust anchor for rays is defined; grant verification keys arrive
  inside the signed configuration itself.
- `OpenRecording` returns a "wrapped per-session key" (section 6.10) without saying what it is wrapped to.
  The data plane holds no long-lived secret except its TLS identity (section 4.2).
- The control stream is "stream 0" (section 6.3), but yamux reserves stream ID 0.
- Rays must relay audit events (section 6.2), but IF-3 lists no message for them, and version
  negotiation needs an answer to `Hello`.
- Stored target credentials (FR-ACC-06) travel in the remote connection parameters through the data plane,
  which must not be able to read them (sections 4.2, 8.1), but no ray encryption key is defined.
- One certificate identity for "the control plane" cannot be both a per-replica TLS identity and the grant
  signing identity without letting a stolen TLS key sign configuration, or the signer key terminate TLS.

## Decision

1. **Layout.** The packages are `zeroray.edge.v1`, `zeroray.tunnel.v1` and `zeroray.common.v1` in
   `api/proto/zeroray/{edge,tunnel,common}/v1`. The buf module root is `api/proto` (`api/buf.yaml`,
   v2, inside the WS0-owned `api/` tree). `buf lint` uses `STANDARD` and `COMMENTS`; `buf breaking` uses `FILE` and becomes
   mandatory against `main` after G0. No `go_package` options; generation and managed mode come with #9, and
   until then `buf.gen.yaml` has no plugins so `make generate` stays clean.
2. **Reversed edge link.** The control plane dials TCP 8443 and is the TLS client; the data plane is the TLS
   server. Both authenticate with internal-CA certificates (TLS 1.3, mutual), ALPN `zeroray-edge/1`. On
   the established `net.Conn` the HTTP/2 roles are swapped without an extra multiplexer:
   - control plane: a `net.Listener` implementation whose `Accept` returns the dialed, handshaken TLS
     connections, passed to `grpc.Server.Serve`, with transport credentials that skip the handshake and expose
     the peer certificate as `credentials.AuthInfo`, so handlers authorize by peer identity as usual;
   - data plane: `grpc.NewClient` per link with a context dialer that returns the accepted TLS connection
     once, and transport credentials that likewise expose the already completed handshake.
   One TLS connection carries exactly one HTTP/2 connection. Each control plane replica keeps one link per
   data plane replica; the data plane uses any healthy link. HTTP/2 keepalive from the data plane: PING every
   15 seconds, link closed after 45 seconds without answer (same values as IF-3). yamux on the edge link was
   rejected because gRPC already multiplexes and a second layer adds flow-control interaction for no gain.
3. **Join.** The join reuses the reversed direction: the control plane dials a not-yet-joined replica, which
   serves a temporary self-signed certificate with ALPN `zeroray-join/1` and pins the control plane by a CA
   fingerprint configured with its join token; the data plane is then the HTTP/1.1 client and sends
   `POST /join/v1/join` (body in IF-4, `api/openapi/enroll.yaml`). The control plane redials as a normal edge
   link after issuing the certificate.
4. **`WriteChunks` is a bidirectional stream.** The data plane sends chunks; the control plane sends one
   acknowledgement per sequence number after durable storage. The acknowledgement requirement wins over the
   word "client stream". `TelemetryService.ReportEvents` and `TunnelRegistryService.ReportTunnels` stay client
   streams as specified; telemetry delivery is at-least-once with deduplication on event ID, and the data
   plane closes and reopens the telemetry stream at least every 30 seconds to obtain acknowledgements.
5. **Signed payloads.** `zeroray.common.v1.SignedMessage` carries a payload type, the serialized payload,
   a key ID, an Ed25519 signature over `"zeroray.signed.v1" || 0x00 || payload_type || 0x00 || payload`, and
   the signer certificate chain. The signer is the grant signing key (PKCS#11, section 5.14), certified by the
   internal component CA at every rotation with the URI SAN `spiffe://zeroray/signer/grant` and
   id-kp-documentSigning (RFC 9336, 1.3.6.1.5.5.7.3.36) as its only extended key usage, without serverAuth
   or clientAuth. The signer is therefore a separate SPIFFE role that no TLS endpoint accepts
   (`internal/platform/mtls` rejects it as a peer; `mtls.VerifySigner` verifies it), and a TLS certificate
   cannot sign. Control plane replicas present `spiffe://zeroray/controlplane/<replica>` on TLS links and
   are pinned by role, since peers cannot know replica names in advance (IF-4 `controlplane_id_prefix`).
   Rays anchor trust in the CA bundle from enrollment (IF-4), so the first configuration is verifiable
   without trust on first use, and a compromised data plane cannot forge configuration or connection
   parameters (NFR-SEC-03). Configuration replay is prevented by monotonic revisions. If WS11 prefers a
   separate configuration signing key, that is an additive change to this decision, not to the wire format.
6. **Recording key wrapping.** For every `OpenRecording` the data plane generates an X25519 key pair and sends
   the public key; the control plane returns the 32-byte per-recording key sealed with HPKE (RFC 9180, base
   mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM; Go `crypto/hpke`), info
   `"zeroray/recording-key/v1"` followed by the 16 raw bytes of the recording ID. Chunk encryption (nonce
   derived from the sequence number, sequence from 0, additional data) follows `api/spec/recording.md`.
7. **Control stream and extra messages.** The control stream is the first yamux stream the ray opens
   (ID 1). Framing is a 4-byte big-endian length followed by the message; maximum 4 MiB on the control stream
   and 64 KiB for data stream headers. IF-3 adds `HelloAck` (version selection), `Events` (ray audit
   events) and `Close` (close reason) to the messages the specification lists, inside the `ControlMessage`
   envelope. The data stream answer is a `StreamOpenResult` envelope with `StreamAccept` or `StreamReject`.
8. **Other additions.** The configuration snapshot also carries the public part of identity providers (for the
   portal login options, IF-6) and edge settings (base domain, hostnames, degraded-mode limit, recording
   notice texts). The portal session secret is called `session_token` everywhere; `session_id` always names
   the session record UUID, which may be logged. Revocations name sessions by `session_token_sha256`, since
   the control plane stores only hashes (section 8.2). The data plane view of applications omits credentials and anything the data plane
   could dial; only the signed ray configuration carries targets (section 8.4). *Amendment (ADR-0087, #367,
   #368):* `HttpOptions` carries the upstream `Host` value and the target port, used only to rewrite requests
   and responses, never to dial.
9. **Stored credentials sealed to rays.** With every CSR (IF-4 enroll and renew) a ray generates
   a P-256 credential key pair and proves possession with an ECDSA signature over a domain label, the public
   key and SHA-256 of the CSR, made by the CSR key on enroll and by the current certificate key on renew; the
   renew proof also covers that certificate's serial number, and the control plane accepts renewal only from
   the newest certificate issued to the ray, so a replayed proof cannot roll the credential key back.
   For
   each `Authorize` and `RenewGrant` of a stored-credential application the control plane encrypts
   `RemoteCredentials` once with AES-256-GCM under a fresh content key and seals that key with HPKE (RFC 9180
   base mode, DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM; Go `crypto/hpke`) to the current credential
   key of every non-revoked ray of the group (`SealedCredentials`). Both layers bind the grant `jti`
   and the application ID, and each recipient copy also binds the ray ID. The hybrid form costs about
   140 bytes per ray, which keeps `StreamOpen` within its 64 KiB limit; sealing the whole credential
   message per ray was rejected for size. P-256 rather than X25519 keeps every ray key on one
   curve family that FIPS-oriented deployments accept. A ray that has no openable copy rejects with
   `STREAM_REJECT_CODE_CREDENTIALS_UNAVAILABLE`, and the data plane re-authorizes once. Details:
   `api/spec/remote-channel.md` section 6.1 and the vector in `api/spec/testdata/remote-credentials/`.
   Sealing does not protect against a data plane that is already compromised when a ray enrolls: it
   can complete the enrollment with its own rogue ray key pair and later open credentials sealed to it
   (the residual risk of section 8.4); this is detectable, because the real ray's single-use token is
   then already used and its enrollment fails and is audited.

## Consequences

- WS1 and WS4 implement the two halves of the reversed link with the standard gRPC library; no fork or custom
  HTTP/2 code is needed, and interceptors and peer-identity checks work unchanged.
- WS11 must issue the signer certificate for the grant key at every rotation with the URI SAN
  `spiffe://zeroray/signer/grant` and only the id-kp-documentSigning extended key usage, and publish both
  keys with their validity windows in the configuration; rays must verify chains against the
  enrollment CA bundle with `mtls.VerifySigner` or equivalent checks.
- WS11 stores each ray's credential public key with the certificate issued for it and verifies the
  possession proof; WS3 seals stored credentials at every `Authorize` and `RenewGrant`; WS5 and WS6 open them
  in the ray and keep credential private keys until their certificate expires; WS4 implements the
  ray preference and the single re-authorization on `CREDENTIALS_UNAVAILABLE`.
- WS6 and WS9 use the HPKE-sealed key and the chunk format of `api/spec/recording.md`; the data plane needs Go's
  `crypto/hpke` (standard library, no new dependency).
- A ray that renewed its certificate after a grant was issued may receive parameters sealed to its
  previous credential key; it opens them because it keeps that key until the old certificate expires.
- Revisit decision 4 if WS9 needs per-batch acknowledgements for telemetry; making `ReportEvents`
  bidirectional is a breaking change and needs the contract-change process.
