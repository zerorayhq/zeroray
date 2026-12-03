# IF-2 Edge API (`zeroray.edge.v1`)

The Edge API connects the data plane in the DMZ with the control plane in the management network
(specification sections 4.1, 5.1, 5.4, 5.13, 6.2, 6.10). It includes the IF-10 `RecordingService`.

| Service | RPCs | File |
| --- | --- | --- |
| `AuthService` | `StartLogin`, `CompleteLogin`, `GetSession`, `Logout` | `auth.proto` |
| `AccessService` | `ListApplications`, `Authorize`, `RenewGrant`, `WatchRevocations` (server stream) | `access.proto` |
| `ConfigService` | `WatchConfig` (server stream) | `config.proto` |
| `TunnelRegistryService` | `ReportTunnels` (client stream) | `tunnel_registry.proto` |
| `EnrollmentService` | `Enroll`, `RenewCertificate` (relay target for IF-4, rays), `RenewDataplaneCertificate` (the data plane's own certificate) | `enrollment.proto` |
| `TelemetryService` | `ReportEvents` (client stream) | `telemetry.proto` |
| `RecordingService` | `OpenRecording`, `WriteChunks` (bidirectional stream), `CloseRecording` | `recording.proto` |
| `AccessRequestService` | `ListRequestableApplications`, `CreateAccessRequest`, `ListAccessRequests`, `CancelAccessRequest` (priority L, ADR-0069) | `access_request.proto` |

Shared messages (`RequestContext`, `User`, `Session`, `RecordingMode`) are in `types.proto`.

## The reversed edge link

No connection is opened from the DMZ into the management network (NFR-SEC-05). The control plane therefore
opens the TCP connection, and the data plane is the gRPC client on it. The full decision is
[ADR-0003](../../../../../docs/adr/0003-edge-link-reversed-grpc.md); in short:

1. **Discovery.** Every control plane replica resolves the configured data plane DNS name to all data plane
   replicas and keeps one edge link per replica, reconnecting with exponential backoff and jitter
   (section 5.13).
2. **TCP and TLS.** The control plane dials the data plane on TCP 8443. The data plane is the **TLS server**
   and the control plane the **TLS client**; both present internal-CA certificates (TLS 1.3 only, mutual
   authentication, NFR-SEC-01). The data plane presents `spiffe://zeroray/dataplane/<replica>` and pins the
   control plane by role: any `spiffe://zeroray/controlplane/<replica>` identity is accepted, because the data
   plane cannot know replica names in advance; the control plane checks the data plane identity against the
   replica it dialed. The grant signer identity `spiffe://zeroray/signer/grant` is never accepted on a TLS
   link (ADR-0003 decision 5). ALPN is `zeroray-edge/1`.
3. **Role swap.** On the established TLS connection the roles of HTTP/2 are reversed: the data plane is the
   **gRPC client** and sends the HTTP/2 client preface, the control plane is the **gRPC server**. One TLS
   connection carries exactly one HTTP/2 connection; no extra multiplexing layer is used.
4. **Several links.** With two control plane replicas each data plane replica holds two links. The data
   plane may send any RPC over any healthy link; streams (`WatchConfig`, `WatchRevocations`, `ReportTunnels`,
   `ReportEvents`) run on one link at a time and move to another link when theirs breaks.
5. **Peer identity.** The control plane identifies the calling replica only from the TLS peer certificate of
   the link, never from a request field.
6. **Keepalive.** The data plane sends HTTP/2 PING every 15 seconds and closes a link after 45 seconds
   without an answer; the control plane then redials.

## Data plane join

A data plane replica without a certificate is bootstrapped with a reusable data plane join token (sections 5.13, 6.10,
WS11), on the same 8443 listener and with the same reversed direction:

1. The control plane dials a replica that has not joined. The replica serves TLS with a temporary self-signed
   certificate and offers only ALPN `zeroray-join/1`; the control plane presents its internal-CA
   certificate, which the replica verifies against the CA fingerprint configured together with its join
   token (the token alone is not a trust anchor for the control plane).
2. Over that connection the **data plane** is the HTTP/1.1 client and sends `POST /join/v1/join` with its join
   token, a CSR (ECDSA P-256) and its replica name. The control plane validates the single-use token and
   answers with the certificate chain (7 days, section 8.2) and the CA bundle.
3. The control plane closes the connection and redials; from now on the link is a normal edge link.

The JSON bodies of `POST /join/v1/join` belong to IF-4 and are specified in `api/openapi/enroll.yaml`
together with the ray enrollment endpoints.

## Certificate renewal

- **Data plane.** A joined replica renews its own certificate at two thirds of its lifetime with
  `EnrollmentService.RenewDataplaneCertificate`, sending only a new CSR. The control plane authenticates the
  replica by the certificate it presented on this edge link (`spiffe://zeroray/dataplane/<replica>`),
  copies that identity into the new certificate and accepts only the newest certificate issued to the
  replica. There is no certificate chain or credential key in the request.
- **Ray.** `EnrollmentService.RenewCertificate` relays IF-4 `POST /enroll/v1/renew` only. The edge link
  peer is the relaying data plane; the ray is identified by the relayed `client_certificate_chain` and
  proven by `credential_key_proof`, which covers the serial number of the leaf being renewed. The control
  plane accepts only the ray's newest certificate, so neither an older certificate nor a replayed
  request can roll its credential key back.

## Error model

RPCs fail with gRPC status codes; each RPC comment lists the codes it uses. Decisions are not errors:
`Authorize` and `RenewGrant` return a `Decision` with either a grant or a `Denial` and its `DenyReason`;
`CreateAccessRequest` returns either the request or an `AccessRequestRefusal`.
`UNAVAILABLE` and `DEADLINE_EXCEEDED` are the only codes a data plane retries. While the control plane is
unreachable the data plane serves cached grants until expiry and then in degraded mode for at most
`EdgeSettings.degraded_mode_max` (NFR-HA-02); new logins fail closed.

## Secrets on the link

The data plane never receives IdP client secrets, IdP tokens, refresh tokens or stored target credentials in
plain text (remote connection parameters carry them only as `SealedCredentials`, which only rays open;
`api/spec/remote-channel.md` section 6.1). It does receive: opaque session tokens (`session_token`), access
grants, server certificate private keys in `ConfigSnapshot` (section 5.14) and sealed recording keys. It keeps
these in memory only and must not log them. The field name `session_token` always means the secret held in the
portal cookie; `session_id` always means the session record UUID, which may be logged. Revocations name a
session by `session_token_sha256`, never by the token itself.
