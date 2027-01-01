# Data plane edge (WS4)

Package `edge` is the internet-facing part of the data plane: TLS termination on the public listener, the
portal host and the Portal API (IF-6), application hostnames with the policy enforcement point, the edge link
to the control plane (IF-2, ADR-0003) and the IF-4 enrollment relay. Package `../httpproxy` is the reverse
proxy into tunnel streams.

| File | Purpose |
| --- | --- |
| `edge.go` | `Edge`, public listener, routing by `Host`, certificate selection |
| `linklistener.go`, `links.go`, `identity.go`, `rootswitch.go` | Edge link listener (8443), join, replica identity and renewal (early after a component CA root switch, FR-CRT-05), gRPC over accepted links |
| `watch.go`, `config.go` | `WatchConfig` and `WatchRevocations` loops, materialized configuration |
| `pep.go` | Access grants per session and application, renewal, revocation, degraded mode; a client context change drops the session's grants (`context_changed`, section 7.5) |
| `portal.go`, `session.go`, `seal.go` | Portal API, cookies, CSRF, handoff tickets (ADR-0022) |
| `accessrequests.go` | Time-limited access requests (ADR-0069): the four IF-6 operations relayed to the Edge API `AccessRequestService` |
| `handoff.go` | Handoff binding cookie on application hosts, sealed login state (ADR-0043) |
| `apphost.go` | Application hostnames, reserved `/.zeroray/` paths, built-in denied and error pages, the public origin for redirect rewriting (ADR-0087) |
| `enroll.go` | IF-4 enrollment and renewal relay on the tunnel hostname |
| `tunnels.go` | `TunnelServer` interface implemented by WS5 |
| `remote.go` | Mounts the WS6 IF-7 remote session channel (`../remote`) on the portal host under `/remote/v1/` |
| `events.go` | The data plane's own audit events to `TelemetryService.ReportEvents`, at least once |
| `proxyproto.go` | PROXY protocol v1 and v2 from trusted load balancers on the public listener |
| `peer.go` | Peer relay between replicas on port 8444 (ADR-0039): `PeerListener` and the relaying `TunnelServer` |

## Configuration of `cmd/dataplane`

| Key | Environment variable | Meaning |
| --- | --- | --- |
| `server.listen_addr` | `ZERORAY_SERVER_LISTEN_ADDR` | Public listener (443) |
| `server.tls.cert_file`, `key_file` | `ZERORAY_SERVER_TLS_*` | Fallback certificate for names the configuration does not cover |
| `server.self_signed` | `ZERORAY_SERVER_SELF_SIGNED` | Self-signed fallback for development |
| `edge.listen_addr` | `ZERORAY_EDGE_LISTEN_ADDR` | Edge link listener (8443) |
| `edge.replica` | `ZERORAY_EDGE_REPLICA` | Replica name in the data plane identity |
| `edge.tls.*` | `ZERORAY_EDGE_TLS_*` | Where the joined identity (certificate, key, CA) is stored |
| `edge.join_token` | `ZERORAY_EDGE_JOIN_TOKEN` | One-time join token; pass it through a secret |
| `edge.join_ca_fingerprint` | `ZERORAY_EDGE_JOIN_CA_FINGERPRINT` | SHA-256 of the control plane CA certificate, hex |
| `server.proxy_protocol.trusted_cidrs` | `ZERORAY_SERVER_PROXY_PROTOCOL_TRUSTED_CIDRS` | Addresses or prefixes of proxies that add a PROXY protocol header to every connection (comma separated in the environment); empty by default and with K3s ServiceLB |
| `edge.peer_listen_addr` | `ZERORAY_EDGE_PEER_LISTEN_ADDR` | Peer relay listener, `:8444` (ADR-0039); enables the peer relay, requires `edge.listen_addr` |

Handoff tickets are bound to the launching browser (FR-IDN-05, ADR-0043). An application host without a valid application cookie sets `__Host-zeroray-handoff`, or reuses a well-formed one, and sends its SHA-256 as `binding` to `/auth/start`. Without a portal session the binding is sealed into the login cookie together with the control plane's browser binding, and `/auth/callback` returns to `/auth/start` with it. The ticket seals the binding. `/.zeroray/auth` consumes the ticket first and sets the application cookie only when the request's handoff cookie matches; otherwise it redirects to the error page with `handoff_binding_mismatch`. `:launch` returns the application URL, so every handoff starts at the application host.

`GET /.zeroray/login` on an application host starts a handoff on request, also when the browser already holds a valid application cookie (FR-IDN-04, ADR-0065). It is rate limited like `/auth/start`, sets or reuses the handoff cookie, replaces a `return_to` that is not a local path with `/`, and redirects to `/auth/start` with `return_to=https://<host><path>`, the binding and, when given, `prompt=login`. Any other `prompt` value redirects to `/.zeroray/error?code=prompt_invalid`. It keeps the application cookie; the application session ends with the previous portal session when the new login replaces it. The denied page for reason `second_factor_required` links here with `prompt=login`.

`GET /.zeroray/portal` on an application host redirects to the portal launcher `https://<portal host>/` (IF-6 appHostPortal, FR-ACC-01). Unlike `/.zeroray/logout` it sets and clears no cookie and leaves the portal session alone (FR-IDN-06); it ignores any query, so the target is always the launcher and it cannot serve as an open redirect. It carries the same security headers as the other reserved paths. The denied and error pages link here for "Back to applications".

Time-limited access requests (FR-POL-08 to FR-POL-10, priority L, ADR-0069): `GET /requestable-applications`, `GET /access-requests`, `POST /access-requests` and `POST /access-requests/{id}:cancel` need the portal session cookie; the two POSTs also need the CSRF header. The data plane checks the creation body against the IF-6 schema first (400 `invalid_body` for a body that is not JSON, 422 `validation_failed` for a schema violation, so validation is the first step of the refusal order) and leaves eligibility, the 15 minute minimum, whole minutes and the application's maximum to the control plane, whose refusals map to 404 `not_found`, 409 `access_active`, `request_pending`, `access_allowed` and 422 `duration_out_of_range`. On cancel, Edge API `NOT_FOUND` (also another user's request) answers 404 and `FAILED_PRECONDITION` 409 `request_not_pending`. `GET /applications` passes `temporary_access_until` through. The PEP never calls `RenewGrant` before a grant's `renew_after`, so a capped grant (`renew_after` equal to its expiry) is renewed once, at its end (`api/spec/access-grant.md` section 2.3).

Rate limits are per client IP for login, launch, enrollment and access request creation and cancellation, per session for control plane decisions, and per user for control plane decisions (shared by all sessions of the user, including the remote channel's `Authorize`; grant renewals are paced by `renew_after` and not limited) and access request creation. Each is a token bucket: 5 requests per second with a burst of 30, except the per-user decision limit of 10 per second with a burst of 60, so one session meets its own limit first. The buckets live in each replica's memory, so the limits are per replica (section 8.3). Refusals answer 429 with `Retry-After`. Portal and application host refusals are audited as `auth.lockout` events (section 8.3, FR-AUD-01): the first refusal for a key, then at most one per key and 60 s window, however the client paces its requests. The actor is the user (with `session_id`) when the session is known, otherwise the data plane as `system` actor with the replica name as ID. `details.scope` is `client_ip` (with `details.path`, the request path), `session` (with `details.operation`, `authorize`) or `user` (with `details.operation`, `authorize` or `create_access_request`); `limit_per_second`, `burst` and `window_seconds` describe the limit. `/enroll/v1/enroll` and `/enroll/v1/renew` on the tunnel hostname have their own bucket per endpoint and client IP; their lockouts are audited as `system.lockout` (audit-cef-mapping.md section 3), once per endpoint, client IP and 60 s window, with the client IP as `external` actor and `source.ip` (the renewing ray's certificate is checked by the control plane, not here, so it does not name the actor), `details.endpoint` (`enroll` or `renew`), `details.retry_after_s` and `details.attempts` (the failed requests of the client to the endpoint in the current fixed 60 s window, refusals of the limiter included; granted requests that succeed do not count). Each endpoint and the portal have separate buckets, so one client IP gets the allowance once for each (ADR-0014 decision 8). `/join` is served by the control plane, not the data plane. The control plane has its own, stricter per-IP limit for `/enroll` and `/join` and audits its own refusals as `system.lockout` with component `controlplane`; each plane audits only its own refusals, so a client that exhausts both limits within one window yields one event from each.
The client IP is the connection's source address, or, from a peer in `server.proxy_protocol.trusted_cidrs`,
the source address of its PROXY protocol header (versions 1 and 2, `proxyproto.go`). A trusted peer must send
the header on every connection (a `LOCAL` or `UNKNOWN` header keeps the peer address, for health checks);
headers from other peers are never parsed, so clients cannot choose their own address.

List only proxies that add the header to every connection, for example the addresses of an external load
balancer with PROXY protocol turned on. Never list a NAT or forwarding hop or a range shared with clients or
workloads: such a peer passes the client's own bytes through, so a client could send its own header and choose
its client IP, bypassing per-IP rate limits (section 8.3) and `ip_range` or `country` rules (FR-POL-02).
K3s ServiceLB (klipper-lb) forwards with DNAT and never adds a header, so with ServiceLB `trusted_cidrs` stays
empty and the service uses `externalTrafficPolicy: Local` to keep the client source address; otherwise all
clients share one bucket. Prefixes that cover every address (`0.0.0.0/0`, `::/0`) are refused at startup.
Version 2 headers are limited to 1 KiB of addresses and TLVs; turn off large vendor TLVs on the balancer.

Server-sent events are flushed as the target writes them, and request bodies of unknown length stream through
without buffering, over HTTP/1.1 (chunked) and HTTP/2 on the browser side (`streaming_test.go`; the 1 GiB
upload runs in builds without the race detector, 128 MiB with it). Server certificates from the configuration
and from the static certificate files are picked per handshake, so a configuration delta or a rotated file
(checked every 10 seconds) reaches new connections without a restart (`certreload_test.go`).

Grant verification (IF-5 `access-grant.md` section 3, data plane use): every grant from `Authorize` and
`RenewGrant` is verified with the shared verifier in `internal/policy/grant` before it is cached, and again
before it is sent to a ray. The keys come from the snapshot's `grant_keys`. The allow-list is the
enabled applications and their ray groups, and the revocations are the ones from `WatchRevocations`.
Without keys every grant is refused. The IF-7 remote channel gets the same check: its Access client verifies every grant in an
`Authorize` or `RenewGrant` answer and turns a grant that fails into a `DENY_REASON_ERROR` denial (4403).

Revocation window (issue #439): after an administrator change the control plane revokes a user or
application scope with `revoked_at` = commit time rounded up to the second plus 2 seconds (`access-grant.md`
section 3, ADR-0010), so a fresh grant issued in those seconds is covered too and refused. Such a grant "is
simply authorized again": when only user or application scopes cover a grant from `Authorize`, the PEP (and
the remote channel's Access client) waits until the control plane issues grants with an `iat` after
`revoked_at` (the next whole second, plus 500 ms) and asks again, within 6 seconds counted from the first
refusal; the request waits instead of ending on `/.zeroray/denied?reason=error`. The remote channel's
pending loop (`internal/dataplane/remote/relay.go`) checks its `PendingWait` deadline only between
`Authorize` calls, so a channel can wait up to one such budget past `PendingWait` before it ends. A session scope, a `jti` entry, or
a window that would end past that budget still becomes `DENY_REASON_ERROR` at once
(`scopewindow_internal_test.go`). Renewals are not retried: a refused renewal drops the entry, and the
next request authorizes again with this rule.

Degraded mode (NFR-HA-02, #54, ADR-0042): only when the control plane cannot be reached (transport failure, or
the decision or renewal call's own timeout), a session that already holds a grant for the application keeps
being served from the cached grant after it expires, with the same client context, asking the control plane
again at most every 5 seconds. New tunnel streams may carry the expired grant. The window is the grant's
verified grace period, `exp + dgr + 30 s`; `degraded_mode_max` may shorten it but never extend it. The shared
verifier is asked with grace allowed only in this state. The ray (WS5) applies its own condition: its
newest signed configuration must not be newer than `exp`. Sessions without a grant, new logins and changed
client contexts fail closed. Any answer from the control plane, to any session, ends degraded use of every
cached grant. An error answer (throttling, internal error) and a refusal by the local per-session decision
limiter never allow grace. An expired grant is then neither served nor sent, so a data plane that reaches the
control plane never sends a grant past its `exp`. Revocations still close degraded entries at once.

`/readyz` runs the checks of observability.md section 2.2: `config` fails until the first configuration
snapshot is applied and again once the replica has had no edge link for 5 minutes; `tls` fails while there is
no server certificate for the portal host (it checks that one is loaded, not its validity: an expired
certificate still passes; certificate expiry is monitored through WS11's metrics and alerts). The public listener answers 503 until the first snapshot.

`Options.Metrics` registers the whole data plane metric set (`metrics.NewDataPlane`, observability.md section
3.4), returned by `Edge.Metrics`. The edge counts portal and application requests by status, the added proxy
latency up to the hand-off to the tunnel transport, open tunnel streams by type and `StreamReject` codes, and
hands the `remote_*` collectors to the WS6 channel. `cmd/dataplane` refreshes `edge_connected`, `tunnels` by
ray group and the replica certificate expiry every 5 seconds.

## Integration notes

- The control plane (WS1) dials the edge listener with ALPN `zeroray-edge/1` and sends PINGs every
  15 seconds, so its gRPC server needs a keepalive enforcement policy with `MinTime` of 15 seconds or less.
  On the join connection (ALPN `zeroray-join/1`) it must send its CA certificate in the chain.
- The portal build (WS8, `web/portal`) is mounted through `Options.Portal` as described in ADR-0022 by `cmd/dataplane`; a binary built without the portal build answers 503 on the portal host (ADR-0011). The edge's own placeholder, denied and error pages remain for embedders that pass no `Options.Portal`.
- The tunnel server (WS5, `internal/dataplane/tunnelserver`) is passed as `Options.Tunnels`; `cmd/dataplane` runs its `Run` loop, which reports tunnels and relays ray events over the edge link pool.
- The remote session channel (WS6, `internal/dataplane/remote`) is built by `edge.New` from the edge's own
  collaborators: the portal session cookie, the request context, the current configuration (enabled remote
  applications only), the Edge API clients, `TunnelServer.OpenStream`, the per-IP rate limiter and the audit
  event reporter. Every `WatchRevocations` batch is applied to the open channels, and on shutdown they close
  with 1001 before the HTTP server stops; the audit reporter waits up to 10 seconds for their handlers to
  return, so their `access.session_end` events are in its final flush. `edge.Shutdown` closes the control plane links only after all
  components have returned, so that flush and the recordings' last calls still reach the control plane.
- Audit events of the data plane itself (today those of the remote channel) go on their own
  `ReportEvents` stream, opened only while events are pending and closed every 30 seconds for the
  acknowledgement (ADR-0003 decision 4). Unacknowledged batches are retransmitted; the buffer holds at most
  10,000 events, and an event that violates IF-8 is dropped with an error log instead of blocking the stream.
- Peer relay (ADR-0039, NFR-HA-01): with `edge.peer_listen_addr` set, a stream for a ray group this
  replica has no tunnel to (the WS5 tunnel server returns an error, not a ray reject) goes to the
  least-loaded replica that the tunnel map shows with a ready or degraded tunnel to the group, over mutual TLS
  with the replica identities (ALPN `zeroray-peer/1`), refused until the first configuration with a trust
  bundle is loaded. The peer serves it from its own tunnels only. The
  control plane advertises the dialed edge link address with port 8444 (ADR-0017), so the listener must use
  port 8444 and the chart must allow 8444 between replicas (WS12).
