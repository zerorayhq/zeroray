# Observability convention

- **Contract:** shared convention referenced from section 6 of the specification (owner WS10)
- **Parties:** every binary (control plane, data plane, ray); WS0 `internal/platform` (logging,
  telemetry registry, health), WS10 metric definitions in `internal/platform/metrics/`, Zabbix template and
  dashboards
- **Requirements:** FR-MON-01, FR-MON-02, FR-MON-03, FR-ADM-04, NFR-OPS-02, section 5.11

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 1. Observability listener

Every binary serves its observability endpoints on a listener separate from its service ports, configured as
`observability.listen_addr`. The listener needs no authentication and returns nothing secret. Its transport
follows NFR-SEC-01 (ADR-0008):

- **Default: loopback, plain HTTP.** `observability.listen_addr` defaults to `127.0.0.1:9090`, so nothing
  leaves the host or pod.
- **Any other address requires TLS.** A binary refuses to start when `observability.listen_addr` is not a
  literal loopback IP (`:9090`, `0.0.0.0:9090`, a pod IP, any host name, including `localhost`) and `observability.tls.cert_file` and
  `observability.tls.key_file` are not set. The listener then speaks only TLS 1.3, server-authenticated;
  scrapers are not authenticated (`observability.tls.client_ca_file` is rejected). The key is a file
  (for example from a Kubernetes Secret), never a PKCS#11 object, so probes and scrapes cost no token
  operation. The files are re-read when they change.
- **Self-probe.** `<binary> healthcheck` (with the same configuration) requests `/readyz` from its own
  listener and exits 0 when it answers 200. Container images have no HTTP client, so Docker `HEALTHCHECK`
  and Kubernetes exec probes use it. With TLS it accepts exactly the certificate in `cert_file`. A Docker
  `HEALTHCHECK` command gets none of the container's run arguments, so containers pass their configuration
  file through `ZERORAY_CONFIG` and environment variables, never `-config`.
  `<binary> healthcheck -live` requests `/healthz` instead, for Kubernetes liveness probes: it fails only
  when the process cannot serve at all, never because a dependency is down.
- Kubernetes `httpGet` probes use `scheme: HTTPS`, which the kubelet does not verify. Prometheus and the
  Zabbix HTTP agent scrape over HTTPS and trust the certificate's issuer.
- Deployments still restrict who can reach the listener (NetworkPolicy, host firewall).

| Path | Method | Purpose |
| --- | --- | --- |
| `/healthz` | GET | Liveness |
| `/readyz` | GET | Readiness |
| `/metrics` | GET | Prometheus metrics, text exposition format 0.0.4 (OpenMetrics if negotiated) |
| `/status.json` | GET | Control plane only: summary for Zabbix low-level discovery (section 5) |

All JSON responses use `Content-Type: application/json` and `Cache-Control: no-store`.

## 2. Health endpoints

### 2.1 `/healthz` (liveness)

Answers `200` with `{"status":"ok"}` whenever the process can serve HTTP. It runs no dependency checks, so a
failing database or tunnel never makes the orchestrator restart a process that is otherwise healthy.

### 2.2 `/readyz` (readiness)

Runs every registered check (each with a timeout, default 2 seconds) and answers:

| State | HTTP | Body |
| --- | --- | --- |
| all checks pass | `200` | `{"status":"ok","checks":{"<name>":"ok",...}}` |
| any check fails, or the process is shutting down | `503` | `{"status":"unavailable","checks":{"<name>":"<short error text>",...}}` |

During graceful shutdown the check `shutdown` fails first, so load balancers stop sending new work before
connections drain. Error texts are short, contain no secrets, and name the dependency, not the credentials.

Checks per component:

| Component | Check | Passes when |
| --- | --- | --- |
| control plane | `database` | PostgreSQL answers and all migrations are applied |
| control plane | `pkcs11` | A session to the PKCS#11 token is open and the master key handle resolves. The token is queried at most once per 15 seconds; checks in between report the last result |
| control plane | `jobs` | The job runner is running (leadership is not required) |
| data plane | `config` | A configuration snapshot is loaded; after losing every edge link the snapshot counts for 5 minutes (NFR-HA-02), then the check fails |
| data plane | `tls` | A server certificate for the portal host is loaded |
| ray | `tunnel` | At least one tunnel to a data plane is established |
| ray | `config` | A signed configuration from the control plane is loaded |

A component MAY add checks. Readiness never depends on Prometheus or Zabbix being present. A check that is
expensive or touches the PKCS#11 token caches its result (`health.Cached` in `internal/platform/health`),
because `/readyz` and every scrape of `zeroray_<component>_ready` run the checks.

## 3. Metrics

### 3.1 Naming

```text
zeroray_<component>_<name>_<unit>[_total]
```

- `<component>` is `controlplane`, `dataplane`, `ray` or `operator` (the Kubernetes operator, ADR-0085,
  section 3.5). Code shared by several binaries registers its metrics under the component of the binary it
  runs in.
- `<name>` is lowercase `snake_case` describing what is measured, subsystem first (for example
  `http_request_duration`, `tunnel_streams_open`).
- `<unit>` is a base unit, plural: `seconds`, `bytes`, `ratio` (0 to 1), or omitted for counts of things.
  Never milliseconds, kilobytes or percent.
- Counters end in `_total`. Gauges and histograms never do.
- Info metrics end in `_info`, have value 1 and carry the information in labels.
- The only metrics without the `zeroray_` prefix are the standard Go runtime (`go_*`) and process
  (`process_*`) collectors, which every binary registers.

### 3.2 Labels

- Label names are lowercase `snake_case`.
- Label values MUST come from a bounded set. Allowed label names:

  | Label | Values |
  | --- | --- |
  | `method` | HTTP method: `GET`, `HEAD`, `POST`, `PUT`, `DELETE`, `CONNECT`, `OPTIONS`, `TRACE` (RFC 9110) or `PATCH` (RFC 5789); any other method is labelled `other`, so clients cannot create series at will |
  | `route` | Route template as registered, for example `/api/admin/v1/applications/{id}`; never the raw path. Requests that match no operation are labelled `unmatched` |
  | `code` | HTTP status code, or gRPC status code name for `grpc_code` |
  | `grpc_service`, `grpc_method`, `grpc_code` | From the Protobuf definitions |
  | `protocol` | `http`, `rdp`, `vnc`, `ssh`, `telnet` |
  | `stream_type` | `tcp`, `remote` |
  | `outcome` | `success`, `failure`, or a decision `allow`, `deny`, `pending` |
  | `phase` | Phase of a policy decision: `session`, `read`, `evaluate`, `previous_grant`, `sign`, `persist` (ADR-0090) |
  | `reason` | An enumerated reason code from a contract (deny reason, rejection code, close reason), in lower case without the enum prefix, for example `target_unreachable` for `STREAM_REJECT_CODE_TARGET_UNREACHABLE`; a value outside the contract's enum (from a newer or misbehaving peer) is labelled `other` |
  | `rule` | Policy rule type |
  | `opcode` | Guacamole opcode, only from the allow-list of IF-7 plus `other` |
  | `ray_group` | Ray group ID |
  | `endpoint` | Webhook endpoint ID or SIEM destination ID |
  | `check` | Readiness check name |
  | `kind` | Operator only: custom resource kind, `Application`, `AccessPolicy`, `ClusterAccessPolicy`, `RayGroup` |
  | `result` | Operator only: `synced` or a reason of a `Synced` condition that is not true, spelled as the condition reason (CamelCase, for example `PolicyNotAllowed`), so dashboards and `kubectl describe` show the same word (ADR-0085 decision 6) |
  | `role` | Operator only: API token role, `system_administrator` or `policy_administrator` (ADR-0085 decision 7) |
  | `version`, `revision`, `goversion` | Only on `*_build_info` |

- Labels MUST NOT contain user names or IDs, session IDs, request IDs, IP addresses, client hostnames, raw
  URLs or paths, application hostnames of unknown requests, error messages, tokens or any secret.
  Application IDs and names are never labels either (ADR-0077): the recent denials per application are on the
  admin UI dashboard (IF-1 `dashboard`), and allows, denials and sessions per application are in the audit log
  (filter by target).
- A metric in section 3.4 that names its own `reason` values uses only those, plus `other` for a value outside
  them, for example `refused` and `buffer_full` for `zeroray_dataplane_audit_events_dropped_total`.
- No global labels are added by the binaries; Prometheus adds `instance` and `job`.

### 3.3 Histograms

Histograms use classic buckets from these fixed sets, chosen by unit:

| Use | Buckets |
| --- | --- |
| Request and decision latency (seconds) | `0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10` |
| Long durations: sessions, connections (seconds) | `1, 10, 60, 300, 900, 1800, 3600, 7200, 14400, 28800` |
| Sizes (bytes) | `256, 1024, 4096, 16384, 65536, 262144, 1048576, 4194304, 16777216, 67108864` |
| Counts of things (no unit) | `1, 2, 5, 10, 20, 50, 100, 200, 500, 1000` |

The latency set resolves the NFR-PERF-02 (20 ms), NFR-PERF-03 (10 ms, the `evaluate` phase of a decision) and NFR-PERF-04 (50 ms, the whole decision) targets.

### 3.4 Required metrics

Every binary MUST expose the metrics below with exactly these names, types and labels; WS10's test fails on
a missing or undocumented `zeroray_*` metric. Adding a metric means adding it here first (contract
change, additive).

**All components** (`<c>` is the component):

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `zeroray_<c>_build_info` | gauge | `version`, `revision`, `goversion` | Always 1 |
| `zeroray_<c>_ready` | gauge | `check` | 1 when the readiness check passes, else 0 |
| `zeroray_<c>_certificate_expiry_timestamp_seconds` | gauge | none | Unix time when the component's own mTLS certificate expires |

**Control plane:**

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `zeroray_controlplane_http_requests_total` | counter | `method`, `route`, `code` | Admin API and webhook API requests |
| `zeroray_controlplane_http_request_duration_seconds` | histogram | `method`, `route` | Admin API and webhook API latency |
| `zeroray_controlplane_grpc_requests_total` | counter | `grpc_service`, `grpc_method`, `grpc_code` | Edge API calls served |
| `zeroray_controlplane_grpc_request_duration_seconds` | histogram | `grpc_service`, `grpc_method` | Edge API unary latency |
| `zeroray_controlplane_edge_links` | gauge | none | Established edge links to data plane replicas |
| `zeroray_controlplane_policy_decisions_total` | counter | `outcome` | Policy decisions (`allow`, `deny`, `pending`) |
| `zeroray_controlplane_policy_decision_duration_seconds` | histogram | none | Whole decision time without webhook waits (NFR-PERF-04; ADR-0093) |
| `zeroray_controlplane_policy_decision_phase_duration_seconds` | histogram | `phase` | Time of each phase of a decision counted in `policy_decision_duration_seconds` (ADR-0090): `session` resolves the session (IF-2 `GetSession` in process), `read` reads the application, the database clock and the assigned policy (concurrent with `session`), `evaluate` compiles and evaluates the policy with its reads (NFR-PERF-03), `previous_grant` reads the replaced grant of a renewal, `sign` signs the grant, `persist` stores the audit event with the grant record (one commit, ADR-0089 decision 5) or alone for a denial. Phases may overlap and are observed only for the phases a decision runs |
| `zeroray_controlplane_policy_denials_total` | counter | `reason` | Policy decisions with outcome `deny`, by IF-2 deny reason: `policy_denied`, `no_policy`, `policy_invalid`, `application_disabled`, `context_changed`, `error`, `second_factor_required` (second-factor denials, ADR-0065). Pending decisions are not denials |
| `zeroray_controlplane_webhook_calls_total` | counter | `endpoint`, `outcome` | Webhook calls (`success`, `failure`) |
| `zeroray_controlplane_webhook_verdicts_total` | counter | `endpoint`, `outcome` | Verdicts of webhook endpoints (IF-9): `allow` or `deny` answered or pushed, `pending` for a call answered with 202 |
| `zeroray_controlplane_logins_total` | counter | `outcome` | Sign-ins through an identity provider to the portal or the admin UI: a session was created (`success`) or not (`failure`) |
| `zeroray_controlplane_login_failures_total` | counter | `reason` | Failed sign-ins by reason: `invalid_state`, `expired`, `browser_binding_mismatch`, `idp_error`, `missing_code`, `idp_unavailable`, `code_exchange_failed`, `missing_id_token`, `invalid_id_token`, `nonce_mismatch`, `reauthentication_failed`, `tenant_mismatch`, `group_resolution_failed`, `no_admin_role`, `rate_limited`, `internal` |
| `zeroray_controlplane_access_requests_total` | counter | `reason` | Access request changes (ADR-0069): `created`, `approved`, `rejected`, `cancelled`, `expired` |
| `zeroray_controlplane_temporary_grants_total` | counter | `reason` | Temporary grant changes (ADR-0069): `issued`, `revoked`, `expired` |
| `zeroray_controlplane_grants_issued_total` | counter | none | Access grants signed |
| `zeroray_controlplane_revocations_total` | counter | `reason` | Revocations pushed |
| `zeroray_controlplane_sessions_active` | gauge | none | Active user sessions |
| `zeroray_controlplane_rays` | gauge | `ray_group`, `outcome` | Rays per group by state (`success` = online, `failure` = offline) |
| `zeroray_controlplane_audit_events_total` | counter | `outcome` | Events appended (`success`) or rejected as invalid (`failure`) |
| `zeroray_controlplane_siem_backlog_events` | gauge | `endpoint` | Events not yet delivered per SIEM destination |
| `zeroray_controlplane_recordings_active` | gauge | none | Recordings open |
| `zeroray_controlplane_recording_bytes_total` | counter | none | Ciphertext bytes stored |
| `zeroray_controlplane_recording_integrity_failures_total` | counter | none | Recording integrity check failures on replay, stream or export (hash, chunk list or GCM authentication mismatch) |
| `zeroray_controlplane_issues_open` | gauge | none | Open dashboard issues |
| `zeroray_controlplane_db_pool_acquires_total` | counter | none | Successful connection acquires from the control plane's database pool (#409) |
| `zeroray_controlplane_db_pool_acquire_seconds_total` | counter | none | Total time of those acquires, waits included |
| `zeroray_controlplane_db_pool_empty_acquires_total` | counter | none | Successful acquires that waited because no connection was idle |
| `zeroray_controlplane_db_pool_empty_acquire_wait_seconds_total` | counter | none | Total time acquires waited because no connection was idle |
| `zeroray_controlplane_db_pool_canceled_acquires_total` | counter | none | Acquires that ended with their context before getting a connection |
| `zeroray_controlplane_db_pool_acquired_connections` | gauge | none | Pool connections in use |
| `zeroray_controlplane_db_pool_idle_connections` | gauge | none | Idle pool connections |
| `zeroray_controlplane_db_pool_constructing_connections` | gauge | none | Pool connections being opened |
| `zeroray_controlplane_db_pool_connections` | gauge | none | Open pool connections: acquired, idle and constructing |
| `zeroray_controlplane_db_pool_max_connections` | gauge | none | Largest number of connections the pool opens. The `db_pool_*` metrics are read from the pool at scrape time and appear only when `database.url` is set |
| `zeroray_controlplane_audit_group_commit_events` | histogram | none | Audit events per committed group transaction of the audit store (ADR-0089 decision 5, #409); failed transactions are not observed; count buckets of section 3.3 |
| `zeroray_controlplane_audit_group_commit_queue_wait_seconds` | histogram | none | Time each audit append waited in the group commit queue until its group transaction started |
| `zeroray_controlplane_audit_group_commit_duration_seconds` | histogram | none | Time of one committed group transaction: acquiring a pool connection, the chain lock, the inserts and the commit; failed transactions are not observed |

**Data plane:**

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `zeroray_dataplane_http_requests_total` | counter | `protocol`, `code` | Proxied application requests and portal requests (`code` is the status sent to the browser) |
| `zeroray_dataplane_http_request_duration_seconds` | histogram | none | Added proxy latency up to the first upstream byte, excluding upstream time (NFR-PERF-02) |
| `zeroray_dataplane_edge_connected` | gauge | none | 1 while at least one edge link is up |
| `zeroray_dataplane_tunnels` | gauge | `ray_group` | Ray tunnels held by this replica |
| `zeroray_dataplane_streams_open` | gauge | `stream_type` | Open tunnel streams |
| `zeroray_dataplane_stream_rejects_total` | counter | `reason` | `StreamReject` answers by code |
| `zeroray_dataplane_remote_sessions` | gauge | `protocol` | Open IF-7 channels |
| `zeroray_dataplane_remote_closes_total` | counter | `reason` | IF-7 channels closed, by close reason |
| `zeroray_dataplane_remote_instructions_dropped_total` | counter | `opcode` | Browser or server instructions dropped by the IF-7 filter |
| `zeroray_dataplane_grant_renewals_total` | counter | `outcome` | `RenewGrant` results |
| `zeroray_dataplane_recording_chunks_total` | counter | `outcome` | Chunks acknowledged (`success`) or failed (`failure`) |
| `zeroray_dataplane_audit_events_dropped_total` | counter | `reason` | Audit events dropped: `refused` (the control plane refused the event) or `buffer_full` (the pending buffer was full) |

**Ray:**

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `zeroray_ray_tunnels` | gauge | none | Established tunnels |
| `zeroray_ray_streams_open` | gauge | `stream_type` | Open streams |
| `zeroray_ray_stream_rejects_total` | counter | `reason` | Streams rejected (IF-5 rejection codes and IF-3 reject codes) |
| `zeroray_ray_grace_streams_total` | counter | `stream_type` | Streams accepted with a grant in its degraded grace period (IF-5 section 2.3, ADR-0042) |
| `zeroray_ray_target_dial_duration_seconds` | histogram | `protocol` | Time to connect to a target |
| `zeroray_ray_target_dial_failures_total` | counter | `protocol` | Failed target connections |
| `zeroray_ray_stream_bytes_total` | counter | `stream_type` | Bytes copied in both directions |
| `zeroray_ray_config_revision` | gauge | none | Revision number of the loaded signed configuration |

### 3.5 Operator metrics

The Kubernetes operator (ADR-0085, amendments of 2026-12-19, item 9) runs inside the user's cluster as its
own binary. It exposes `zeroray_operator_build_info` and `zeroray_operator_ready{check}` as in section 3.4,
the Go and process collectors, and the metrics below. It has no mTLS certificate of its own, so it does not
expose `zeroray_operator_certificate_expiry_timestamp_seconds`. The conformance check of section 3.4 covers
the three binaries of `internal/platform/metrics`; the operator's own tests check this table. Adding an
operator metric means adding it here first (contract change, additive).

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `zeroray_operator_reconciles_total` | counter | `kind`, `result` | Reconciles by result |
| `zeroray_operator_drift_corrections_total` | counter | `kind` | Merge patches that corrected a change made outside the operator |
| `zeroray_operator_released_resources_total` | counter | `kind`, `reason` | Resources left in ZeroRay when their custom resource was deleted: `retained` (the Retain deletion policy cleared the marker), `claimed_elsewhere` (the marker named another tool or id), `marker_cleared` (the marker had been cleared) |
| `zeroray_operator_api_token_expiry_timestamp_seconds` | gauge | `role` | Unix time when the operator's API token expires; absent while unknown |

## 4. Logging

Every binary writes one JSON object per line to stdout (FR-MON-01), using Go's `log/slog` JSON handler
through `internal/platform/logging`.

| Field | Required | Value |
| --- | --- | --- |
| `time` | yes | RFC 3339 with fractional seconds |
| `level` | yes | `DEBUG`, `INFO`, `WARN` or `ERROR` |
| `msg` | yes | Short English message, constant per call site (no interpolated values) |
| `component` | yes | `controlplane`, `dataplane` or `ray` |
| `request_id` | when known | Request ID (section 4.1) |
| `session_id` | when known | Session record ID, never the session secret or cookie |
| `user_id` | when known | ZeroRay user UUID |
| `application_id` | when known | Application UUID |
| `ray_id`, `ray_group` | when known | Ray and group IDs |
| `channel_id` | when known | IF-7 channel ID |
| `recording_id` | when known | IF-10 recording ID |
| `grant_jti` | when known | Access grant ID (never the token) |
| `error` | on errors | Error text |
| `duration_seconds` | optional | Duration of the logged operation |

Further attributes are allowed with `snake_case` keys. A field with one of these names always means what this
table says.

### 4.1 Request ID

- HTTP carries it in `X-Request-ID`, gRPC in the metadata key `x-request-id`, IF-3 streams in the
  `StreamOpen.request_id` field.
- A request ID is an opaque token of 1 to 128 characters from `A-Z a-z 0-9 . _ : -`
  (`^[A-Za-z0-9._:-]{1,128}$`, `RequestId` in the OpenAPI contracts, ADR-0005). Consumers never parse it.
- The first ZeroRay component that sees a request generates the ID as a UUIDv7. It adopts an incoming
  `X-Request-ID` only when the request arrived through a proxy the operator configured as trusted and the
  value matches the pattern (`logging.TrustedMiddleware`); otherwise it replaces the value, so an untrusted
  client cannot inject or collide request IDs.
- Every component forwards it on every call it makes for the request and logs it on every record of the
  request. Audit events carry it as `request_id`.

### 4.2 Secrets

- Logs MUST NOT contain secrets: passwords, tokens (including access grants, enrollment and join tokens,
  API tokens), session secrets and cookies, private keys, PKCS#11 PINs, IdP client secrets, HMAC secrets,
  target credentials, recording keys, or remote-session instruction arguments.
- `internal/platform/logging` replaces the value of attributes with sensitive keys with `[REDACTED]`; this
  is a safety net, not permission to pass secrets to the logger. Keys match case-insensitively: words longer
  than four characters (`password`, `token`, `secret`, `authorization`, `cookie`, `private_key`,
  `credential`, ...) anywhere in the key, so `session_token`, `refreshToken` and `X-Api-Key` are hidden;
  short words (`pin`, `dsn`, `hmac`, `csrf`) only as a whole word of the key; `browser_binding` anywhere; and
  the OIDC callback parameters `code`, `state`, `nonce` and `code_verifier` only as the whole key, so
  `status_code` stays visible. Record IDs such as
  `session_id` and `request_id` are not secrets and stay visible; secrets are never named `*_id`.
- Configuration types holding secrets implement `slog.LogValuer` and render with secrets redacted, so a
  whole configuration can be logged at startup.
- Request and response bodies and headers are not logged, except `User-Agent` at debug level.

## 5. `/status.json`

The control plane serves a summary for Zabbix low-level discovery and the HTTP agent items of the shipped
template (FR-MON-03):

```json
{
  "component": "controlplane",
  "version": "1.0.0",
  "time": "2026-11-23T12:00:00Z",
  "dataplanes": [ { "id": "0193a6f0-0000-7000-8000-00000000b001", "name": "dataplane-0", "state": "online", "last_seen": "2026-11-23T11:59:58Z", "version": "1.0.0" } ],
  "rays": [ { "id": "0193a6f0-0000-7000-8000-00000000f001", "name": "ray-a-01", "group": "0193a6f0-0000-7000-8000-00000000c001", "state": "online", "last_seen": "2026-11-23T11:59:59Z", "version": "1.0.0" } ],
  "sessions_active": 42,
  "issues_open": 1
}
```

`state` is `online`, `offline` or `revoked`. Fields may be added; existing fields keep their meaning. The
dashboard data API (IF-1 `dashboard`) is the richer source for the admin UI.

## 6. Telemetry stays local

No component sends metrics, logs or usage data anywhere on its own (NFR-OPS-02). Everything in this document
is pulled by the operator's own systems.
