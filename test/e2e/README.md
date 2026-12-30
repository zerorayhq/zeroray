# End-to-end suite (WS13)

Flows A and C of the specification (sections 4.3 and 4.5) as automated scenarios, the browser variant of
flow A, and the requirement traceability report for gate M1 (NFR-QA-01). Design: [ADR-0012](../../docs/adr/0012-end-to-end-harness.md).

| Path | Content |
| --- | --- |
| `flow_a_test.go`, `flow_c_test.go` | Go scenarios, run against the simulated or a live system |
| `access_request_test.go` | Time-limited access with approval (ADR-0069, priority L), live only: request, refusal order, API-token approval refused, rejection and cancellation; with an approver login also no self-decision, the approver identity provider rule, approval, use, revocation within 10 seconds and, optionally, expiry |
| `metrics_test.go` | Live only: after one allowed and one denied access through a ray, scrapes every component through `ZERORAY_E2E_SCRAPE_CMD`, checks each exposition against `api/spec/observability.md` and that every metric of the shipped Grafana dashboards and alert rules is exported, except the after-event metrics of `deploy/grafana/metrics-after-event.yaml` (FR-MON-02, FR-MON-05) |
| `requestid_test.go` | Live only: sends requests through a ray after a policy change, reads the logs of every control plane and data plane replica and of the ray through `ZERORAY_E2E_LOGS_CMD`, and requires one request ID (the response's `X-Request-ID`) as `request_id` in a JSON record of each of the three components (FR-MON-01, issue #267) |
| `security_test.go` | Security tests of the threat model ([docs/security/threat-model.md](../../docs/security/threat-model.md)): stolen session cookie replayed from another browser, MFA required by policy (FR-IDN-04) |
| `harness/` | Configuration, login driver (password and TOTP), API clients, flow helpers |
| `harness/sim/` | Real data plane (edge, tunnel server) and ray with a simulated control plane and identity provider |
| `browser/` | Playwright: flows A and B in chrome, firefox, edge and webkit (FR-ACC-01, FR-ACC-03) |
| `tour/`, `cmd/tourcoverage/` | Feature tour: a catalogue of user-visible features and a Playwright scenario for each, run against any installation; the tour-coverage guard ([tour/README.md](tour/README.md), ADR-0061) |
| `cmd/e2eprepare/` | Prepares a live installation for the browser suite |
| `cmd/tracereport/` | Traceability report: every requirement of a gate with its passing tests |
| `traceability/` | Report logic and its tests |
| `load/`, `cmd/loadtest/` | Load test at the NFR-PERF-01 sizing with the NFR-PERF-02, NFR-PERF-03 and NFR-PERF-04 checks |

## Simulated runs

`make test` (or `go test ./test/e2e/...`) runs both flows against the simulated system: the real WS4 edge
and WS5 tunnel server in process, the real ray binary (built from `cmd/ray` on first use, so the
Go toolchain must be on `PATH`), and a simulated control plane and identity provider behind the Admin and
Edge API contract fakes. It needs nothing else and takes a few seconds. Component logs are printed when a
test fails, or always with `ZERORAY_E2E_SIM_LOG=1`. These runs check the scenarios and the data path
through the merged components; they are not evidence for the gate, because the control plane is
simulated, and the report says so.

## Live runs

Set `ZERORAY_E2E_TARGET=live` and describe the installation. Values are read from the environment and
never logged; keep them out of the repository.

| Variable | Required | Meaning |
| --- | --- | --- |
| `ZERORAY_E2E_ADMIN_URL` | yes | Admin API base URL, for example `https://localhost:18444/api/admin/v1` (the Admin API port-forward of the k3d install) |
| `ZERORAY_E2E_ADMIN_TOKEN` | yes | API token of a System Administrator (or the bootstrap token from WS2) |
| `ZERORAY_E2E_POLICY_ADMIN_TOKEN` | no | API token of a Policy Administrator, used to create and assign policies (section 5.9); default `ZERORAY_E2E_ADMIN_TOKEN`. The k3d install writes it to the env file (WS12) |
| `ZERORAY_E2E_PORTAL_URL` | yes | `https://portal.<base-domain>` |
| `ZERORAY_E2E_ALLOWED_PASSWORD`, `ZERORAY_E2E_DENIED_PASSWORD` | yes | Passwords of the test users (`bin/dev/credentials.env` for the development realm) |
| `ZERORAY_E2E_ALLOWED_USER`, `ZERORAY_E2E_DENIED_USER` | no | Default `bob` (group `engineering`) and `carol` (group `contractors`) |
| `ZERORAY_E2E_ALLOWED_GROUP` | no | Group the allowed user is in, default `engineering` |
| `ZERORAY_E2E_TOTP_FILE` | yes | File for the TOTP secrets the harness enrolls, outside the repository (for example `bin/e2e/totp.env`) |
| `ZERORAY_E2E_RAY_CMD` | yes | Shell command that starts a ray; gets `ZERORAY_E2E_ENROLLMENT_TOKEN`, `ZERORAY_E2E_RAY_NAME` and `ZERORAY_E2E_ENROLL_URL` in its environment |
| `ZERORAY_E2E_RAY_STOP_CMD` | no | Removes the ray again; gets `ZERORAY_E2E_RAY_NAME` |
| `ZERORAY_E2E_TARGET_HOST`, `ZERORAY_E2E_TARGET_PORT` | host yes, port 80 | Sample web application as seen from the ray |
| `ZERORAY_E2E_TARGET_EXPECT` | no | Text the target's response contains, default `X-Zeroray-User` (the development web target echoes request headers) |
| `ZERORAY_E2E_APP_DOMAIN`, `ZERORAY_E2E_ENROLL_URL` | no | Default: the portal host without `portal.`, and `tunnel.<domain>` |
| `ZERORAY_E2E_CA_FILE` | no | Extra CA bundle, for self-signed certificates (FR-CRT-01) |
| `ZERORAY_E2E_RESOLVE` | no | Host overrides, for example `*.zeroray.localhost=127.0.0.1:8443` |
| `ZERORAY_E2E_IDP_ID` | no | Identity provider ID; default the first enabled one |
| `ZERORAY_E2E_REMOTE_TARGETS` | no | Sample remote-access targets as seen from the ray, for flow B in the browsers, for example `ssh=target-ssh:22,telnet=target-telnet:23,vnc=target-vnc:5900,rdp=target-rdp:3389` (the k3d install writes it) |
| `ZERORAY_E2E_REMOTE_USER`, `ZERORAY_E2E_REMOTE_PASSWORD` | with remote targets | Account on the sample remote targets; `e2eprepare` stores it on each remote application (FR-ACC-06) |
| `ZERORAY_E2E_APPROVER_USER`, `ZERORAY_E2E_APPROVER_PASSWORD` | no | Person who approves access requests in the admin UI through the identity provider's `admin_client`; default the allowed user |
| `ZERORAY_E2E_APPROVER_GROUP` | no | A group of the approver that the access request scenario maps to Access Approver for its run (and removes again); default `ZERORAY_E2E_ALLOWED_GROUP` |
| `ZERORAY_E2E_ACCESS_EXPIRY` | no | `1` also lets a 15-minute temporary grant expire (FR-POL-10); run `go test` with `-timeout 30m` |
| `ZERORAY_E2E_SCRAPE_CMD` | for the metrics check | Writes the `/metrics` output of every control plane and data plane instance and of the ray named in `ZERORAY_E2E_RAY_NAME` to `ZERORAY_E2E_SCRAPE_DIR`, one `<component>-<instance>.prom` file each (`ci/scripts/k3d-scrape-metrics.sh`, which the k3d install writes); without it the metrics check skips |
| `ZERORAY_E2E_LOGS_CMD` | for the request ID check | Writes the stdout of the last `ZERORAY_E2E_LOGS_SINCE` seconds of every control plane and data plane instance and of the ray named in `ZERORAY_E2E_RAY_NAME` to `ZERORAY_E2E_LOGS_DIR`, one `<component>-<instance>.log` file each (`deploy/ci/e2e-logs.sh`, which the k3d install writes); without it the request ID check skips |
| `ZERORAY_E2E_TIMEOUT` | no | Wait for eventual states, default `60s` |
| `ZERORAY_E2E_CONTROLPLANE_STOP_CMD`, `ZERORAY_E2E_CONTROLPLANE_START_CMD` | for the control plane drill | Make the control plane unreachable for the data plane and bring it back; each returns once the state is reached |
| `ZERORAY_E2E_DATAPLANE_KILL_CMD` | for the replica drill | Kills one data plane replica without a graceful shutdown |
| `ZERORAY_E2E_DATAPLANE_REPLICAS` | for the replica drill | Number of data plane replicas behind the public address; the drill needs 2 or more |
| `ZERORAY_E2E_DATABASE_KILL_CMD` | for the database drill | Kills the PostgreSQL primary without a graceful shutdown (NFR-HA-03) |
| `ZERORAY_E2E_OUTAGE_HOLD` | no | How long the control plane drill keeps the outage, default `5m`; a live run refuses less than 5 minutes (NFR-HA-02) |

The test users must either be new to TOTP (the harness enrolls them on the first login and stores the
secret) or have their secret in the TOTP file already. A user enrolled elsewhere cannot be used.

```sh
go test -count=1 -v ./test/e2e/
```

### Browsers

```sh
go run ./test/e2e/cmd/e2eprepare -out bin/e2e/browser-fixture.json
cd test/e2e/browser
npm ci
npx playwright install --with-deps chromium firefox webkit msedge
npx playwright test             # writes results.json
```

`e2eprepare` publishes the sample web application and, with `ZERORAY_E2E_REMOTE_TARGETS`, one remote-access
application per sample target. Flow B logs in once per browser and launches each of them from the portal; it
passes when the IF-7 channel delivers the first Guacamole `sync` instruction from the target. Without the live
settings and the fixture the browser tests skip; without remote targets flow B skips.

In CI the `End-to-end on k3d` workflow runs the suite in Chrome on every push to `main`; the `browsers` job of
the `Nightly on k3d` workflow runs it in Firefox, WebKit and Edge on an installation of its own, before the
feature tour in the same browsers (FR-ACC-01, issue #268, `ci/README.md`).

## Time-limited access

Two live-only scenarios of ADR-0069 (priority L). Both publish two applications: one the allowed group may open
and everybody else may request for at most an hour, and one nobody may open without a request.

- `TestAccessRequest_RequestRejectCancel` (FR-POL-09, FR-AUD-05) needs no approver and runs on k3d. The denied
  user requests access in the portal API and gets the refusals in the order of ADR-0069 decision 4: not
  requestable (404 `not_found`), an active grant (409 `access_active`), a pending request (409
  `request_pending`), already allowed (409 `access_allowed`), and last the duration (422
  `duration_out_of_range`); `access_active` needs an approved grant and is checked in the next test. Each
  refusal is also sent with an out-of-range duration, so a duration check that
  came too early would show. A System Administrator token is refused approval with the role table's 403, a
  Policy Administrator token with 403 `approval_requires_user`; that token then rejects the request with a
  comment the user reads, and the user cancels another one.
- `TestAccessRequest_ApproveUseRevoke` (FR-POL-08 to FR-POL-10, FR-ADM-05, FR-AUD-05) needs a person as
  approver and skips at the start when the identity provider has no `admin_client` (the k3d install has one
  since #145). It removes leftover "e2e access approvers" mappings, maps the approver's group to Access Approver
  for its run, and logs the approver in to the admin UI. The approver is refused a decision on their own request
  (`self_decision_forbidden`). Then the approver identity provider rule (ADR-0069 decision 5, amendment #147,
  FR-ADM-05) is checked: the test registers a disabled "e2e approver idp" provider, points
  `Settings.policy.access_approver_idp_id` at it, and expects 403 `approver_idp_not_configured` on approve and
  reject, no decision in `allowed_actions`, the queue's `decisions_blocked_reason`, and 409 `in_use` when the
  provider is deleted; naming the approver's own provider allows decisions again. The setting is global: it is
  changed for a few seconds only, a cleanup registered before the first change restores the original value
  before the provider is deleted, and the original value is logged first. A `go test` timeout or a kill skips the
  cleanup and leaves the setting naming the disabled provider (no approvals possible): the next run clears it to
  `null` and deletes such leftovers once they are older than an hour, so restore any other original value by
  hand from the log. Do not run it at the same time as other approvals on the same installation. The step skips
  only when the settings update is refused at `/policy/access_approver_idp_id` (400 or 422) or the queue has no
  `decisions_blocked_reason` (control plane before #150); any other failure fails the test. The approver then approves the user's request for 30 of the 60 minutes, a new request is refused
  with `access_active`, the user reaches the target with `temporary_access_until` on the launcher, and revoking
  the grant must refuse the user within 10 seconds. With `ZERORAY_E2E_ACCESS_EXPIRY=1` a 15-minute grant also
  expires. CI does not set it: the tour feature `access-requests.expiry` covers the expiry live in every
  end-to-end run on k3d (FR-POL-10).

Every step is checked in the audit log. Each test keeps within 4 minutes (25 with the expiry), because CI runs
`go test` with the default 10-minute timeout. The simulated system skips both.

## Fault injection drills

`drill_test.go` injects the faults of the WS13 scope and checks the high-availability requirements from a user's
point of view:

- `TestDrill_ControlPlaneUnreachable` (NFR-HA-02, section 6.5): a session opens an application, then the control
  plane goes away. For the outage hold (5 minutes by default) the session keeps reaching that application, while a
  new login and the session's first request to a second application fail closed. After the control plane returns,
  a new login works again.
- `TestDrill_DataPlaneReplicaLoss` (NFR-HA-01): one session sends requests over eight kept-alive connections,
  which the load balancer spreads over the replicas, and one replica is killed. At least one connection must carry
  on without an error or a reconnect, at least one must break (otherwise the run is inconclusive: every connection
  was on the surviving replica, or the hook killed nothing), and every request later than 30 seconds after the kill
  must succeed.
- `TestDrill_DatabasePrimaryLoss` (NFR-HA-03): the PostgreSQL primary is killed, and the two test users log in in
  turn for 90 seconds after a 30-second failover window. No login after the window may fail, and a new session
  then still reaches an application.

The simulated system runs the control plane drill with a 3-second hold (no evidence, ADR-0012) and skips the
replica and database drills, because it has one replica and no database. Against a live installation each drill skips without its hooks. The
drills disturb the installation, so against it they also need `ZERORAY_E2E_DRILLS=1` and run in a `go test`
invocation of their own after the flows:

```sh
ZERORAY_E2E_DRILLS=1 go test -count=1 -v -run TestDrill -timeout 30m ./test/e2e/
```

Hooks for the k3d install, as a starting point (names from `deploy/ci/k3d-install.sh`; the start hook also has to
restore anything that reached the control plane pod directly, such as the Admin API port-forward):

```sh
ZERORAY_E2E_CONTROLPLANE_STOP_CMD='kubectl -n zeroray-controlplane scale deployment/zeroray-controlplane --replicas=0 &&
  kubectl -n zeroray-controlplane wait --for=delete pod -l app.kubernetes.io/component=controlplane --timeout=120s'
ZERORAY_E2E_CONTROLPLANE_START_CMD='kubectl -n zeroray-controlplane scale deployment/zeroray-controlplane --replicas=1 &&
  kubectl -n zeroray-controlplane rollout status deployment/zeroray-controlplane --timeout=300s'
ZERORAY_E2E_DATAPLANE_KILL_CMD='kubectl -n zeroray-dataplane get pod -l app.kubernetes.io/component=dataplane -o name |
  head -n1 | xargs kubectl -n zeroray-dataplane delete --grace-period=0 --force'
ZERORAY_E2E_DATAPLANE_REPLICAS=2
# with CloudNativePG: k3d-install.sh with K3D_DATABASE=cloudnativepg writes this to E2E_ENV_FILE (WS12 !248);
# the script force-deletes the primary and returns at once
ZERORAY_E2E_DATABASE_KILL_CMD=deploy/ci/e2e-database-kill.sh
```

## Traceability report

```sh
go test -json -count=1 ./... > bin/e2e/go-test.json            # with ZERORAY_E2E_TARGET=live for the e2e package
go run ./test/e2e/cmd/tracereport -gate M \
  -go-json bin/e2e/go-test.json -playwright test/e2e/browser/results.json \
  -out bin/e2e/traceability-M.md
```

The report lists every requirement of the gate (`M`, or `V1` which includes M) with the tests that name it
(`make trace` rules) and their outcome, and exits 1 when one has no passing test. Several `-go-json` files
can be given; a failure in any of them wins. End-to-end runs against the simulated system and contract
self-tests (`api/`, `internal/contracts/`) are shown but do not count unless `-allow-simulated` or
`-allow-contract` is given. A browser test counts only when it passed in all of `-browser-projects`
(default chrome, firefox, edge, webkit), merged over every `-playwright` report.

Order the `-go-json` files so that the live end-to-end events come last: the `make test` events also contain
the end-to-end package in simulated mode, and the mode of the last passing run is the one shown. CI runs the
report for gate V1 as a strict job of the `End-to-end on k3d` workflow (`ci/README.md`), with
`-browser-projects chrome`: Firefox, WebKit and Edge run in the nightly workflow's `browsers` job, whose
results the release gate requires but the traceability report does not read. The chart tests in `deploy/` are
the evidence for NFR-OPS-03 and skip without `helm`; run them with `ZERORAY_REQUIRE_HELM=1` when building a
report locally.

## Load test

`go run ./test/e2e/cmd/loadtest` runs the load test against a live installation (same `ZERORAY_E2E_*`
settings). It enrolls `-rays` rays (default 50, one group each, through
`ZERORAY_E2E_RAY_CMD`), publishes `-apps` applications (default 200) spread over them, logs in
`-sessions` sessions (default 500; login starts at least `-login-interval` apart, default 1.3 s, because every
login comes from the test's one client address and the data plane limits requests per client address), warms
each session up on `-apps-per-session` applications through single
sign-on, and then runs every session on a fixed schedule of one request per `-think` (default 1 s) for
`-duration` (default 5 minutes). The schedule is open: a request that is due while the session's previous one is
still in flight is missed and counts as a failure, each request has `-request-timeout` (default 2 s), and requests
in flight at the end are waited for and counted, so a stalling installation cannot pass by receiving fewer
requests. Requests do not follow redirects, so a session that loses its application cookie counts as a failure.

| Check | Source | Limit |
| --- | --- | --- |
| Achieved request rate | client | at least 95 % of sessions / think |
| Error rate | client: failed, timed out and missed requests over all scheduled ones | at most 0.1 % |
| Added latency p95 (NFR-PERF-02) | `zeroray_dataplane_http_request_duration_seconds` from `-dataplane-metrics`, difference between the scrapes before and after the measured phase | under 20 ms |
| Policy evaluation p95 (NFR-PERF-03) | phase `evaluate` of `zeroray_controlplane_policy_decision_phase_duration_seconds` from `-controlplane-metrics` | under 10 ms |
| Policy decision p95 (NFR-PERF-04) | `zeroray_controlplane_policy_decision_duration_seconds` from `-controlplane-metrics`: the whole decision, including the session lookup, signing and the durable commit of the grant with its audit event | under 50 ms |
| Sizing (NFR-PERF-01) | the run's own parameters | at least 500 sessions, 200 applications, 50 rays |

The result is pass, incomplete or fail. A scaled-down run always fails the sizing check, so only a full-size run
can pass. A run without metrics URLs is at best incomplete, which is not evidence. The p95 values are
interpolated inside a histogram bucket like Prometheus' `histogram_quantile`, and the report prints the bucket
bounds (20 ms falls in the 10 to 25 ms bucket of the contract), so a borderline pass is visible. The report also
lists the client latency (p50, p95, p99), which includes the network and the target, and states that the 2,000
named users of NFR-PERF-01 are not covered. With `-controlplane-metrics` it also prints the p95 of each
decision phase (`zeroray_controlplane_policy_decision_phase_duration_seconds`: session, read, evaluate,
previous_grant, sign, persist, ADR-0090) under the check table, for information only; only the evaluate phase is
a check (NFR-PERF-03). The two control plane limits follow the owner decision recorded in ADR-0093.

Each login needs a fresh TOTP code, so the logins of one user run 30 seconds apart. Give many users in
`ZERORAY_LOAD_USERS_FILE` (one `username:password` per line, all in the allowed group, never printed): with
50 users, 500 sessions take about five minutes to log in. The run refuses to start when the logins would take
more than an hour, which includes the default of 500 sessions from the single allowed test user. The users enroll
TOTP on their first login like the other test users.

The run leaves its applications, ray groups and allow policy behind (rays are stopped), so it needs
`-disposable` to confirm that the target is a test installation. The exit status is 0 for a pass, 1 for a failed
or incomplete report and 2 when the run could not complete.

`go test ./test/e2e/load` runs a scaled-down smoke test against the simulated system; it checks the harness, not
the sizing.
