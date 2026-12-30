# Tested limits and sizing

Sources: specification NFR-PERF-01 to NFR-PERF-04, NFR-HA-01 to NFR-HA-03, sections 5.5 and 6.5;
[ADR-0080](../adr/0080-ray-tunnels-on-distinct-replicas.md), [ADR-0089](../adr/0089-decision-path-round-trips.md),
[ADR-0090](../adr/0090-spread-grant-renewals-and-time-decision-phases.md),
[ADR-0091](../adr/0091-registry-writes-only-on-change.md), [ADR-0092](../adr/0092-pkcs11-signing-session-pool.md),
[ADR-0093](../adr/0093-policy-evaluation-and-decision-latency-limits.md); issues #262, #264 and #409.

This page states what was measured, on which machines, and what it does not show. Size your installation from
it, then watch the metrics listed under "What to watch" in your own environment.

## The reference run

The three-node run of `deploy/ci/cloud/gcp-three-node.sh up 24.04 load`, on main `a7f3436`, 2026-12-30.

| Item | Value |
| --- | --- |
| Nodes | 3 × 4 vCPU, 16 GB (Google Cloud `e2-standard-4`), Ubuntu 24.04 LTS, K3s, management and DMZ in one cluster |
| Installation | The Helm chart with `deploy/helm/zeroray/values-ha.yaml`: 3 data plane replicas, 1 control plane replica with SoftHSM2, PostgreSQL with 3 instances (CloudNativePG) and one synchronous standby (the chart default `database.cloudnativepg.synchronous`) |
| Load balancer | HAProxy on a fourth VM, health check on the data plane Service's health check port (see [install.md](install.md)) |
| Load | 500 sessions of 100 logged-in users (2,000 named users in the identity provider), 200 applications, 50 rays, one request per session per second for 10 minutes after warm-up |
| Client | `test/e2e/cmd/loadtest` on the fourth VM (8 vCPU) |

A clean install on Ubuntu 22.04 with the same script and drills passed on 2026-12-29 (an earlier commit, without
the load test); the install on 24.04 passed in every run.

### Results

| Check | Measured | Limit | Requirement |
| --- | --- | --- | --- |
| Request rate | 500.0/s (300,001 requests) | at least 95% of the offered 500/s | |
| Failed, timed out or missed requests | 0 | at most 0.1% | |
| Latency the data plane adds, p95 | 0.48 ms | under 20 ms | NFR-PERF-02 |
| Policy evaluation, p95 | 0.48 ms | under 10 ms | NFR-PERF-03 |
| Whole policy decision, p95 | 19.2 ms | under 50 ms | NFR-PERF-04 |
| Sizing | 500 sessions, 200 applications, 50 rays | at least 500, 200, 50 | NFR-PERF-01 |

The whole decision includes the session lookup, the reads, evaluation, signing the grant and its durable commit
with the audit event to the synchronous standby. Its phases at p95: session 2.2 ms, read 2.1 ms, evaluate 0.48 ms,
previous grant 0.93 ms, sign 0.99 ms, persist 11.0 ms. The commit to the standby dominates.

Outside the first seconds of the measured phase, 97% of the decisions took under 10 ms and the p95 was 9.9 ms.

**Start burst.** When every session needs a new grant at the same moment, the control plane decides about
1,400 grants within five seconds (up to 335 per second on one control plane replica). In the reference run the
p95 of those decisions was 24.5 ms and none took over 50 ms. The same happens after a control plane outage
longer than the grant lifetime (5 minutes): all sessions re-authorize together once it is back.

**Drills in the same run.** Losing a data plane replica failed none of 1,416 requests later than the 30-second
failover window (NFR-HA-01), losing the database primary failed no login after its 30-second failover window
(NFR-HA-03), and a control plane outage of 5 minutes kept established sessions working (NFR-HA-02).

## Failover times

What the drills require, and so what an operator should plan for:

| Failure | During the failover | After it |
| --- | --- | --- |
| A data plane replica is lost (NFR-HA-01) | The connections it carried break; clients reconnect through the load balancer. Requests may fail for up to 30 seconds. | Every request succeeds. Connections on the other replicas are not dropped (NFR-HA-01; the drill checks that at least one survives). |
| The PostgreSQL primary is lost (NFR-HA-03) | A standby is promoted. Logins and decisions that need the database may fail for up to 30 seconds. | Every login succeeds. |
| The control plane is unreachable (NFR-HA-02) | With `grant_degraded_grace` above 0, established sessions keep working for at least 5 minutes: on their grants until they expire (at most 5 minutes), then for the degraded grace (`grant_degraded_grace`, default 5 minutes, section 6.5); new logins and first requests to another application fail closed. | New logins work again; all sessions re-authorize together (see the start burst). |

## The single-node installation

The single-node installer ([deploy/single-node/README.md](../../deploy/single-node/README.md)) runs every
component once on one server, with the bundled database, identity provider and object store. It has no high
availability, so none of the failover times above apply: losing the server, the database or the control plane
stops access. It is meant for demos, evaluations and internal tests, and none of the numbers on this page were
measured on it.

### What the run does not show

- **2,000 active users.** 100 users logged in; the other named users existed only in the identity provider.
  Logins per user and the identity provider's own load are not measured at the NFR-PERF-01 sizing.
- **More than one control plane replica.** The run used one replica with a local SoftHSM2 token. Two or more
  replicas need the network HSM mode ([ADR-0082](../adr/0082-control-plane-high-availability-and-the-key-store.md)); their
  latency depends on the HSM.
- **Webhook rules.** Both decision limits exclude webhook waits (section 7.4).
- **Remote desktop and SSH sessions.** The load is HTTP requests through rays; guacd sessions are not part of it.
- **Split topology.** Management and DMZ ran in one cluster; a second cluster adds the network distance
  between them to every decision.

## Recommendations

- **Load balancer health check.** Check the data plane Service's health check port (`GET /healthz`), not
  TCP 443, and close the connections of a node marked down. Details in [install.md](install.md), step 4 of the
  three-node install.
- **Tunnels per ray.** Set `ray.tunnels` to at least the number of data plane replicas (at most 8), so every
  replica holds a tunnel to every ray and balances over all of them ([rays.md](rays.md), ADR-0080).
- **Logins behind one address.** The control plane allows 30 login requests (start and completion) per
  minute per client address and replica by default (`controlplane.config.identity.login_rate_per_minute`).
  When many users log in through one NAT address or proxy at the same time, for example at the start of a
  shift, raise it. A login takes two requests, so the default admits about 15 logins a minute per address.
- **Enrolling many rays.** Enrollment allows one attempt per 10 seconds per client address and replica after a burst of 5
  (section 8.3; not configurable). Enrolling 50 rays from one address takes about 8 minutes. Rays enrolled
  from different addresses do not wait for each other.
- **Database.** Run PostgreSQL with a synchronous standby on fast disks close to the control plane: every
  decision waits for one commit there. The control plane opens at least 16 database connections per replica.
- **Signing.** Grants are signed in parallel over up to 8 PKCS#11 sessions per replica (GOMAXPROCS, at least 2;
  ADR-0092). A network HSM must allow that many sessions per replica, plus one for the master key.

## What to watch

| Metric | What it tells you |
| --- | --- |
| `zeroray_controlplane_policy_decision_duration_seconds` | The whole decision; the alert `ZeroRayPolicyDecisionSlow` fires when its p95 stays above 50 ms for 10 minutes (NFR-PERF-04) |
| `zeroray_controlplane_policy_decision_phase_duration_seconds{phase}` | Which phase grows: `persist` points at the database, `sign` at the token, `session` and `read` at the pool or the database |
| `zeroray_controlplane_db_pool_empty_acquires_total`, `..._empty_acquire_wait_seconds_total` | Decisions waiting for a database connection; in the reference run 0.5% of the acquires waited, 1 ms on average |
| `zeroray_controlplane_audit_group_commit_queue_wait_seconds`, `..._duration_seconds` | Time in the audit group commit queue and in its commit; the commit is most of `persist` |
| `zeroray_dataplane_http_request_duration_seconds` | The data plane's own latency up to the first upstream byte (NFR-PERF-02) |

The dashboards and alerts are described in [monitoring.md](monitoring.md).

## Repeating the run

`deploy/ci/cloud/gcp-three-node.sh` creates the VMs in a Google Cloud project, runs `deploy/ci/cloud/runner.sh`
(install, flows, drills, load test) and deletes everything with `down <run>`; the header of the script lists its
settings. A smaller version of the same steps runs on k3d in the nightly job `existing-cluster`
([ci/README.md](../../ci/README.md)). The load test tool and its checks are described in
[test/e2e/README.md](../../test/e2e/README.md).

## Status

- The reference run used one control plane replica; a measured run with two replicas and a network HSM is open.
- 2,000 concurrently active users are not measured (see above).
- The limits on the website (#264) follow with the next website deploy.
