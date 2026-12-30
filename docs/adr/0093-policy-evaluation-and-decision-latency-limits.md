# ADR-0093: Separate limits for policy evaluation and the whole policy decision

- **Status:** accepted
- **Date:** 2026-12-30
- **Workstream:** WS13 (load test and its report), with WS3 (policy engine), WS9 (audit group commit) and WS10
  (monitoring deliverables)
- **Issue:** #409 (three-node load test of #264)
- **Amends:** NFR-PERF-03 (section 3.6), adds NFR-PERF-04; amends ADR-0089 and ADR-0090 where they read
  NFR-PERF-03 as the whole decision

## Context

NFR-PERF-03 said: "Policy decision takes under 10 ms at the 95th percentile, webhook rules excluded." It did
not say which part of the work a "decision" is. ADR-0089 and ADR-0090 read it as the whole decision as the
control plane makes it in `Authorize` and `RenewGrant` (IF-2): the session lookup, the application and policy
reads, the evaluation of the rules, the previous grant of a renewal, the grant signature, and the durable,
synchronous commit of the grant record together with the audit event of the decision (ADR-0089 decision 5).
The load test checked that reading with `zeroray_controlplane_policy_decision_duration_seconds`.

The fourth three-node run of #409 (Ubuntu 24.04, GCP, main 432de09 with #412 to #414, CloudNativePG with
`synchronous: any 1` and `dataDurability: required`, 500 sessions, 200 applications, 50 rays) measured:

| Measure | p95 |
| --- | --- |
| `evaluate` phase (`zeroray_controlplane_policy_decision_phase_duration_seconds{phase="evaluate"}`) over the run | 0.48 ms |
| Whole decision after the start burst (99.0 % of decisions at or under 10 ms) | 9.65 ms |
| Whole decision over the whole measured window | 28.0 ms |
| Whole decision in the start burst (about 1,400 decisions within 5 s, 02:50:32 to 02:50:36 UTC) | 94.5 ms |

The second and third runs measured 210 ms and 45 ms for the whole decision; NFR-PERF-01 and NFR-PERF-02 passed
in all of them. Every other check of the fourth run passed: 500 requests per second, 0 % errors, 0.5 ms added
latency at p95, the fresh install and the three failure drills.

The rule evaluation is two orders of magnitude inside 10 ms. What remains is the durable record. Every allow
commits its grant record and audit event once, and that commit waits for a synchronous standby on another node
(ADR-0089: about 0.5 ms per round trip and 3 ms per commit on that network, before any queueing). When all 500
sessions start at once, about 1,400 decisions queue on the audit group commit and the connection pool within a
few seconds. Making that commit asynchronous, dropping the synchronous replica or issuing grants before their
audit event is durable would break FR-AUD-01, NFR-HA-03 or the revocation guarantees, and none of those trades
is acceptable for a latency target. A durable commit to a synchronous standby therefore cannot reliably fit in
10 ms at p95 together with the rest of the decision, in particular under a start burst, while the work the
requirement was written for, matching a request against the rules, does.

## Decision

Owner decision of 2026-12-30, recorded on #409 as the owner's choice "the limit applies to the decision only,
the storage separately":

1. **NFR-PERF-03 covers policy evaluation only.** Matching a request against the rules of its policy takes
   under 10 ms at the 95th percentile, webhook rules excluded. In a running installation it is measured by the
   `evaluate` phase of `zeroray_controlplane_policy_decision_phase_duration_seconds` (ADR-0090 decision 3: the
   compiled policy and the reads its evaluation needs); in unit tests by the WS3 latency tests of the engine.
2. **NFR-PERF-04 covers the whole policy decision.** The whole decision of `Authorize` and `RenewGrant`,
   including the session lookup, the reads, the evaluation, the previous grant, signing the grant and the
   durable commit of the grant record with its audit event, takes under 50 ms at the 95th percentile at the
   NFR-PERF-01 sizing, webhook waits excluded. It is measured by
   `zeroray_controlplane_policy_decision_duration_seconds`, which is unchanged.
3. **The load test checks both.** The load test report (`test/e2e/load`) has the checks "NFR-PERF-03 policy
   evaluation p95 (control plane metric, phase evaluate)" with a limit of 10 ms and "NFR-PERF-04 policy decision
   p95 (control plane metric)" with a limit of 50 ms. Both need the control plane metrics URLs and are reported
   as not measured without them, so such a run is never evidence. The table of all decision phases stays
   informational.
4. **Monitoring follows.** The alert on the decision duration and the dashboard description of the decision
   panel cite NFR-PERF-04 and 50 ms; no metric name, label or bucket changes (`api/spec/observability.md`).

## Consequences

- The fourth run meets both limits: the evaluation p95 of 0.48 ms is far under 10 ms and the whole-decision
  p95 of 28 ms is under 50 ms. Its report was produced with the old check names and limits; the next run
  produces the new ones.
- The start burst is still visible: a run whose sessions all start in the same seconds can push the whole
  decision towards the 50 ms limit. If a later run comes close, the remedies are on the decision path (group
  commit size, connection pool, burst pacing on the data plane), not a wider limit.
- The WS3 latency tests that time `Authorize` against fakes on the development machine keep their 10 ms bound;
  they are stricter than NFR-PERF-04 and remain useful as a regression signal for the code path without a
  database.
- Revisit when the durability settings of the HA profile change (for example a synchronous replica in another
  zone or region, which adds its round trip to every commit), or when the sizing of NFR-PERF-01 grows.
