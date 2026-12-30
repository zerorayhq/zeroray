# ADR-0090: Spread grant renewals and time the phases of a decision

- **Status:** proposed
- **Date:** 2026-12-29
- **Workstream:** WS3 (policy engine), with WS4 (data plane renewal loop), WS10 (metric definition) and WS13
  (load test report)
- **Issue:** #409 (three-node load test of #264)

## Context

The three-node re-run of #409 on main 79b694a passed NFR-PERF-01 and NFR-PERF-02 but measured a policy
decision p95 of 210 ms against the 10 ms of NFR-PERF-03. All decisions in the measured window were renewals.
About half of them came in bursts: grants issued in the same second at the start of the run came back for
renewal together every 240 seconds, because `renew_after` was exactly `exp - 60 s`, and the data plane's
`RenewLoop` started every due renewal at the same instant of its one-second tick. In one tick 332 decisions
reached the control plane within 300 ms and queued behind the audit group commit. Outside the bursts no
decision took under 5 ms and only half to 70 % took under 10 ms; the run could not tell where that time went.

`api/spec/access-grant.md` section 4 says that the data plane never renews a grant before its Edge API
`renew_after` and renews it at the latest 60 seconds before `exp`, except a capped grant (section 2.3), whose
`renew_after` equals `exp`. It does not fix `renew_after` of an uncapped grant, and it says nothing about how
the data plane schedules renewals. The decisions below stay inside those rules and change no contract except
the additive metric of decision 3.

## Decision

1. **Jitter on `renew_after` (WS3).** The PDP sets `renew_after` of an uncapped grant to a random time in
   `(exp - 90 s, exp - 60 s]` (`renewBefore` 60 s, `renewJitter` 30 s, `math/rand/v2`), never before `iat`.
   A capped grant keeps `renew_after = exp`, so it is still renewed at most once, at its end (ADR-0069
   decision 6). 1,330 grants issued in one second now renew over 30 seconds, about 45 per second in the
   peak second instead of 1,330 (`TestRenewAfterSpreadsBursts_NFR_PERF_03`), and later generations spread
   further instead of re-forming the burst. The cost is up to 30 seconds of a five-minute grant: on average
   a grant is renewed after 225 seconds instead of 240, about 7 % more renewals.
2. **Paced renewal starts (WS4).** One `RenewLoop` tick starts at most 50 renewals
   (`maxRenewalStartsPerTick`), earliest expiry first, and spreads their starts evenly over the tick; due
   renewals beyond the cap stay due and start in later ticks. A grant that expires within 60 seconds
   (`urgentRenewal`, the latest renewal start of access-grant.md section 4) or already has is exempt from
   the cap, so the cap only defers grants inside the jitter window of decision 1. Capped grants at their
   end, grants issued without jitter (by an older control plane) and grants used in degraded mode keep
   starting a renewal attempt in every tick, so the degraded-mode limit (NFR-HA-02),
   expiry and renewal denials still end them as before, and revocations do not depend on renewals at all.
   With decision 1 the cap only binds when more than 50 renewals per second per data plane replica are due,
   and a grant whose renewal it delays still starts at least 60 seconds before expiry. A grant revoked or
   closed while its paced start waits makes no control plane call.
3. **Decision phase histogram (WS10, WS3).** `zeroray_controlplane_policy_decision_phase_duration_seconds`,
   a histogram with the latency buckets and the label `phase`, records once per recorded decision the time
   of each phase it ran: `session` (resolving the session, IF-2 `GetSession` in process), `read` (the
   application with the database clock and the assigned policy, concurrent with `session`), `evaluate`
   (compiling and evaluating the policy with its reads), `previous_grant` (reading the grant a renewal
   replaces), `sign` (the grant signature) and `persist` (the audit event with the grant record, one commit
   under ADR-0089 decision 5, including the wait for the group commit; for a denial the audit event alone;
   for a grant that depends on a temporary grant its own transaction plus the audit event). Phases may
   overlap and do not add up to `policy_decision_duration_seconds`. The series of all six phases exist from
   start. The load test report prints the p95 of each phase under the NFR-PERF-03 check, for information;
   it does not change the result.

## Consequences

- The next three-node run shows whether the floor is the session read, the commit (`persist`, which includes
  the synchronous replica), the signature or the evaluation.
- Renewal load rises by about 7 % on average, and each grant is used for up to 30 seconds less.
- A data plane replica serves at most 50 non-urgent renewal starts per second; beyond that renewals start
  later, at the latest 60 seconds before expiry, and from then on without a cap. Grants issued together
  without jitter (during an upgrade from an older release) are therefore not paced.
- Revisit when a run shows renewal backlogs on the data plane, or when the grant lifetime changes.

## Amendment of 2026-12-30 (ADR-0093)

The 10 ms of NFR-PERF-03 cited above was then read as the whole decision. By owner decision of 2026-12-30
(#409, ADR-0093) NFR-PERF-03 covers policy evaluation only, measured by the `evaluate` phase of the histogram
of decision 3, and the whole decision (`zeroray_controlplane_policy_decision_duration_seconds`) is NFR-PERF-04
with a limit of 50 ms at p95. The load test report now checks the `evaluate` phase against NFR-PERF-03 and the
whole decision against NFR-PERF-04; the table of all phases stays informational.
