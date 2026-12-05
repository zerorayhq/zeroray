# ADR-0077: Security metrics for the security-and-access dashboard, without application labels

- **Status:** accepted
- **Date:** 2026-12-05
- **Workstream:** WS10 (contract `api/spec/observability.md`, dashboards), with WS2 (sign-ins) and WS3 (policy
  decisions, webhooks, access requests and temporary grants)
- **Issue:** #189 (follow-ups of #159 and PR #187; contract change requested on #159)

## Context

FR-MON-05 asks for a security-and-access dashboard that uses only metrics documented in
`api/spec/observability.md`. PR #187 built it from what existed and listed what was missing:

1. No sign-in metric. The dashboard counted `AuthService.CompleteLogin` calls by gRPC code, which cannot tell
   an expired login from a forged callback or an identity provider error.
2. No denial reason. `zeroray_controlplane_policy_decisions_total` has only `outcome`, so second-factor denials
   (ADR-0065) were not visible.
3. No access request or temporary grant metric (ADR-0069). The dashboard used gRPC and Admin API route counters
   as a proxy, which count calls, not changes, and miss the expiry jobs.
4. No webhook verdicts. `zeroray_controlplane_webhook_calls_total` has only `success` and `failure`.
5. FR-MON-05 asked for allows and denies per application, but section 3.2 of `observability.md` forbids
   application IDs in metric labels.

The release lead decided on #189 to keep the section 3.2 rule (cardinality and data minimisation) and to serve
per-application information from the admin dashboard and the audit log, and asked for the other four
as an additive contract change.

## Decision

1. **No application in metric labels.** Section 3.2 now names application IDs and names explicitly. Grafana
   shows no per-application breakdown: the recent denials per application are on the admin UI dashboard (IF-1
   `dashboard`, `recent_denials` with `application_id`; its session count is a total), and allows, denials and
   sessions per application are in the audit log (filter by target, FR-AUD-01). FR-MON-05 says so.
2. **New control plane counters** (section 3.4, additive; no existing metric changes):

   | Metric | Labels | Counted |
   | --- | --- | --- |
   | `zeroray_controlplane_logins_total` | `outcome` (`success`, `failure`) | Once per `CompleteLogin` of the portal or the admin UI, by `internal/controlplane/identity`; break-glass sign-ins (ADR-0044) do not go through an identity provider and are not counted |
   | `zeroray_controlplane_login_failures_total` | `reason` | With every failure: the reason the audit event records, with `idp_error:<code>` reduced to `idp_error`, `rate_limited` for the login rate limit, and `internal` for store and context errors |
   | `zeroray_controlplane_policy_denials_total` | `reason` | With every recorded `deny` decision: the IF-2 deny reason without prefix; `pending` is an outcome, not a denial |
   | `zeroray_controlplane_access_requests_total` | `reason` (`created`, `approved`, `rejected`, `cancelled`, `expired`) | After the transaction commits, once whichever replica commits it; requests expired by a new request of the same user count as `expired` |
   | `zeroray_controlplane_temporary_grants_total` | `reason` (`issued`, `revoked`, `expired`) | The same way |
   | `zeroray_controlplane_webhook_verdicts_total` | `endpoint`, `outcome` (`allow`, `deny`, `pending`) | A verdict answered with 200, a 202 as `pending`, and a verdict pushed to the webhook API |

3. **Separate counters instead of a `reason` label on existing ones.** #159 proposed
   `logins_total{outcome,reason}` and a `reason` label on `policy_decisions_total`. Both would need a `reason`
   value for outcomes that have none (a successful sign-in, an allow), which section 3.2 does not allow (values
   are lower-case codes, never empty), and adding a label to `policy_decisions_total` would change the series of
   a documented metric under existing queries. A failure counter and a denial counter next to the unchanged
   outcome counters keep the change additive: `sum(logins_total{outcome="failure"})` equals
   `sum(login_failures_total)`, and the deny outcome equals `sum(policy_denials_total)`.
4. **Closed reason sets are pre-initialized.** The four `reason` sets are listed in the metric's row of
   section 3.4 and in `internal/platform/metrics`, which creates their series at zero, so the first event is
   visible to `rate()` and `increase()`. A value outside a set is labelled `other` (section 3.2). A test compares
   the sets with the rows. The webhook verdict counter has an open `endpoint` label and appears only after the
   first verdict (`deploy/grafana/metrics-after-event.yaml`).
5. **Dashboard.** The security-and-access dashboard uses the new counters for sign-ins, failures by reason,
   denials by reason, access requests, temporary grants and webhook verdicts, in place of the gRPC and route
   proxies.

6. **The rays gauge survives short store failures** (#189 review). A control plane replica keeps its last
   `zeroray_controlplane_rays` values while its runs fail for less than `ReportStale` (30 s), and deletes its series
   after that, until a run succeeds. Keeping them for ever would let `max by (ray_group)` show a stuck replica's old
   counts; deleting them at the first failure would reset the `for: 2m` timer of `ZeroRayRaysOffline`. The
   trade-off: when the store is unreadable on every replica for longer than 30 s, the gauge disappears, the offline
   count shows 0 and `ZeroRayRaysOffline` resolves. Such an outage is reported by the control plane's `database`
   readiness check (`ZeroRayControlPlaneNotReady`), and the rays reappear with the first good run.

## Consequences

- The dashboard shows second-factor denials (`reason="second_factor_required"`) and sign-in failures by cause;
  operators who need the user or the application go to the audit log, as before.
- Six metric families more on every control plane (about 35 series at start, plus two or three per webhook
  endpoint).
- The new counters are per replica, like every counter; dashboards sum over instances.
- A new sign-in failure reason in `internal/controlplane/identity` is counted as `other` until it is added to
  section 3.4 and `metrics.LoginFailureReasons` (a contract change, additive).
