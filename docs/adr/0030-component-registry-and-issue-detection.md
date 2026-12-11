# ADR-0030: Component registry, issue detection and metric definitions

- **Status:** proposed
- **Date:** 2026-11-24
- **Workstream:** WS10
- **Issue:** #106

## Context

WS10 owns the component registry and the dashboard issues (section 7.1: tables `components`, `issues`), the
metric definitions of `api/spec/observability.md`, the dashboard and issues parts of IF-1 and the Zabbix
template (FR-MON-02, FR-MON-03, FR-ADM-04). The specification names five issue types (ray down,
certificate expiring, webhook failing, SIEM backlog, revision drift) and requires each to be raised within
60 seconds of its fault and to clear after recovery, but leaves open:

- where the detector gets its inputs, since only some of them have a reader in `internal/contracts`;
- how a detector on one control plane replica learns what the other replicas observed (webhook calls and
  SIEM delivery happen on whichever replica runs them);
- the thresholds;
- how the per-component metric definitions are shared and checked against the specification.

## Decision

1. **Metric sets.** `internal/platform/metrics` defines one typed set per component (`NewControlPlane`,
   `NewDataPlane`, `NewRay`) with every metric of section 3.4 that `internal/platform` does not
   already register (`build_info`, `ready`). A binary builds its set once from `app.App.Metrics` and passes
   the fields to the packages that update them. Labels with a closed value set in the specification
   (`outcome`, `protocol`, `stream_type`) are initialized to zero. `ParseSpec` reads the section 3.4 tables;
   `CheckDefinitions` and `CheckExposition` fail on a missing, undocumented or mistyped metric, on a label
   outside the specified ones and on buckets outside section 3.3. Each binary's own test calls
   `CheckExposition` on its `/metrics` output.
2. **Registry inputs.** The registry is fed through `contracts.ComponentStateSink`, which WS1 already calls:
   - a data plane tunnel report (full at least every 10 s) marks the replica seen, replaces its tunnel list
     in `component_tunnels` and marks every ray with an open tunnel seen, with the version, status and
     revision of its latest health message;
   - `ComponentState` events update the same rows.

   The control plane's receive time counts as last seen, never the reporter's clock.
3. **Replica samples.** Every control plane replica runs `Service.Publish` every 10 s. It registers the
   replica as a `controlplane` component and copies four of its own metrics into `observability_samples`:
   `webhook_calls_total` per endpoint and outcome, `siem_backlog_events` per destination,
   `sessions_active` and `recordings_active`. Detection and the dashboard read only samples younger than
   30 s, so a stopped replica drops out. Detection therefore consumes the metrics the specification
   already defines, and no new cross-workstream contract is needed for webhook health or SIEM backlog.
   `sessions_active` counts the shared session store (maximum over replicas), and `recordings_active`
   counts per replica (sum).
4. **In-binary sources.** Inputs that live in other workstreams' tables are read through narrow interfaces
   declared in `internal/controlplane/observability`. They are wiring inside the control plane binary, like
   the `PKI` interface of `cmd/controlplane`:
   - `RayLookup`, which `contracts.RayReader` satisfies, for names and revoked state;
   - `CertificateLister`, which `contracts.CertificateReader` satisfies;
   - `RevisionSource`, which `store.CurrentRevision` of WS1 satisfies;
   - the optional `DenialSource` (WS9, audit store) and `RemoteSessionCounter` for the dashboard;
   - the optional `SessionCounter` (WS2, session store), from which `Publish` sets
     `zeroray_controlplane_sessions_active` before it copies the samples.

   If one of these becomes a cross-component need, it moves to `internal/contracts` through a
   contract-change issue.
5. **Detection.** `DetectOnce` runs as the singleton job `observability-detect` every 15 s on the job
   leader. Each rule is evaluated separately. A rule whose source fails is skipped, so its open issues stay
   open rather than resolving by mistake. At most one open issue exists per category and subject
   (`dedup_key`). Re-raising refreshes `last_seen_at`; an issue whose condition is gone gets `resolved_at`.
   Resolved issues are pruned after 30 days. The rules and their default thresholds (worst-case delay in
   brackets):

   | Category | Severity | Raised when | Clears when |
   | --- | --- | --- | --- |
   | `ray_offline` | warning | a known, non-revoked ray has had no tunnel on a reporting replica for 15 s (≤ 30 s + report interval) | a tunnel is up |
   | `component_down` | critical | a data plane replica without a successor has not reported for 40 s (≤ 55 s; amendment #198 below) | it reports, or it leaves the registry as replaced (below) |
   | `certificate_expiry` | warning; critical within 7 days or expired | a server certificate expires within 30 days (next run) | renewed |
   | `webhook_outage` | warning | at least 3 failed and no successful calls of an endpoint in 60 s, over all replicas (≤ 15 s after the third failure) | a call succeeds, or no call failed for 5 minutes |
   | `siem_lag` | warning; critical at 100 000 events | a destination's backlog stayed above zero without decreasing for 30 s (≤ 45 s) | the backlog decreases or reaches zero |
   | `revision_drift` | warning | a reachable data plane or ray has run an older revision than the current one for 30 s (≤ 45 s) | it runs the current revision |
   | `recording_integrity` | critical | `zeroray_controlplane_recording_integrity_failures_total` grew on any replica: a replay, stream or export failed its integrity check (recording.md section 5) (≤ 25 s) | 24 hours after the last failure |
   | `audit_anchor` | warning | signed audit checkpoints exist but no enabled `tcp_tls` SIEM destination exists, or the newest checkpoint is older than 15 minutes and none has delivered it (next run; ADR-0081) | a destination exists and has delivered the newest checkpoint |

   The webhook and SIEM rules keep a short history in memory on the leader. After a leader change, a
   restart, or a gap of more than two detection intervals on this replica, they start empty. That delays a new issue by at most one window and never resolves an open one
   by mistake: until the history spans 5 minutes, an open `webhook_outage` clears only on a successful
   call, also when no replica has published that endpoint's counters yet, and an open `siem_lag` clears
   only when the backlog decreases or reaches zero.

   **Replaced replicas.** A rolling update or a rescheduled pod brings a replica back under a new name,
   so the old name never reports again. A control plane or data plane replica that has not reported for
   15 minutes (`ReplicaRetention`) leaves the registry, together with its tunnels and samples, provided
   another replica of the same kind is reporting. Its `component_down` and `revision_drift` issues resolve
   when that run stores its issues (or the next run, if storing fails) and stay listed under
   `state=resolved`. While no replica of the kind reports (a complete outage), stale replicas stay listed
   and down.

   A replica that has its own successor is hidden at once instead (amendment #171, after users read the
   old names as an outage after every restart). Each kind is matched as a whole and one to one: each
   stale replica takes at most one successor of the same kind. A valid successor was first seen after the
   stale replica's last report minus 5 minutes (`ReplacementWindow`; a rolling update starts the new pod
   shortly before it stops the old one), after the stale replica itself was first seen, and outside the
   stale replica's cohort. The cohort is told apart by the generation, the replica name without its last
   `-` segment (for a Kubernetes pod `<deployment>-<pod-template-hash>-<suffix>`, its ReplicaSet): a
   replica of the same generation first seen within 1 minute (`CohortWindow`) of the stale one, while the
   stale one still reported, started together with it (one install, one rollout) and is its peer, not its
   replacement. A replica of another generation, or of the same generation first seen after the stale
   one's last report (the same ReplicaSet recreated after a delete and restore), is a valid successor at
   any age, so a replica replaced shortly after it started (two rollouts a few minutes apart, a backup
   taken mid-rollout and restored) is matched. Pairs are taken closest first, by the distance between
   the successor's first report and the stale replica's last report, so that when successors run short
   the replicas that really lost theirs, not those replaced earlier, are shown down; augmenting paths then
   give every stale replica that can be matched at all a successor. A successor may have stopped since.
   Replaced replicas are only hidden: the dashboard, `/status.json` and issue detection leave them out,
   but their rows stay until `ReplicaRetention` like every other stale replica, so the replicas of an
   earlier rollout keep their successors and a later loss among those successors finds none. A restarted
   pod, a rolling update, rollouts in quick succession, a restore and a rebooted node whose replicas all
   came back therefore show no down replica. A replica lost without a replacement, a node that comes back
   with fewer replicas, and a scale-down still show down, and raise `component_down`, until
   `ReplicaRetention` as before.

   Known limitation: without the desired replica count the registry cannot tell a scale-up from the extra
   pod of a rolling update (`maxSurge`). A replica added by a scale-up (or by a ReplicaSet replacing a pod
   more than `CohortWindow` after the cohort started) within `ReplacementWindow` before another replica
   is lost counts as that replica's successor and hides the loss at once. This is the same blind spot
   the replica-count signals below have after a scale-up, so neither shows such a loss; it errs on the
   side of hiding, which the registry cannot avoid without the desired replica count from the cluster. A
   crash-looping pod keeps its name and is not affected.

   The cohort rule relies on Kubernetes pod names and a common start (amendment #142). A young replica
   that dies within `ReplacementWindow` (about 5 minutes) of a fresh install can therefore be hidden by
   a peer first seen after it, which then counts as its successor, when
   - the peers have non-Kubernetes names whose generations differ (`edge-fra-1` and `edge-ams-1`); names
     without `-` all have the empty generation, so such peers form a cohort only by `CohortWindow`;
   - the peer belongs to another Deployment of the same kind (`zeroray-dataplane-eu-…` and
     `zeroray-dataplane-us-…`), whose ReplicaSet is another generation; or
   - the peers were first seen more than `CohortWindow` apart (replicas started one after another by
     hand, a slow image pull on one node).

   A replica that dies later than `ReplacementWindow` after such a peer was first seen is not affected
   and shows down as usual. Like the scale-up case this errs on the side of hiding; `TestReplacedMatching`
   pins these cases, together with dash-free peers started together, whose loss still shows.

   A successor can report for the first time after the replica it replaces went stale (amendment #198):
   a data plane replica reports only once a control plane replica has dialed it, and when the control
   plane is restarted right after the data plane, as `connectivity.replaced-replicas` does on k3d, the
   old replica's reports end with the old control plane while the new replica waits for the restarted
   control plane to resolve and dial it. In run 47469703972 the old replica `9zc7p` last reported at
   03:24:21 and went stale at 03:24:51; its successor `rvkbg` first reported at about 03:24:53 (the tour
   saw `9zc7p` down at one poll after 03:24:51 and hidden, with `rvkbg` healthy, by 03:24:53).

   A stale control plane or data plane replica without a successor is therefore shown down, listed
   `offline` in `/status.json` and raises `component_down` only after it has not reported for
   `ReportStale` plus 10 seconds (`ReplacementGrace`); until then the dashboard shows it degraded, and a
   successor that reports in that time hides it without it ever being shown down. The grace is 10
   seconds so that `component_down` is raised at most 55 seconds after the last report (30 s stale,
   10 s grace, one 15 s detection run), which leaves 5 seconds of the 60 seconds of the WS10
   acceptance criterion for the detection run itself and clock skew between control plane replicas.
   The successor seen in #198 reported 2 seconds into the grace. Effects for operators: a replica lost without a
   replacement shows down and `offline` after 40 seconds instead of 30, so the Zabbix item
   `zeroray.cp.dataplane.state` and the online data plane count change 10 seconds later; the
   `component_down` limit in the table above includes the grace.

   Run 47496513672 showed the cause of the late successor: during a rolling restart the new data plane
   pods became ready while every edge link was up, so the control plane found them only at its next
   periodic resolution of the edge Service name, which ran every 30 seconds; the new pods logged "no
   edge link to the control plane" for that long, and the replicas they replaced were shown down. The
   control plane now resolves every 5 seconds (`edgelink.ResolveInterval`), so a new replica gets its
   first link, and reports, within seconds of becoming ready.

   Rays have no grace: `ray_offline` and a ray's `down` state still follow `ReportStale` alone. Rays are
   not replaced by name the way replicas are (a ray keeps its identity across restarts), so the late
   successor case does not arise for them, but the two kinds now count as down after different times.

   A replica revoked and removed earlier in the run (suspected in #198 of taking the successors) cannot
   cause it: as a later replica it can only serve as one more successor, which is the scale-up
   limitation above. Of the underlying delay, the part where a new data plane replica starts with no edge
   link until the next resolution is the 30-second resolution interval fixed in the previous paragraph.
   The other part, a restarted control plane that first dials the address of a terminated pod, no longer
   adds to it either: every resolved address is dialed on its own, so a failing dial to a stale address
   does not hold back the link to a new one, which is found at the next resolution, at most
   `edgelink.ResolveInterval` later. Nothing of the delay is tracked separately any more.

   Two edge cases of that remained (amendment #203). A dial to the address of a terminated pod that the
   network drops fails only after the 10-second handshake timeout, so it asks for an early resolution
   late; and the edge Service publishes addresses that are not ready, so a starting replica is dialed
   before it listens and its redial backoff grew towards 15 seconds. The control plane now resolves
   again 1 second after a resolution that left some resolved address without a link, doubling up to
   `edgelink.ResolveInterval`, until every resolved address is linked (`edgelink.SettleMinInterval`),
   and an address that has never been linked is redialed at least every 2 seconds for its first minute
   (`edgelink.NewTargetMaxBackoff`, `edgelink.NewTargetWindow`). The resolver sees only DNS, so it cannot
   drop terminating endpoints by their EndpointSlice conditions; doing so would need Kubernetes API access
   for the control plane, which the cross-cluster deployment (an operator-managed record or an address
   list, section 5.13) does not have. `ReplacementGrace` stays at 10 seconds.

   Data plane replicas send their software version as a `ComponentState` event at the start of every tunnel report
   stream; the control plane records a data plane's own state under the replica name from its
   certificate. A partial outage that Kubernetes does not repair is therefore visible for 15 minutes on the
   dashboard and then only as a resolved issue. `zeroray_controlplane_issues_open` drops and the Zabbix
   discovery from `/status.json` loses the replica's items, so a separate signal covers that case:
   - the Prometheus rules `ZeroRayDataPlaneReplicasMissing` and `ZeroRayControlPlaneReplicasMissing`
     fire when, for 15 minutes, fewer replicas are scraped than the median of the last day. A rolling
     update's surge does not move the median. After a deliberate scale-down the rule clears once the
     median follows, after about 12 hours. `ZeroRayDataPlaneAbsent` and `ZeroRayControlPlaneAbsent`
     cover the case where no replica is scraped at all;
   - the control plane Zabbix template counts the online data planes in `/status.json` ("Data planes
     online"). Its trigger fires when the 15-minute maximum stays below the median of the last day.

   These signals are warnings (Zabbix: average), because a planned scale-down also fires them until the
   median follows. They have a blind spot: after a scale-up, for example from 2 to 3 replicas, the median
   still shows the old count for about 12 hours, so losing one replica in that time never fires.

   `ReplicaRetention` must exceed `ReportStale`; `New` rejects other values. When a control plane replica
   leaves, its samples are deleted, except its accounted `recording_integrity_seen` count, so a replica
   returning under the same name is not counted twice. The specification leaves the retention to
   WS10 (#191).

   `recording_integrity` has no in-memory history. For each replica, the leader stores the failure count it
   has accounted for as an `observability_samples` row (`recording_integrity_seen`), in the same transaction
   that raises the issue. A leader change therefore neither misses nor repeats a failure. A count below the
   accounted one means the replica restarted, and the whole count is new. The specification asks for a
   dashboard issue, and the Admin API has no acknowledge operation. So the issue stays open while failures
   continue, resolves 24 hours after the last one, and stays listed under `state=resolved` for the 30-day
   retention. The audit log keeps every failure (`admin.replay`, `admin.export` with
   `integrity_check_failed`). An acknowledge operation would be a later contract change (merge queue
   decision, 2026-11-26).
6. **Admin API and Zabbix.** `GetDashboard`, `ListIssues` and `GetIssue` implement
   `contracts.DashboardHandlers` and `contracts.IssuesHandlers`. Issues are ordered open first, then by
   severity, then newest first. Because the order changes as issues resolve, the cursor is an opaque
   offset. `StatusHandler` serves `/status.json` (observability.md section 5) on the control plane's
   observability listener. `deploy/zabbix/zeroray_templates.yaml` holds three Zabbix 7.0 templates, one
   per component, using HTTP agent items with Prometheus preprocessing. The control plane template
   discovers data planes and rays from `/status.json`. A test checks the templates against the
   specification.

## Consequences

- Detection works without Prometheus or Zabbix (section 5.11), and its inputs are the documented metrics,
  so a workstream that increments `webhook_calls_total` or sets `siem_backlog_events` gets issue detection
  without further integration.
- Detection quality depends on WS3 and WS9 updating those metrics, and on WS1 wiring the service: the
  sink, `Publish` in `Plugged.Background`, `Job()` in `Plugged.Jobs`, the handlers in `Plugged.Hosted`,
  and `/status.json` on the observability listener (an extension point in `internal/platform/app`, WS0).
- Revision drift assumes that rays receive every configuration revision. If ray configuration
  gets its own revision numbering, the rule must compare against that instead.
- The thresholds are code defaults. Making them settings is an additive change once the admin UI needs it.
