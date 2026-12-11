package observability

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

const (
	conA    = "0193a6f0-0000-7000-8000-00000000f001"
	conB    = "0193a6f0-0000-7000-8000-00000000f002"
	groupA  = "0193a6f0-0000-7000-8000-00000000c001"
	certID  = "0193a6f0-0000-7000-8000-00000000a001"
	hookID  = "0193a6f0-0000-7000-8000-00000000e001"
	siemID  = "0193a6f0-0000-7000-8000-00000000d001"
	replica = "dataplane-0"
)

// detectionLimit is the acceptance criterion of WS10: each issue type is
// raised within 60 seconds of its fault and clears after recovery.
const detectionLimit = 60 * time.Second

// TestObservability runs every scenario against one PostgreSQL container.
// It covers the dashboard data and open issues of FR-ADM-04, the
// /status.json summary of FR-MON-03 and the WS10 acceptance criterion that
// each issue type is raised within 60 seconds of its fault and clears after
// recovery.
func TestObservability(t *testing.T) {
	c := startCluster(t)

	// FR-ADM-04, FR-MON-02, FR-MON-03: tunnel reports register the data plane and its
	// rays; the dashboard and /status.json show them online.
	t.Run("registry and dashboard FR-ADM-04 FR-MON-03", func(t *testing.T) {
		e := c.newEnv(t)
		e.conns.put(conA, "ray-a-01", false)
		e.conns.put(conB, "ray-b-01", true)
		e.revision.Store(7)
		e.sessions.Store(42) // Publish sets sessions_active from Options.Sessions
		e.m.RecordingsActive.Set(3)
		e.report(replica, 7, tunnel{id: "t1", ray: conA, group: groupA, revision: 7})
		if err := e.svc.ReportComponentState(t.Context(), []*edgev1.ComponentState{{
			Kind: edgev1.ComponentKind_COMPONENT_KIND_RAY, ComponentId: conB, Version: "0.9.0",
		}}); err != nil {
			t.Fatal(err)
		}
		if err := e.svc.PublishOnce(t.Context()); err != nil {
			t.Fatal(err)
		}
		resp, err := e.svc.GetDashboard(t.Context(), adminapi.GetDashboardRequestObject{})
		if err != nil {
			t.Fatal(err)
		}
		d := adminapi.Dashboard(resp.(adminapi.GetDashboard200JSONResponse))
		if d.ConfigRevision != 7 || d.Sessions.Active != 42 || *d.Sessions.Recording != 3 {
			t.Errorf("dashboard revision/sessions = %d/%d/%d", d.ConfigRevision, d.Sessions.Active, *d.Sessions.Recording)
		}
		if d.Rays.Total != 2 || d.Rays.Online != 1 || *d.Rays.Revoked != 1 || d.Rays.Offline != 0 {
			t.Errorf("rays = %+v", d.Rays)
		}
		kinds := map[adminapi.ComponentKind]adminapi.ComponentState{}
		for _, comp := range d.Components {
			if comp.Kind == adminapi.ComponentKindRay && *comp.Name != "ray-a-01" {
				continue
			}
			kinds[comp.Kind] = comp.State
		}
		for _, k := range []adminapi.ComponentKind{adminapi.ComponentKindControlplane, adminapi.ComponentKindDataplane, adminapi.ComponentKindRay} {
			if kinds[k] != adminapi.Healthy {
				t.Errorf("%s state = %q, want healthy (%+v)", k, kinds[k], d.Components)
			}
		}
		if d.RecentDenials == nil || d.Components == nil {
			t.Error("lists must be [] rather than null")
		}

		rec := httptest.NewRecorder()
		e.svc.StatusHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/status.json", nil))
		if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Content-Type") != "application/json" {
			t.Fatalf("status.json = %d %v", rec.Code, rec.Header())
		}
		var st Status
		if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
			t.Fatal(err)
		}
		if st.Component != "controlplane" || st.SessionsActive != 42 || len(st.Dataplanes) != 1 || st.Dataplanes[0].State != "online" {
			t.Errorf("status = %+v", st)
		}
		states := map[string]string{}
		for _, cs := range st.Rays {
			states[cs.ID] = cs.State
		}
		if states[conA] != "online" || states[conB] != "revoked" {
			t.Errorf("ray states = %v", states)
		}
		if got := testGauge(t, e.m.IssuesOpen); got != 0 {
			t.Errorf("issues_open = %v", got)
		}
		// FR-MON-02: zeroray_controlplane_rays follows the registry; the
		// revoked ray counts as neither online nor offline.
		if on, off := testGauge(t, e.m.Rays.WithLabelValues(groupA, "success")), testGauge(t, e.m.Rays.WithLabelValues(groupA, "failure")); on != 1 || off != 0 {
			t.Errorf("rays{ray_group=%s} online/offline = %v/%v, want 1/0", groupA, on, off)
		}
	})

	// Ray down: raised within 60 s of the tunnel closing, cleared
	// when the ray reconnects. A revoked ray raises nothing.
	t.Run("ray offline", func(t *testing.T) {
		e := c.newEnv(t)
		e.conns.put(conA, "ray-a-01", false)
		e.conns.put(conB, "ray-b-01", false)
		up := func() {
			e.report(replica, 0, tunnel{id: "t1", ray: conA, group: groupA}, tunnel{id: "t2", ray: conB, group: groupA})
		}
		up()
		e.until(30*time.Second, up, func() bool { return len(e.openIssues()) == 0 })
		e.conns.put(conB, "ray-b-01", true) // revoked: its tunnel goes away without an issue
		down := func() { e.report(replica, 0) }
		key := CategoryRayOffline + ":" + conA
		took := e.until(detectionLimit, down, e.hasOpen(key))
		t.Logf("ray_offline raised after %s", took)
		is := e.openIssues()
		if _, ok := is[CategoryRayOffline+":"+conB]; ok {
			t.Error("revoked ray raised ray_offline")
		}
		if got := is[key]; got.Severity != adminapi.IssueSeverityWarning || got.Subject.Type != adminapi.IssueSubjectTypeRay || *got.Subject.Name != "ray-a-01" {
			t.Errorf("issue = %+v", got)
		}
		if err := e.svc.PublishOnce(t.Context()); err != nil { // issues_open follows on the next publish
			t.Fatal(err)
		}
		if got := testGauge(t, e.m.IssuesOpen); got != 1 {
			t.Errorf("issues_open = %v, want 1", got)
		}
		if on, off := testGauge(t, e.m.Rays.WithLabelValues(groupA, "success")), testGauge(t, e.m.Rays.WithLabelValues(groupA, "failure")); on != 0 || off != 1 {
			t.Errorf("rays{ray_group=%s} online/offline = %v/%v, want 0/1 (FR-MON-02)", groupA, on, off)
		}
		e.until(detectionLimit, up, e.notOpen(key))
		resolved := adminapi.ListIssuesParamsStateResolved
		resp, _ := e.svc.ListIssues(t.Context(), adminapi.ListIssuesRequestObject{Params: adminapi.ListIssuesParams{State: &resolved}})
		items := resp.(adminapi.ListIssues200JSONResponse).Items
		if len(items) != 1 || items[0].ResolvedAt == nil {
			t.Errorf("resolved issues = %+v", items)
		}
	})

	// A data plane that stops reporting raises component_down, and its
	// rays count as offline; both clear when it reports again.
	t.Run("data plane down", func(t *testing.T) {
		e := c.newEnv(t)
		e.conns.put(conA, "ray-a-01", false)
		up := func() { e.report(replica, 0, tunnel{id: "t1", ray: conA, group: groupA}) }
		up()
		dp := e.componentID(kindDataPlane, replica)
		took := e.until(detectionLimit, nil, e.hasOpen(CategoryComponentDown+":"+dp))
		t.Logf("component_down raised after %s", took)
		e.until(detectionLimit, nil, e.hasOpen(CategoryRayOffline+":"+conA))
		if is := e.openIssues()[CategoryComponentDown+":"+dp]; is.Severity != adminapi.IssueSeverityCritical {
			t.Errorf("severity = %s", is.Severity)
		}
		e.until(detectionLimit, up, func() bool { return len(e.openIssues()) == 0 })
	})

	// Replaced replicas (#191): after a rolling update the old data plane
	// and control plane replicas stop reporting under their old names. They
	// leave the registry, the dashboard and their issues after
	// ReplicaRetention while a replica of the same kind reports; when none
	// reports, the stale replica stays listed and down.
	t.Run("replaced replicas expire FR-ADM-04", func(t *testing.T) {
		e := c.newEnv(t)
		const oldDP, newDP, oldCP = "dataplane-old-0", "dataplane-new-0", "controlplane-old-0"
		e.report(oldDP, 0)
		if _, err := e.owner.Exec(t.Context(), `INSERT INTO components (id, kind, external_key, name, first_seen_at, last_seen_at)
VALUES ($1, 'controlplane', $2, $2, $3, $3)`, uuid.Must(uuid.NewV7()), oldCP, e.clock.Now()); err != nil {
			t.Fatal(err)
		}
		if _, err := e.owner.Exec(t.Context(), `INSERT INTO observability_samples (replica, metric, label, value, updated_at)
VALUES ($1, $2, '', 3, $4), ($1, $3, '', 3, $4)`, oldCP, sampleIntegrity, sampleIntegritySeen, e.clock.Now()); err != nil {
			t.Fatal(err)
		}
		oldID := e.componentID(kindDataPlane, oldDP)
		// Complete outage: no data plane reports, the old one stays down.
		e.until(detectionLimit, nil, e.hasOpen(CategoryComponentDown+":"+oldID))
		e.clock.Advance(30 * time.Minute)
		e.until(20*time.Second, nil, e.hasOpen(CategoryComponentDown+":"+oldID))

		// A new replica reports: the old ones leave once they are older than
		// ReplicaRetention, which they already are.
		up := func() { e.report(newDP, 0) }
		e.until(detectionLimit, up, e.notOpen(CategoryComponentDown+":"+oldID))
		var n int
		if err := e.owner.QueryRow(t.Context(), `SELECT count(*) FROM components WHERE external_key IN ($1, $2)`, oldDP, oldCP).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Errorf("%d replaced replicas still registered", n)
		}
		// The control plane replica's samples leave with it, except its
		// accounted recording integrity count (ADR-0030).
		var metricsLeft []string
		rows, err := e.owner.Query(t.Context(), `SELECT metric FROM observability_samples WHERE replica = $1 ORDER BY metric`, oldCP)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var m string
			if err := rows.Scan(&m); err != nil {
				t.Fatal(err)
			}
			metricsLeft = append(metricsLeft, m)
		}
		rows.Close()
		if len(metricsLeft) != 1 || metricsLeft[0] != sampleIntegritySeen {
			t.Errorf("samples of the expired control plane replica = %v, want only %s", metricsLeft, sampleIntegritySeen)
		}
		resp, err := e.svc.GetDashboard(t.Context(), adminapi.GetDashboardRequestObject{})
		if err != nil {
			t.Fatal(err)
		}
		for _, comp := range adminapi.Dashboard(resp.(adminapi.GetDashboard200JSONResponse)).Components {
			if comp.State == adminapi.Down {
				t.Errorf("dashboard still lists a down component: %+v", comp)
			}
		}

		rec := httptest.NewRecorder()
		e.svc.StatusHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/status.json", nil))
		var st Status
		if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
			t.Fatal(err)
		}
		if len(st.Dataplanes) != 1 || st.Dataplanes[0].Name != newDP || st.Dataplanes[0].State != "online" {
			t.Errorf("status.json data planes = %+v, want only %s online", st.Dataplanes, newDP)
		}

		// oldDP comes back under its name and runs beside newDP for longer
		// than ReplacementWindow; then newDP stops while oldDP keeps
		// reporting. That is a lost replica, not a replaced one: newDP stays
		// registered and down until ReplicaRetention after its last report,
		// then leaves.
		const replicaRetention = 15 * time.Minute // the documented default (ADR-0030)
		besideFrom := e.clock.Now()
		e.until(7*time.Minute, func() { e.report(newDP, 0); e.report(oldDP, 0) }, func() bool {
			return e.clock.Now().Sub(besideFrom) >= 6*time.Minute
		})
		newID := e.componentID(kindDataPlane, newDP)
		var lastNew time.Time
		if err := e.owner.QueryRow(t.Context(), `SELECT last_seen_at FROM components WHERE id = $1`, newID).Scan(&lastNew); err != nil {
			t.Fatal(err)
		}
		keep := func() { e.report(oldDP, 0) }
		registered := func() bool {
			var n int
			if err := e.owner.QueryRow(t.Context(), `SELECT count(*) FROM components WHERE id = $1`, newID).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n == 1
		}
		since := func(d time.Duration) func() bool {
			return func() bool { return e.clock.Now().Sub(lastNew) >= d }
		}
		e.until(16*time.Minute, keep, since(replicaRetention-30*time.Second))
		if _, ok := e.openIssues()[CategoryComponentDown+":"+newID]; !ok || !registered() {
			t.Fatalf("stopped replica expired %s after its last report, before ReplicaRetention", e.clock.Now().Sub(lastNew))
		}
		e.until(time.Minute, keep, since(replicaRetention+e.svc.DetectInterval()))
		if _, ok := e.openIssues()[CategoryComponentDown+":"+newID]; ok || registered() {
			t.Errorf("stopped replica still registered %s after its last report", e.clock.Now().Sub(lastNew))
		}
	})

	// Replicas replaced by a restart, a reboot or a rolling update are hidden
	// at once; lost replicas still show down (#171, replaced_test.go).
	t.Run("replaced replicas FR-ADM-04 FR-MON-03", func(t *testing.T) { replacedReplicaScenarios(t, c) })

	// Certificate expiring: warning within 30 days, critical within 7,
	// resolved after renewal.
	t.Run("certificate expiring", func(t *testing.T) {
		e := c.newEnv(t)
		key := CategoryCertificateExpiry + ":" + certID
		e.certs.set(certID, "portal", start.Add(20*24*time.Hour))
		e.until(detectionLimit, nil, e.hasOpen(key))
		if is := e.openIssues()[key]; is.Severity != adminapi.IssueSeverityWarning {
			t.Errorf("20 days: severity %s", is.Severity)
		}
		e.certs.set(certID, "portal", start.Add(3*24*time.Hour))
		e.until(detectionLimit, nil, func() bool { return e.openIssues()[key].Severity == adminapi.IssueSeverityCritical })
		// A failing source keeps the issue open rather than resolving it.
		e.certs.mu.Lock()
		e.certs.err = errTest
		e.certs.mu.Unlock()
		e.clock.Advance(15 * time.Second)
		if err := e.svc.DetectOnce(t.Context()); err == nil {
			t.Error("DetectOnce hid the source error")
		}
		if !e.hasOpen(key)() {
			t.Error("issue resolved while its source failed")
		}
		e.certs.mu.Lock()
		e.certs.err = nil
		e.certs.mu.Unlock()
		e.certs.set(certID, "portal", start.Add(90*24*time.Hour))
		e.until(detectionLimit, nil, e.notOpen(key))
	})

	// Webhook failing: raised within 60 s of calls starting to fail,
	// cleared by the first successful call.
	t.Run("webhook failing", func(t *testing.T) {
		e := c.newEnv(t)
		key := CategoryWebhookOutage + ":" + hookID
		ok := func() { e.m.WebhookCalls.WithLabelValues(hookID, "success").Inc() }
		e.until(30*time.Second, ok, func() bool { return len(e.openIssues()) == 0 })
		fail := func() { e.m.WebhookCalls.WithLabelValues(hookID, "failure").Inc() }
		took := e.until(detectionLimit, fail, e.hasOpen(key))
		t.Logf("webhook_outage raised after %s", took)
		if is := e.openIssues()[key]; is.Subject.Type != adminapi.IssueSubjectTypeWebhookEndpoint {
			t.Errorf("subject = %+v", is.Subject)
		}
		e.until(detectionLimit, ok, e.notOpen(key))
	})

	// A leader change or restart starts the detector with an empty history.
	// An open webhook_outage stays open (same issue) instead of flapping,
	// also when no replica has published the endpoint's counters yet, and it
	// clears only after a success or WebhookQuiet without failures.
	t.Run("webhook outage survives a leader change", func(t *testing.T) {
		e := c.newEnv(t)
		key := CategoryWebhookOutage + ":" + hookID
		fail := func() { e.m.WebhookCalls.WithLabelValues(hookID, "failure").Inc() }
		e.until(detectionLimit, fail, e.hasOpen(key))
		first := e.openIssues()[key]

		// New leader with an empty history; failures continue.
		e.svc.det = newDetector()
		for range 4 {
			e.clock.Advance(e.svc.DetectInterval())
			fail()
			if err := e.svc.PublishOnce(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := e.svc.DetectOnce(t.Context()); err != nil {
				t.Fatal(err)
			}
			if got, ok := e.openIssues()[key]; !ok || got.Id != first.Id {
				t.Fatalf("issue flapped after a leader change: open=%v id %v -> %v", ok, first.Id, got.Id)
			}
		}

		// Restart where no replica has published the endpoint yet.
		if _, err := e.owner.Exec(t.Context(), `DELETE FROM observability_samples`); err != nil {
			t.Fatal(err)
		}
		e.svc.det = newDetector()
		e.clock.Advance(e.svc.DetectInterval())
		if err := e.svc.DetectOnce(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got, ok := e.openIssues()[key]; !ok || got.Id != first.Id || got.Title != first.Title {
			t.Fatalf("issue without samples not kept: open=%v %+v", ok, got)
		}

		// This replica regains leadership after another one held it for
		// longer than WebhookQuiet: its old history must not count as
		// covering the gap.
		e.clock.Advance(4 * time.Minute)
		for range 21 { // more than WebhookQuiet of runs by this replica
			e.clock.Advance(e.svc.DetectInterval())
			fail()
			if err := e.svc.PublishOnce(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := e.svc.DetectOnce(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		e.clock.Advance(10 * time.Minute) // another replica leads meanwhile
		if err := e.svc.PublishOnce(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := e.svc.DetectOnce(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got, ok := e.openIssues()[key]; !ok || got.Id != first.Id {
			t.Fatalf("issue resolved when leadership came back after a gap: open=%v", ok)
		}

		// No more calls at all: it clears once WebhookQuiet has passed
		// without a failure, not before.
		e.svc.det = newDetector()
		took := e.until(10*time.Minute, nil, e.notOpen(key))
		if took < 5*time.Minute {
			t.Errorf("cleared after %s, before WebhookQuiet without failures", took)
		}
	})

	// SIEM backlog: raised within 60 s when the backlog stops draining,
	// cleared once it drains.
	t.Run("siem backlog", func(t *testing.T) {
		e := c.newEnv(t)
		key := CategorySIEMLag + ":" + siemID
		n := 0.0
		e.m.SIEMBacklog.WithLabelValues(siemID).Set(0)
		e.until(20*time.Second, nil, func() bool { return len(e.openIssues()) == 0 })
		grow := func() { n += 25; e.m.SIEMBacklog.WithLabelValues(siemID).Set(n) }
		took := e.until(detectionLimit, grow, e.hasOpen(key))
		t.Logf("siem_lag raised after %s", took)
		drain := func() { n = max(0, n-200); e.m.SIEMBacklog.WithLabelValues(siemID).Set(n) }
		e.until(detectionLimit, drain, e.notOpen(key))
		// A huge backlog is critical at once.
		e.m.SIEMBacklog.WithLabelValues(siemID).Set(250000)
		e.until(20*time.Second, nil, func() bool { return e.openIssues()[key].Severity == adminapi.IssueSeverityCritical })
	})

	// Audit anchoring (issue #279, FR-AUD-03): with checkpoints but no
	// enabled TLS SIEM destination the issue is open (UDP does not count);
	// with one, it opens only once the newest checkpoint is older than
	// AnchorLag and still undelivered, and resolves when it is delivered.
	t.Run("audit anchor FR-AUD-03", func(t *testing.T) {
		e := c.newEnv(t)
		ctx := t.Context()
		key := CategoryAuditAnchor
		detect := func() map[string]adminapi.Issue {
			t.Helper()
			if err := e.svc.DetectOnce(ctx); err != nil {
				t.Fatal(err)
			}
			return e.openIssues()
		}
		exec := func(sql string, args ...any) {
			t.Helper()
			if _, err := e.owner.Exec(ctx, sql, args...); err != nil {
				t.Fatal(err)
			}
		}
		if _, ok := detect()[key]; ok {
			t.Fatal("audit_anchor open without any checkpoint")
		}
		h := strings.Repeat("a", 64)
		exec(`INSERT INTO audit_checkpoints (event_id, event_seq, time, through_event_id, through_seq, through_hash, event_count, hash)
			VALUES (gen_random_uuid(), 10, $1, gen_random_uuid(), 9, $2, 9, $2)`, start, h)
		if is, ok := detect()[key]; !ok || is.Severity != adminapi.IssueSeverityWarning || is.Subject != nil {
			t.Fatalf("no destination: issue %+v open=%v, want a warning", is, ok)
		}
		exec(`INSERT INTO siem_destinations (id, name, host, port, transport, format) VALUES (gen_random_uuid(), 'udp', 'siem.test', 514, 'udp', 'kv')`)
		if _, ok := detect()[key]; !ok {
			t.Fatal("a UDP destination resolved audit_anchor")
		}
		tlsID := uuid.New()
		exec(`INSERT INTO siem_destinations (id, name, host, port, transport, format) VALUES ($1, 'tls', 'siem.test', 6514, 'tcp_tls', 'kv')`, tlsID)
		exec(`INSERT INTO siem_cursors (destination_id, last_seq) VALUES ($1, 5)`, tlsID)
		if _, ok := detect()[key]; ok {
			t.Fatal("audit_anchor open for a checkpoint younger than AnchorLag")
		}
		e.clock.Advance(16 * time.Minute)
		if is, ok := detect()[key]; !ok || !strings.Contains(is.Title, "has not reached a SIEM") {
			t.Fatalf("undelivered checkpoint after 16 min: %+v open=%v", is, ok)
		}
		exec(`UPDATE siem_cursors SET last_seq = 11 WHERE destination_id = $1`, tlsID)
		if _, ok := detect()[key]; ok {
			t.Fatal("audit_anchor still open after delivery")
		}
	})

	// Recording integrity (recording.md section 5): a failed integrity
	// check on any replica raises a critical issue within 60 s. It stays
	// open while failures continue, survives a leader change without being
	// raised again, and resolves IntegrityClear after the last failure.
	t.Run("recording integrity", func(t *testing.T) {
		e := c.newEnv(t)
		key := CategoryRecordingIntegrity
		e.until(20*time.Second, nil, func() bool { return len(e.openIssues()) == 0 })
		failed := false
		fail := func() {
			if !failed {
				e.m.RecordingIntegrity.Inc()
				failed = true
			}
		}
		took := e.until(detectionLimit, fail, e.hasOpen(key))
		t.Logf("recording_integrity raised after %s", took)
		first := e.openIssues()[key]
		if first.Severity != adminapi.IssueSeverityCritical || first.Subject != nil {
			t.Errorf("issue = %+v", first)
		}

		// A new leader neither resolves nor re-counts the old failure.
		e.svc.det = newDetector()
		e.until(time.Minute, nil, func() bool { return true })
		got, ok := e.openIssues()[key]
		if !ok || got.Id != first.Id || !got.LastSeenAt.Equal(*first.LastSeenAt) {
			t.Fatalf("after leader change: open=%v %+v, want %+v", ok, got, first)
		}

		// Another failure an hour later refreshes the same issue.
		e.clock.Advance(time.Hour)
		failed = false
		e.until(detectionLimit, fail, func() bool {
			is := e.openIssues()[key]
			return is.LastSeenAt != nil && is.LastSeenAt.After(*first.LastSeenAt)
		})
		if got := e.openIssues()[key]; got.Id != first.Id {
			t.Fatalf("second failure opened a new issue")
		}

		// Not resolved before IntegrityClear after the last failure ...
		e.clock.Advance(23 * time.Hour)
		e.until(20*time.Second, nil, e.hasOpen(key))
		// ... and resolved after it, listed as resolved.
		e.clock.Advance(time.Hour)
		e.until(20*time.Second, nil, e.notOpen(key))
		resolved := adminapi.ListIssuesParamsStateResolved
		resp, err := e.svc.ListIssues(t.Context(), adminapi.ListIssuesRequestObject{Params: adminapi.ListIssuesParams{State: &resolved}})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, is := range resp.(adminapi.ListIssues200JSONResponse).Items {
			found = found || is.Id == first.Id
		}
		if !found {
			t.Error("resolved recording_integrity issue not listed")
		}

		// The accounted count survives: no new issue without a new failure.
		e.svc.det = newDetector()
		e.until(time.Minute, nil, func() bool { return true })
		if _, ok := e.openIssues()[key]; ok {
			t.Error("old failure raised again")
		}
	})

	// Revision drift: a data plane or ray stuck on an older
	// revision raises revision_drift within 60 s; it clears once it catches
	// up.
	t.Run("revision drift", func(t *testing.T) {
		e := c.newEnv(t)
		e.conns.put(conA, "ray-a-01", false)
		e.revision.Store(5)
		cur := uint64(5)
		conRev := uint64(5)
		rep := func() { e.report(replica, cur, tunnel{id: "t1", ray: conA, group: groupA, revision: conRev}) }
		e.until(30*time.Second, rep, func() bool { return len(e.openIssues()) == 0 })
		e.revision.Store(6) // new revision; data plane catches up, ray does not
		cur = 6
		took := e.until(detectionLimit, rep, e.hasOpen(CategoryRevisionDrift+":"+conA))
		t.Logf("revision_drift raised after %s", took)
		if _, ok := e.openIssues()[CategoryRevisionDrift+":"+e.componentID(kindDataPlane, replica)]; ok {
			t.Error("data plane on the current revision raised revision_drift")
		}
		conRev = 6
		e.until(detectionLimit, rep, e.notOpen(CategoryRevisionDrift+":"+conA))
	})

	// FR-ADM-04: the issues API filters, pages, orders open and critical
	// issues first and answers 404 and 400 as IF-1 defines.
	t.Run("issues API FR-ADM-04", func(t *testing.T) {
		e := c.newEnv(t)
		var want []issue
		for i := range 5 {
			id := uuid.New()
			sev := "warning"
			if i == 3 {
				sev = "critical"
			}
			want = append(want, issue{dedup: "test:" + id.String(), category: "test", severity: sev, title: "t", subjectType: "ray", subjectID: &id, subjectName: "n"})
			e.clock.Advance(time.Second)
		}
		if err := e.svc.syncIssues(t.Context(), e.clock.Now(), nil, want); err != nil {
			t.Fatal(err)
		}
		limit := 2
		resp, err := e.svc.ListIssues(t.Context(), adminapi.ListIssuesRequestObject{Params: adminapi.ListIssuesParams{Limit: &limit}})
		if err != nil {
			t.Fatal(err)
		}
		page := resp.(adminapi.ListIssues200JSONResponse)
		if len(page.Items) != 2 || page.NextCursor == nil || page.Items[0].Severity != adminapi.IssueSeverityCritical {
			t.Fatalf("page 1 = %+v", page)
		}
		seen := map[uuid.UUID]bool{}
		cur := page.NextCursor
		n := len(page.Items)
		for _, it := range page.Items {
			seen[it.Id] = true
		}
		for cur != nil {
			resp, _ := e.svc.ListIssues(t.Context(), adminapi.ListIssuesRequestObject{Params: adminapi.ListIssuesParams{Limit: &limit, Cursor: cur}})
			p := resp.(adminapi.ListIssues200JSONResponse)
			for _, it := range p.Items {
				if seen[it.Id] {
					t.Errorf("issue %s on two pages", it.Id)
				}
				seen[it.Id] = true
			}
			n += len(p.Items)
			cur = p.NextCursor
		}
		if n != 5 {
			t.Errorf("paged %d issues, want 5", n)
		}
		sev := adminapi.ListIssuesParamsSeverityCritical
		resp, _ = e.svc.ListIssues(t.Context(), adminapi.ListIssuesRequestObject{Params: adminapi.ListIssuesParams{Severity: &sev}})
		crit := resp.(adminapi.ListIssues200JSONResponse).Items
		if len(crit) != 1 {
			t.Fatalf("critical = %d", len(crit))
		}
		got, err := e.svc.GetIssue(t.Context(), adminapi.GetIssueRequestObject{Id: crit[0].Id})
		if err != nil {
			t.Fatal(err)
		}
		if g := adminapi.Issue(got.(adminapi.GetIssue200JSONResponse)); g.Id != crit[0].Id || g.ResolvedAt != nil || g.Subject == nil {
			t.Errorf("get = %+v", g)
		}
		if r, _ := e.svc.GetIssue(t.Context(), adminapi.GetIssueRequestObject{Id: uuid.New()}); r == nil {
			t.Error("nil response")
		} else if _, ok := r.(adminapi.GetIssue404ApplicationProblemPlusJSONResponse); !ok {
			t.Errorf("unknown id: %T", r)
		}
		bad := "not-a-cursor"
		if r, _ := e.svc.ListIssues(t.Context(), adminapi.ListIssuesRequestObject{Params: adminapi.ListIssuesParams{Cursor: &bad}}); r == nil {
			t.Error("nil response")
		} else if _, ok := r.(adminapi.ListIssues400ApplicationProblemPlusJSONResponse); !ok {
			t.Errorf("bad cursor: %T", r)
		}
		zero := 0
		if r, _ := e.svc.ListIssues(t.Context(), adminapi.ListIssuesRequestObject{Params: adminapi.ListIssuesParams{Limit: &zero}}); r == nil {
			t.Error("nil response")
		} else if _, ok := r.(adminapi.ListIssues400ApplicationProblemPlusJSONResponse); !ok {
			t.Errorf("limit 0: %T", r)
		}
		// Re-raising an open issue refreshes it instead of duplicating it.
		e.clock.Advance(time.Minute)
		if err := e.svc.syncIssues(t.Context(), e.clock.Now(), []string{"test"}, want[:1]); err != nil {
			t.Fatal(err)
		}
		open := e.openIssues()
		if len(open) != 1 {
			t.Errorf("open after sync = %d, want 1", len(open))
		}
		for _, is := range open {
			if !is.LastSeenAt.After(is.OpenedAt) {
				t.Errorf("last_seen_at not refreshed: %+v", is)
			}
		}
	})
}

// TestReplicaRetentionValidated: a retention that does not exceed
// ReportStale would expire replicas that are merely late (#191).
func TestReplicaRetentionValidated(t *testing.T) {
	pool, err := pgxpool.New(t.Context(), "postgres://observability@127.0.0.1:1/none")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	_, err = New(Options{Pool: pool, Replica: "controlplane-0", Thresholds: Thresholds{ReportStale: time.Minute, ReplicaRetention: time.Minute}})
	if err == nil {
		t.Error("New accepted ReplicaRetention equal to ReportStale")
	}
	if _, err := New(Options{Pool: pool, Replica: "controlplane-0"}); err != nil {
		t.Errorf("defaults rejected: %v", err)
	}
}
