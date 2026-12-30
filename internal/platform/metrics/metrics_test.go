package metrics

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/prometheus/common/expfmt"

	"github.com/zerorayhq/zeroray/internal/platform/telemetry"
)

func loadSpec(t *testing.T) Spec {
	t.Helper()
	spec, err := LoadSpec()
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

// TestSpecParsed guards the parser: the tables of section 3.4 list 3 common
// metrics, 38 control plane (25 plus 10 database pool and 3 audit group
// commit metrics, #409), 12 data plane and 8 ray metrics.
func TestSpecParsed(t *testing.T) {
	spec := loadSpec(t)
	want := map[string]int{ComponentControlPlane: 3 + 25 + 13, ComponentDataPlane: 3 + 12, ComponentRay: 3 + 8}
	for c, n := range want {
		if got := len(spec[c]); got != n {
			t.Errorf("%s: parsed %d metrics, want %d: %v", c, got, n, spec[c])
		}
	}
	d, ok := spec.find(ComponentControlPlane, "zeroray_controlplane_http_requests_total")
	if !ok || d.Type != Counter || strings.Join(d.Labels, ",") != "method,route,code" {
		t.Errorf("http_requests_total parsed as %v", d)
	}
	if d, ok := spec.find(ComponentRay, "zeroray_ray_certificate_expiry_timestamp_seconds"); !ok || len(d.Labels) != 0 {
		t.Errorf("common metric not expanded for ray: %v", d)
	}
}

// TestDefinitionsMatchSpec_FR_MON_02: every metric of
// api/spec/observability.md section 3.4 is defined by the component's set
// with the specified type and labels, and the sets define nothing that is
// not documented (FR-MON-02).
func TestDefinitionsMatchSpec_FR_MON_02(t *testing.T) {
	spec := loadSpec(t)
	for _, c := range Components {
		t.Run(c, func(t *testing.T) {
			defs, err := Register(c, prometheus.NewRegistry())
			if err != nil {
				t.Fatal(err)
			}
			for _, err := range CheckDefinitions(spec, c, defs) {
				t.Error(err)
			}
		})
	}
}

// TestCheckDefinitionsCatchesDrift: the check fails on a missing, an
// undocumented and a relabeled metric (FR-MON-02).
func TestCheckDefinitionsCatchesDrift(t *testing.T) {
	spec := loadSpec(t)
	defs, _ := Register(ComponentRay, prometheus.NewRegistry())
	missing := defs[1:]
	if errs := CheckDefinitions(spec, ComponentRay, missing); len(errs) != 1 || !strings.Contains(errs[0].Error(), "not defined") {
		t.Errorf("missing metric: %v", errs)
	}
	extra := append(defs, Definition{Name: "zeroray_ray_surprise_total", Type: Counter})
	if errs := CheckDefinitions(spec, ComponentRay, extra); len(errs) != 1 || !strings.Contains(errs[0].Error(), "not documented") {
		t.Errorf("undocumented metric: %v", errs)
	}
	relabeled := append([]Definition{}, defs...)
	relabeled[2] = Definition{Name: relabeled[2].Name, Type: relabeled[2].Type, Labels: []string{"user_id"}}
	if errs := CheckDefinitions(spec, ComponentRay, relabeled); len(errs) != 1 {
		t.Errorf("relabeled metric: %v", errs)
	}
}

// exposition registers the platform metrics and the component's set the way
// a binary does and returns its /metrics body.
func exposition(t *testing.T, c string, use func(prometheus.Registerer)) []byte {
	t.Helper()
	reg := telemetry.NewRegistry(c, telemetry.BuildInfo{Version: "test", Revision: "abc"})
	use(reg)
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	enc := expfmt.NewEncoder(&buf, expfmt.NewFormat(expfmt.TypeTextPlain))
	for _, mf := range mfs {
		if err := enc.Encode(mf); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

// TestExpositionConforms_FR_MON_02 scrapes a registry built like a binary's
// (telemetry registry plus the set, with one observation per labeled
// metric) and checks it against the spec (FR-MON-02).
func TestExpositionConforms_FR_MON_02(t *testing.T) {
	spec := loadSpec(t)
	uses := map[string]func(prometheus.Registerer){
		ComponentControlPlane: func(r prometheus.Registerer) {
			m := NewControlPlane(r)
			m.HTTPRequests.WithLabelValues("GET", "/api/admin/v1/applications/{id}", "200").Inc()
			m.HTTPRequestDuration.WithLabelValues("GET", "/api/admin/v1/applications/{id}").Observe(0.004)
			m.GRPCRequests.WithLabelValues("zeroray.edge.v1.AccessService", "Authorize", "OK").Inc()
			m.GRPCRequestDuration.WithLabelValues("zeroray.edge.v1.AccessService", "Authorize").Observe(0.002)
			m.WebhookCalls.WithLabelValues("0193a6f0-0000-7000-8000-00000000e001", "success").Inc()
			m.Revocations.WithLabelValues("session_ended").Inc()
			m.Rays.WithLabelValues("0193a6f0-0000-7000-8000-00000000c001", "success").Set(2)
			m.SIEMBacklog.WithLabelValues("0193a6f0-0000-7000-8000-00000000d001").Set(10)
			m.PolicyDecisionTime.Observe(0.001)
			m.PolicyDecisionPhase.WithLabelValues("persist").Observe(0.003)
			m.DBPool.SetSource(func() PoolStats { return PoolStats{AcquireCount: 3, MaxConns: 16} })
			m.AuditGroupEvents.Observe(12)
			m.AuditGroupQueueWait.Observe(0.004)
			m.AuditGroupCommit.Observe(0.006)
		},
		ComponentDataPlane: func(r prometheus.Registerer) {
			m := NewDataPlane(r)
			m.HTTPRequests.WithLabelValues("http", "200").Inc()
			m.Tunnels.WithLabelValues("0193a6f0-0000-7000-8000-00000000c001").Set(1)
			m.StreamRejects.WithLabelValues("grant_expired").Inc()
			m.RemoteCloses.WithLabelValues("revoked").Inc()
			m.RemoteDropped.WithLabelValues("clipboard").Inc()
		},
		ComponentRay: func(r prometheus.Registerer) {
			m := NewRay(r)
			m.StreamRejects.WithLabelValues("target_not_allowed").Inc()
			m.TargetDialDuration.WithLabelValues("ssh").Observe(0.02)
			m.ConfigRevision.Set(418)
		},
	}
	for _, c := range Components {
		t.Run(c, func(t *testing.T) {
			mfs, err := ParseExposition(bytes.NewReader(exposition(t, c, uses[c])))
			if err != nil {
				t.Fatal(err)
			}
			for _, err := range CheckExposition(spec, c, mfs) {
				t.Error(err)
			}
		})
	}
}

// TestCheckExpositionCatchesDrift: an undocumented metric, a forbidden
// label, wrong buckets and a missing set all fail the check (FR-MON-02).
func TestCheckExpositionCatchesDrift(t *testing.T) {
	spec := loadSpec(t)
	c := ComponentRay
	cases := map[string]struct {
		use  func(prometheus.Registerer)
		want string
	}{
		"undocumented": {func(r prometheus.Registerer) {
			NewRay(r)
			r.MustRegister(prometheus.NewGauge(prometheus.GaugeOpts{Name: "zeroray_ray_surprise"}))
		}, "not documented"},
		"other component": {func(r prometheus.Registerer) {
			NewRay(r)
			r.MustRegister(prometheus.NewGauge(prometheus.GaugeOpts{Name: "zeroray_dataplane_edge_connected"}))
		}, "not documented"},
		"no prefix": {func(r prometheus.Registerer) {
			NewRay(r)
			r.MustRegister(prometheus.NewGauge(prometheus.GaugeOpts{Name: "tunnels_up"}))
		}, "without the zeroray_ prefix"},
		"missing set": {func(prometheus.Registerer) {}, "specified but not exposed"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			mfs, err := ParseExposition(bytes.NewReader(exposition(t, c, tc.use)))
			if err != nil {
				t.Fatal(err)
			}
			errs := CheckExposition(spec, c, mfs)
			found := false
			for _, e := range errs {
				found = found || strings.Contains(e.Error(), tc.want)
			}
			if !found {
				t.Errorf("want an error containing %q, got %v", tc.want, errs)
			}
		})
	}

	// Wrong label and wrong buckets on a specified name.
	body := `# TYPE zeroray_ray_tunnels gauge
zeroray_ray_tunnels{user_id="u1"} 1
# TYPE zeroray_ray_target_dial_duration_seconds histogram
zeroray_ray_target_dial_duration_seconds_bucket{protocol="ssh",le="0.1"} 1
zeroray_ray_target_dial_duration_seconds_bucket{protocol="ssh",le="+Inf"} 1
zeroray_ray_target_dial_duration_seconds_sum{protocol="ssh"} 0.05
zeroray_ray_target_dial_duration_seconds_count{protocol="ssh"} 1
`
	mfs, err := ParseExposition(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	joined := ""
	for _, e := range CheckExposition(spec, c, mfs) {
		joined += e.Error() + "\n"
	}
	for _, want := range []string{"sample has labels [user_id]", "buckets are not a fixed set"} {
		if !strings.Contains(joined, want) {
			t.Errorf("want %q in:\n%s", want, joined)
		}
	}
}

// TestPreinitializedSeries: bounded label values exist before the first
// event, so rate() and dashboards see zero instead of no data (FR-MON-02).
func TestPreinitializedSeries(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := NewControlPlane(reg)
	if n := testutil.CollectAndCount(m.PolicyDecisions); n != 3 {
		t.Errorf("policy_decisions_total series = %d, want 3 (allow, deny, pending)", n)
	}
	// Every decision phase has a series before the first decision
	// (NFR-PERF-03, ADR-0090 decision 3).
	if n := testutil.CollectAndCount(m.PolicyDecisionPhase); n != len(DecisionPhases) {
		t.Errorf("policy_decision_phase_duration_seconds series = %d, want %d", n, len(DecisionPhases))
	}
	d := NewDataPlane(prometheus.NewRegistry())
	if n := testutil.CollectAndCount(d.RemoteSessions); n != 4 {
		t.Errorf("remote_sessions series = %d, want 4", n)
	}
	// An alert on any increase needs the zero series (#110 note 2726).
	if n := testutil.CollectAndCount(d.AuditDropped); n != 2 {
		t.Errorf("audit_events_dropped_total series = %d, want 2 (refused, buffer_full)", n)
	}
}

// TestNamedReasons_FR_MON_05: the reason values that section 3.4 names
// for the sign-in, denial, access request and temporary grant counters
// are exactly the sets the code uses, and each set is pre-initialized, so
// the security dashboard sees the first event (FR-MON-05, ADR-0077).
func TestNamedReasons_FR_MON_05(t *testing.T) {
	raw, err := os.ReadFile(SpecPath())
	if err != nil {
		t.Fatal(err)
	}
	meaning := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		cells := strings.Split(line, "|")
		if len(cells) < 6 {
			continue
		}
		if m := regexp.MustCompile("^\\s*`(zeroray_[a-z_]+)`\\s*$").FindStringSubmatch(cells[1]); m != nil {
			meaning[m[1]] = strings.Join(cells[4:len(cells)-1], "|")
		}
	}
	m := NewControlPlane(prometheus.NewRegistry())
	for _, c := range []struct {
		metric string
		set    []string
		vec    *prometheus.CounterVec
	}{
		{"zeroray_controlplane_login_failures_total", LoginFailureReasons, m.LoginFailures},
		{"zeroray_controlplane_policy_denials_total", DenyReasons, m.PolicyDenials},
		{"zeroray_controlplane_access_requests_total", AccessRequestReasons, m.AccessRequests},
		{"zeroray_controlplane_temporary_grants_total", TemporaryGrantReasons, m.TemporaryGrants},
	} {
		text, ok := meaning[c.metric]
		if !ok {
			t.Errorf("%s: no row in section 3.4", c.metric)
			continue
		}
		// The named values are the backticked snake_case words of the
		// meaning; "deny" and "pending" name outcomes, not reasons.
		var named []string
		for _, v := range regexp.MustCompile("`([a-z_]+)`").FindAllStringSubmatch(text, -1) {
			if v[1] != "deny" {
				named = append(named, v[1])
			}
		}
		if strings.Join(named, ",") != strings.Join(c.set, ",") {
			t.Errorf("%s: section 3.4 names %v, code uses %v", c.metric, named, c.set)
		}
		if n := testutil.CollectAndCount(c.vec); n != len(c.set) {
			t.Errorf("%s: %d series before the first event, want %d", c.metric, n, len(c.set))
		}
		for _, v := range c.set {
			if err := checkLabelValue("reason", v); err != nil {
				t.Error(err)
			}
		}
	}
	if n := testutil.CollectAndCount(m.Logins); n != 2 {
		t.Errorf("logins_total series = %d, want 2 (success, failure)", n)
	}
	if got := Reason("idp_error:access_denied", LoginFailureReasons); got != OtherValue {
		t.Errorf("Reason outside the set = %q, want %q", got, OtherValue)
	}
}

// TestChecksParsed guards the readiness table parser of section 2.2.
func TestChecksParsed(t *testing.T) {
	checks, err := LoadChecks()
	if err != nil {
		t.Fatal(err)
	}
	want := Checks{
		ComponentControlPlane: {"database", "pkcs11", "jobs"},
		ComponentDataPlane:    {"config", "tls"},
		ComponentRay:          {"tunnel", "config"},
	}
	for c, w := range want {
		if strings.Join(checks[c], ",") != strings.Join(w, ",") {
			t.Errorf("%s checks = %v, want %v", c, checks[c], w)
		}
	}
}

// TestCheckReadiness_FR_MON_02: a missing or renamed readiness check fails,
// an added one passes.
func TestCheckReadiness_FR_MON_02(t *testing.T) {
	checks, err := LoadChecks()
	if err != nil {
		t.Fatal(err)
	}
	body := `# TYPE zeroray_ray_ready gauge
zeroray_ray_ready{check="config"} 1
zeroray_ray_ready{check="ray"} 1
zeroray_ray_ready{check="shutdown"} 1
`
	mfs, err := ParseExposition(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	errs := CheckReadiness(checks, ComponentRay, mfs)
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), `"tunnel"`) {
		t.Errorf("errors = %v, want one for tunnel", errs)
	}
	body += `zeroray_ray_ready{check="tunnel"} 0
`
	mfs, _ = ParseExposition(strings.NewReader(body))
	if errs := CheckReadiness(checks, ComponentRay, mfs); len(errs) != 0 {
		t.Errorf("errors = %v, want none", errs)
	}
}

// TestLabelValues_FR_MON_02: label values outside the bounded sets of
// observability.md section 3.2 fail the exposition check: raw paths,
// unknown methods, user names, upper-case reasons and non-ID groups.
func TestLabelValues_FR_MON_02(t *testing.T) {
	good := map[string][]string{
		"method":       {"GET", "PATCH", "other"},
		"route":        {"/api/admin/v1/applications/{id}", "/api/admin/v1/sessions/{id}:terminate", "/healthz", "/api/admin/v1/v2", "unmatched"},
		"code":         {"200", "503"},
		"grpc_code":    {"OK", "PermissionDenied"},
		"grpc_service": {"zeroray.edge.v1.AccessService"},
		"protocol":     {"http", "telnet"},
		"stream_type":  {"tcp", "remote"},
		"outcome":      {"success", "pending"},
		"reason":       {"target_unreachable", "other", "4001"},
		"opcode":       {"clipboard", "zeroray-recording-ack", "other"},
		"ray_group":    {"0193a6f0-0000-7000-8000-00000000c001"},
		"check":        {"database", "shutdown"},
	}
	bad := map[string][]string{
		"method":      {"PROPFIND", "get"},
		"route":       {"/api/admin/v1/applications/0193a6f0-0000-7000-8000-00000000c001", "/api/admin/v1/sessions/42:terminate", "/a?x=1", "/a%20b", ""},
		"code":        {"20", "600", "OK", "0200"},
		"grpc_code":   {"permission_denied"},
		"protocol":    {"ftp"},
		"stream_type": {"udp"},
		"outcome":     {"ok"},
		"reason":      {"TARGET_UNREACHABLE", "dial tcp 10.0.0.1:22: refused"},
		"ray_group":   {"group-a", "alice"},
		"endpoint":    {"https://siem.example/"},
		"opcode":      {"img", "Clipboard"},
	}
	for l, vs := range good {
		for _, v := range vs {
			if err := checkLabelValue(l, v); err != nil {
				t.Errorf("%s=%q rejected: %v", l, v, err)
			}
		}
	}
	for l, vs := range bad {
		for _, v := range vs {
			if checkLabelValue(l, v) == nil {
				t.Errorf("%s=%q accepted", l, v)
			}
		}
	}
	body := `# TYPE zeroray_ray_stream_rejects_total counter
zeroray_ray_stream_rejects_total{reason="TARGET_NOT_ALLOWED"} 1
`
	mfs, err := ParseExposition(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range CheckExposition(loadSpec(t), ComponentRay, mfs) {
		found = found || strings.Contains(e.Error(), "outside the values of observability.md section 3.2")
	}
	if !found {
		t.Error("CheckExposition accepted an upper-case reason")
	}
}

// TestRouteTemplatesAccepted_FR_MON_02: every path template of the
// OpenAPI documents in api/openapi, under the Admin API base, is a valid
// route label value.
func TestRouteTemplatesAccepted_FR_MON_02(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(filepath.Dir(SpecPath()), "..", "openapi", "*.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no OpenAPI documents: %v", err)
	}
	path := regexp.MustCompile(`(?m)^  (/\S+):$`)
	n := 0
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range path.FindAllStringSubmatch(string(raw), -1) {
			n++
			if err := checkLabelValue("route", "/api/admin/v1"+m[1]); err != nil {
				t.Errorf("%s: %v", filepath.Base(f), err)
			}
		}
	}
	if n < 20 {
		t.Errorf("found only %d path templates", n)
	}
}
