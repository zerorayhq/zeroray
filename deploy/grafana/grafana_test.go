// The tests check that every metric the dashboards and rules use is
// documented in api/spec/observability.md, so they cannot drift from what
// the binaries expose (FR-MON-02, FR-MON-05).
package grafana

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/zerorayhq/zeroray/internal/platform/metrics"
)

func documented(t *testing.T) map[string]metrics.Type {
	t.Helper()
	spec, err := metrics.LoadSpec()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]metrics.Type{}
	for _, defs := range spec {
		for _, d := range defs {
			out[d.Name] = d.Type
		}
	}
	return out
}

// checkExpr reports metric names in expr that the spec does not document.
// Histogram series (_bucket, _sum, _count) map to their family.
func checkExpr(t *testing.T, where, expr string, doc map[string]metrics.Type) {
	t.Helper()
	for _, name := range MetricNames(expr) {
		if _, ok := doc[name]; ok {
			continue
		}
		if f := Family(name, func(f string) bool { return doc[f] == metrics.Histogram }); f != name {
			continue
		}
		t.Errorf("%s: %s is not documented in observability.md section 3.4", where, name)
	}
}

// TestDashboards_FR_MON_02_FR_MON_05: both dashboards parse, use a
// Prometheus data source variable, have unique uids and panel ids, and
// every query names documented metrics (FR-MON-02, FR-MON-05).
func TestDashboards_FR_MON_02_FR_MON_05(t *testing.T) {
	doc := documented(t)
	minQueries := map[string]int{"zeroray-overview.json": 20, "zeroray-security.json": 20}
	uids := map[string]bool{}
	for _, name := range Dashboards {
		d, err := LoadDashboard(name)
		if err != nil {
			t.Fatal(err)
		}
		if d.UID == "" || uids[d.UID] || d.Title == "" {
			t.Errorf("%s: needs a unique uid and a title, got %q %q", name, d.UID, d.Title)
		}
		uids[d.UID] = true
		if len(d.Templating.List) == 0 || d.Templating.List[0].Type != "datasource" || d.Templating.List[0].Query != "prometheus" {
			t.Errorf("%s: needs a Prometheus datasource variable: %+v", name, d.Templating)
		}
		ids := map[int]bool{}
		queries := 0
		for _, p := range d.Panels {
			if ids[p.ID] {
				t.Errorf("%s: panel id %d used twice", name, p.ID)
			}
			ids[p.ID] = true
			if p.Type != "row" && len(p.Targets) == 0 {
				t.Errorf("%s: panel %q has no query", name, p.Title)
			}
			for _, tg := range p.Targets {
				queries++
				checkExpr(t, name+": panel "+p.Title, tg.Expr, doc)
			}
		}
		if queries < minQueries[name] {
			t.Errorf("%s: only %d queries, want at least %d", name, queries, minQueries[name])
		}
	}
}

// TestSecurityDashboardRows_FR_MON_05: the security-and-access dashboard
// covers the areas of FR-MON-05 with documented metrics: sign-ins and
// failures by reason, access decisions and denials by reason (with the
// second-factor denials), revocations, stream rejects at data plane and
// ray, access requests and temporary grants, webhook calls and verdicts,
// admin changes, rays, audit and SIEM export (ADR-0077).
func TestSecurityDashboardRows_FR_MON_05(t *testing.T) {
	d, err := LoadDashboard("zeroray-security.json")
	if err != nil {
		t.Fatal(err)
	}
	var exprs []string
	for _, p := range d.Panels {
		for _, tg := range p.Targets {
			exprs = append(exprs, tg.Expr)
		}
	}
	all := strings.Join(exprs, "\n")
	for _, want := range []string{
		"zeroray_controlplane_logins_total",
		"zeroray_controlplane_login_failures_total",
		"zeroray_controlplane_sessions_active",
		"zeroray_controlplane_policy_decisions_total",
		`zeroray_controlplane_policy_denials_total`, // second_factor_required: second-factor denials
		"zeroray_controlplane_grants_issued_total",
		"zeroray_controlplane_revocations_total",
		"zeroray_dataplane_stream_rejects_total",
		"zeroray_ray_stream_rejects_total",
		"zeroray_controlplane_access_requests_total",
		"zeroray_controlplane_temporary_grants_total",
		"zeroray_controlplane_webhook_calls_total",
		"zeroray_controlplane_webhook_verdicts_total",
		`route="/api/webhook/v1/verdicts",code=~"4.."`, // refused verdict pushes
		`method=~"POST|PUT|PATCH|DELETE"`,
		"zeroray_controlplane_rays",
		"zeroray_controlplane_audit_events_total",
		"zeroray_dataplane_audit_events_dropped_total",
		"zeroray_controlplane_siem_backlog_events",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("security dashboard has no query with %s", want)
		}
	}
}

// TestAlertRules_FR_MON_02: the rule file has unique alert names, a
// severity and a summary on every rule, and names only documented metrics
// (FR-MON-02). Syntax is checked with promtool in the merge request.
func TestAlertRules_FR_MON_02(t *testing.T) {
	doc := documented(t)
	f, err := LoadRules()
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, g := range f.Groups {
		for _, r := range g.Rules {
			if r.Alert == "" || names[r.Alert] {
				t.Errorf("group %s: missing or duplicate alert name %q", g.Name, r.Alert)
			}
			names[r.Alert] = true
			if s := r.Labels["severity"]; s != "critical" && s != "warning" {
				t.Errorf("%s: severity %q", r.Alert, s)
			}
			if r.Annotations["summary"] == "" || r.For == "" {
				t.Errorf("%s: needs a summary and a for duration", r.Alert)
			}
			checkExpr(t, r.Alert, r.Expr, doc)
		}
	}
	if len(names) < 10 {
		t.Errorf("only %d alerts", len(names))
	}
}

// TestAfterEventList_FR_MON_05: every metric that the live check may miss
// is used by a dashboard or rule, documented, and carries a label with an
// open value set, so its series really appear only after an event; every
// other referenced metric is exported by a fresh binary or after the
// events the live check causes.
func TestAfterEventList_FR_MON_05(t *testing.T) {
	doc := documented(t)
	_, referenced, err := Referenced(func(n string) bool { return doc[n] == metrics.Histogram })
	if err != nil {
		t.Fatal(err)
	}
	after, err := AfterEvent()
	if err != nil {
		t.Fatal(err)
	}
	always := map[string]bool{}
	for _, c := range metrics.Components {
		names, err := metrics.AlwaysPresent(c)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range names {
			always[n] = true
		}
	}
	for name, why := range after {
		if !slices.Contains(referenced, name) {
			t.Errorf("%s: listed in %s but used by no dashboard or rule", name, AfterEventFile)
		}
		if _, ok := doc[name]; !ok || always[name] || why == "" {
			t.Errorf("%s: must be documented, appear only after an event and name that event", name)
		}
	}
	// Open-labelled metrics the live check triggers itself; see
	// test/e2e/metrics_test.go.
	triggered := []string{
		"zeroray_controlplane_http_requests_total", "zeroray_controlplane_grpc_requests_total",
		"zeroray_controlplane_rays", "zeroray_controlplane_revocations_total",
		"zeroray_dataplane_http_requests_total", "zeroray_dataplane_tunnels",
		// zeroray_<c>_ready: one series per readiness check, set at start.
		"zeroray_controlplane_ready", "zeroray_dataplane_ready", "zeroray_ray_ready",
	}
	for _, name := range referenced {
		if !always[name] && after[name] == "" && !slices.Contains(triggered, name) {
			t.Errorf("%s appears only after an event: list it in %s or trigger it in test/e2e/metrics_test.go", name, AfterEventFile)
		}
	}
}

// TestReadmeListsFiles: the README names every shipped file.
func TestReadmeListsFiles(t *testing.T) {
	raw, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range append(slices.Clone(Dashboards), Rules, AfterEventFile) {
		if !strings.Contains(string(raw), f) {
			t.Errorf("README.md does not mention %s", f)
		}
	}
}
