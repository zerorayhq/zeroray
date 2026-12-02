// Package grafana holds the sample Grafana dashboard and Prometheus alert
// rules for ZeroRay (WS10). The test checks that every metric they use is
// documented in api/spec/observability.md, so they cannot drift from what
// the binaries expose (FR-MON-02).
package grafana

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/zerorayhq/zeroray/internal/platform/metrics"
)

// metricRef matches a full metric name in PromQL. Names inside a regular
// expression selector (followed by "(") are skipped.
var metricRef = regexp.MustCompile(`zeroray_[a-z0-9_]+`)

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
	for _, loc := range metricRef.FindAllStringIndex(expr, -1) {
		name := expr[loc[0]:loc[1]]
		if loc[1] < len(expr) && expr[loc[1]] == '(' || strings.HasSuffix(name, "_") {
			continue // part of a regular expression
		}
		if _, ok := doc[name]; ok {
			continue
		}
		family := name
		for _, suf := range []string{"_bucket", "_sum", "_count"} {
			family = strings.TrimSuffix(family, suf)
		}
		if doc[family] == metrics.Histogram && family != name {
			continue
		}
		t.Errorf("%s: %s is not documented in observability.md section 3.4", where, name)
	}
}

// TestDashboard_FR_MON_02: the dashboard parses, uses a Prometheus data
// source variable, and every query names documented metrics (FR-MON-02).
func TestDashboard_FR_MON_02(t *testing.T) {
	doc := documented(t)
	raw, err := os.ReadFile("zeroray-overview.json")
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		UID        string `json:"uid"`
		Templating struct {
			List []struct {
				Name, Type, Query string
			} `json:"list"`
		} `json:"templating"`
		Panels []struct {
			ID      int    `json:"id"`
			Type    string `json:"type"`
			Title   string `json:"title"`
			Targets []struct {
				Expr string `json:"expr"`
			} `json:"targets"`
		} `json:"panels"`
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	if d.UID == "" || len(d.Templating.List) == 0 || d.Templating.List[0].Type != "datasource" || d.Templating.List[0].Query != "prometheus" {
		t.Errorf("dashboard needs a uid and a Prometheus datasource variable: %+v", d.Templating)
	}
	ids := map[int]bool{}
	queries := 0
	for _, p := range d.Panels {
		if ids[p.ID] {
			t.Errorf("panel id %d used twice", p.ID)
		}
		ids[p.ID] = true
		if p.Type != "row" && len(p.Targets) == 0 {
			t.Errorf("panel %q has no query", p.Title)
		}
		for _, tg := range p.Targets {
			queries++
			checkExpr(t, "panel "+p.Title, tg.Expr, doc)
		}
	}
	if queries < 20 {
		t.Errorf("only %d queries; the dashboard should cover all three components", queries)
	}
}

// TestAlertRules_FR_MON_02: the rule file has unique alert names, a
// severity and a summary on every rule, and names only documented metrics
// (FR-MON-02). Syntax is checked with promtool in the merge request.
func TestAlertRules_FR_MON_02(t *testing.T) {
	doc := documented(t)
	raw, err := os.ReadFile("zeroray-alerts.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Groups []struct {
			Name  string `yaml:"name"`
			Rules []struct {
				Alert       string            `yaml:"alert"`
				Expr        string            `yaml:"expr"`
				For         string            `yaml:"for"`
				Labels      map[string]string `yaml:"labels"`
				Annotations map[string]string `yaml:"annotations"`
			} `yaml:"rules"`
		} `yaml:"groups"`
	}
	if err := yaml.Unmarshal(raw, &f); err != nil {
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
