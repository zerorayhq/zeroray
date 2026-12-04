// Package grafana holds the Grafana dashboards and Prometheus alert rules
// shipped for ZeroRay (WS10, FR-MON-02, FR-MON-05) and lists the metrics
// they use. The Helm chart carries byte-identical copies (FR-MON-04), the
// unit tests check every metric against api/spec/observability.md, and the
// live end-to-end test checks that a k3d installation exports them.
package grafana

import (
	"embed"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Files are the shipped dashboards and rules, by file name.
//
//go:embed zeroray-overview.json zeroray-security.json zeroray-alerts.yaml metrics-after-event.yaml
var Files embed.FS

// Dashboards are the file names of the shipped Grafana dashboards.
var Dashboards = []string{"zeroray-overview.json", "zeroray-security.json"}

// Rules is the file name of the Prometheus alerting rules.
const Rules = "zeroray-alerts.yaml"

// AfterEventFile lists the referenced metrics that a scrape shows only
// after an event (a labelled series that appears on first use).
const AfterEventFile = "metrics-after-event.yaml"

// metricRef matches a full metric name in PromQL.
var metricRef = regexp.MustCompile(`zeroray_[a-z0-9_]+`)

// Query is one PromQL expression and where it is used.
type Query struct {
	Where string // "<file>: panel <title>" or "<file>: <alert>"
	Expr  string
}

// Dashboard is the part of a dashboard file the checks read.
type Dashboard struct {
	Title      string `json:"title"`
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

// RuleFile is the part of the rule file the checks read.
type RuleFile struct {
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

// LoadDashboard parses a shipped dashboard.
func LoadDashboard(name string) (Dashboard, error) {
	var d Dashboard
	raw, err := Files.ReadFile(name)
	if err != nil {
		return d, err
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		return d, fmt.Errorf("%s: %w", name, err)
	}
	return d, nil
}

// LoadRules parses the shipped rule file.
func LoadRules() (RuleFile, error) {
	var f RuleFile
	raw, err := Files.ReadFile(Rules)
	if err != nil {
		return f, err
	}
	if err := yaml.Unmarshal(raw, &f); err != nil {
		return f, fmt.Errorf("%s: %w", Rules, err)
	}
	return f, nil
}

// Queries returns every PromQL expression of the dashboards and the rules.
func Queries() ([]Query, error) {
	var out []Query
	for _, name := range Dashboards {
		d, err := LoadDashboard(name)
		if err != nil {
			return nil, err
		}
		for _, p := range d.Panels {
			for _, t := range p.Targets {
				out = append(out, Query{Where: name + ": panel " + p.Title, Expr: t.Expr})
			}
		}
	}
	f, err := LoadRules()
	if err != nil {
		return nil, err
	}
	for _, g := range f.Groups {
		for _, r := range g.Rules {
			out = append(out, Query{Where: Rules + ": " + r.Alert, Expr: r.Expr})
		}
	}
	return out, nil
}

// MetricNames returns the metric names written out in expr. Names that are
// part of a regular expression (followed by "(" or ending in "_") are
// left out.
func MetricNames(expr string) []string {
	var out []string
	for _, loc := range metricRef.FindAllStringIndex(expr, -1) {
		name := expr[loc[0]:loc[1]]
		if loc[1] < len(expr) && expr[loc[1]] == '(' || strings.HasSuffix(name, "_") {
			continue
		}
		out = append(out, name)
	}
	return out
}

// Family maps a histogram series name (_bucket, _sum, _count) to its
// family when histogram reports whether a family is a histogram.
func Family(name string, histogram func(string) bool) string {
	for _, suf := range []string{"_bucket", "_sum", "_count"} {
		if f, ok := strings.CutSuffix(name, suf); ok && histogram(f) {
			return f
		}
	}
	return name
}

// Referenced returns the metric families the dashboards and rules use,
// sorted, with the places that use each.
func Referenced(histogram func(string) bool) (map[string][]string, []string, error) {
	qs, err := Queries()
	if err != nil {
		return nil, nil, err
	}
	refs := map[string][]string{}
	for _, q := range qs {
		for _, n := range MetricNames(q.Expr) {
			f := Family(n, histogram)
			refs[f] = append(refs[f], q.Where)
		}
	}
	names := make([]string, 0, len(refs))
	for n := range refs {
		names = append(names, n)
	}
	sort.Strings(names)
	return refs, names, nil
}

// AfterEvent returns the metrics of AfterEventFile with the event that
// makes each appear.
func AfterEvent() (map[string]string, error) {
	raw, err := Files.ReadFile(AfterEventFile)
	if err != nil {
		return nil, err
	}
	var m map[string]string
	if err := yaml.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("%s: %w", AfterEventFile, err)
	}
	return m, nil
}
