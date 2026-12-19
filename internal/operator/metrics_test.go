package operator

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

// TestMetricsMatchObservabilitySpec_FR_ADM_08: the operator's own metrics
// are exactly those of api/spec/observability.md section 3.5, with the
// same types and labels (ADR-0085, amendments of 2026-12-19, item 9.6).
func TestMetricsMatchObservabilitySpec_FR_ADM_08(t *testing.T) {
	raw, err := os.ReadFile("../../api/spec/observability.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	start := strings.Index(doc, "### 3.5 Operator metrics")
	if start < 0 {
		t.Fatal("section 3.5 not found")
	}
	section := doc[start:]
	if end := strings.Index(section[1:], "\n#"); end >= 0 {
		section = section[:end+1]
	}
	row := regexp.MustCompile("(?m)^\\| `(zeroray_operator_[a-z_]+)` \\| (counter|gauge|histogram) \\| ([^|]+) \\|")
	type spec struct{ typ, labels string }
	want := map[string]spec{}
	label := regexp.MustCompile("`([a-z_]+)`")
	for _, m := range row.FindAllStringSubmatch(section, -1) {
		var ls []string
		for _, l := range label.FindAllStringSubmatch(m[3], -1) {
			ls = append(ls, l[1])
		}
		slices.Sort(ls)
		want[m[1]] = spec{m[2], strings.Join(ls, ",")}
	}
	if len(want) == 0 {
		t.Fatal("no metrics in section 3.5")
	}

	reg := prometheus.NewRegistry()
	m := NewMetrics(reg)
	// Every vector needs one series to be gathered.
	m.Released.WithLabelValues(KindRayGroup, releaseRetained).Inc()
	m.Reconciles.WithLabelValues(KindRayGroup, "synced").Inc()
	m.DriftCorrections.WithLabelValues(KindRayGroup).Inc()
	m.TokenExpiry.WithLabelValues("system_administrator").Set(1)
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]spec{}
	for _, mf := range mfs {
		var ls []string
		for _, lp := range mf.GetMetric()[0].GetLabel() {
			ls = append(ls, lp.GetName())
		}
		slices.Sort(ls)
		typ := map[dto.MetricType]string{dto.MetricType_COUNTER: "counter", dto.MetricType_GAUGE: "gauge", dto.MetricType_HISTOGRAM: "histogram"}[mf.GetType()]
		got[mf.GetName()] = spec{typ, strings.Join(ls, ",")}
	}
	for name, w := range want {
		if g, ok := got[name]; !ok {
			t.Errorf("%s is in section 3.5 but not registered", name)
		} else if g != w {
			t.Errorf("%s: registered %+v, section 3.5 says %+v", name, g, w)
		}
	}
	for name := range got {
		if _, ok := want[name]; !ok {
			t.Errorf("%s is registered but not in section 3.5", name)
		}
	}
}
