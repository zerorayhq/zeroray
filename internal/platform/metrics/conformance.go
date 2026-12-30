package metrics

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

// Spec is the metric list of api/spec/observability.md section 3.4, by
// component.
type Spec map[string][]Definition

// specRow matches one row of a section 3.4 table:
// | `name` | type | labels | meaning |
var specRow = regexp.MustCompile("^\\|\\s*`(zeroray_[a-z0-9_<>]+)`\\s*\\|\\s*(counter|gauge|histogram)\\s*\\|([^|]*)\\|")

var labelName = regexp.MustCompile("`([a-z_]+)`")

// ParseSpec reads api/spec/observability.md and returns the required
// metrics of section 3.4 per component. Rows of the "All components" table
// (names with <c>) are expanded for every component.
func ParseSpec(r io.Reader) (Spec, error) {
	sc := bufio.NewScanner(r)
	in := false
	spec := Spec{}
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "### ") || strings.HasPrefix(line, "## ") {
			in = strings.HasPrefix(line, "### 3.4 ")
			continue
		}
		if !in {
			continue
		}
		m := specRow.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		var labels []string
		for _, l := range labelName.FindAllStringSubmatch(m[3], -1) {
			labels = append(labels, l[1])
		}
		d := Definition{Name: m[1], Type: Type(m[2]), Labels: labels}
		if strings.Contains(d.Name, "<c>") {
			for _, c := range Components {
				e := d
				e.Name = strings.Replace(d.Name, "<c>", c, 1)
				e.Labels = slices.Clone(labels)
				spec[c] = append(spec[c], e)
			}
			continue
		}
		c, ok := componentOf(d.Name)
		if !ok {
			return nil, fmt.Errorf("metrics: spec row names unknown component: %s", d.Name)
		}
		spec[c] = append(spec[c], d)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	for _, c := range Components {
		if len(spec[c]) == 0 {
			return nil, fmt.Errorf("metrics: spec lists no metrics for %s (section 3.4 not found?)", c)
		}
	}
	return spec, nil
}

// SpecPath returns the path of api/spec/observability.md in the source tree
// this package was built from. Tests in any package use it to load the spec.
func SpecPath() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..", "..", "api", "spec", "observability.md")
}

// LoadSpec parses the specification at SpecPath.
func LoadSpec() (Spec, error) {
	f, err := os.Open(SpecPath())
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return ParseSpec(f)
}

func componentOf(name string) (string, bool) {
	for _, c := range Components {
		if strings.HasPrefix(name, "zeroray_"+c+"_") {
			return c, true
		}
	}
	return "", false
}

func (s Spec) find(component, name string) (Definition, bool) {
	for _, d := range s[component] {
		if d.Name == name {
			return d, true
		}
	}
	return Definition{}, false
}

// CheckDefinitions compares a component's metric set plus
// PlatformDefinitions with the specification: every specified metric must
// be defined with the same type and labels, and nothing else may be
// defined. It returns one error per difference.
func CheckDefinitions(spec Spec, component string, defs []Definition) []error {
	var errs []error
	all := append(PlatformDefinitions(component), defs...)
	seen := map[string]bool{}
	for _, d := range all {
		if seen[d.Name] {
			errs = append(errs, fmt.Errorf("%s: defined twice", d.Name))
		}
		seen[d.Name] = true
		want, ok := spec.find(component, d.Name)
		if !ok {
			errs = append(errs, fmt.Errorf("%s: not documented in observability.md section 3.4", d.Name))
			continue
		}
		if d.Type != want.Type || !slices.Equal(d.Labels, want.Labels) {
			errs = append(errs, fmt.Errorf("%s: defined as %s %v, specified as %s %v", d.Name, d.Type, d.Labels, want.Type, want.Labels))
		}
	}
	for _, want := range spec[component] {
		if !seen[want.Name] {
			errs = append(errs, fmt.Errorf("%s: specified but not defined", want.Name))
		}
	}
	return errs
}

// ParseExposition parses a /metrics response body in the Prometheus text
// format.
func ParseExposition(r io.Reader) ([]*dto.MetricFamily, error) {
	p := expfmt.NewTextParser(model.UTF8Validation)
	m, err := p.TextToMetricFamilies(r)
	if err != nil {
		return nil, err
	}
	out := make([]*dto.MetricFamily, 0, len(m))
	for _, mf := range m {
		out = append(out, mf)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].GetName() < out[j].GetName() })
	return out, nil
}

// AlwaysPresent returns the names of the component's metric families that
// appear in every exposition: build_info and every metric of the set that
// has no labels or whose label values the set initializes. A binary that
// registered its set exposes all of them.
func AlwaysPresent(component string) ([]string, error) {
	reg := prometheus.NewRegistry()
	if _, err := Register(component, reg); err != nil {
		return nil, err
	}
	mfs, err := reg.Gather()
	if err != nil {
		return nil, err
	}
	names := []string{PlatformDefinitions(component)[0].Name}
	for _, mf := range mfs {
		names = append(names, mf.GetName())
	}
	sort.Strings(names)
	return names, nil
}

// CheckExposition checks the metric families a binary exposes against the
// specification (FR-MON-02):
//   - every zeroray_* family is specified for this component, with the
//     specified type and exactly the specified labels on every sample;
//   - label values come from the bounded sets of section 3.2;
//   - histogram buckets are one of the fixed sets of section 3.3;
//   - every family of AlwaysPresent is exposed.
//
// Families without the zeroray_ prefix must be go_* or process_*
// (section 3.1).
func CheckExposition(spec Spec, component string, mfs []*dto.MetricFamily) []error {
	var errs []error
	got := map[string]bool{}
	for _, mf := range mfs {
		name := mf.GetName()
		got[name] = true
		if !strings.HasPrefix(name, "zeroray_") {
			if !strings.HasPrefix(name, "go_") && !strings.HasPrefix(name, "process_") {
				errs = append(errs, fmt.Errorf("%s: metric without the zeroray_ prefix", name))
			}
			continue
		}
		want, ok := spec.find(component, name)
		if !ok {
			errs = append(errs, fmt.Errorf("%s: exposed but not documented for %s in observability.md section 3.4", name, component))
			continue
		}
		if t := typeOf(mf.GetType()); t != want.Type {
			errs = append(errs, fmt.Errorf("%s: exposed as %s, specified as %s", name, t, want.Type))
		}
		wantLabels := slices.Clone(want.Labels)
		sort.Strings(wantLabels)
		for _, m := range mf.GetMetric() {
			var labels []string
			for _, lp := range m.GetLabel() {
				labels = append(labels, lp.GetName())
			}
			sort.Strings(labels)
			if !slices.Equal(labels, wantLabels) {
				errs = append(errs, fmt.Errorf("%s: sample has labels %v, specified %v", name, labels, want.Labels))
				break
			}
			if err := checkValues(name, m); err != nil {
				errs = append(errs, err)
				break
			}
			if h := m.GetHistogram(); h != nil {
				if err := checkBuckets(name, h); err != nil {
					errs = append(errs, err)
					break
				}
			}
		}
	}
	required, err := AlwaysPresent(component)
	if err != nil {
		return append(errs, err)
	}
	for _, n := range required {
		if !got[n] {
			errs = append(errs, fmt.Errorf("%s: specified but not exposed", n))
		}
	}
	return errs
}

func typeOf(t dto.MetricType) Type {
	switch t {
	case dto.MetricType_COUNTER:
		return Counter
	case dto.MetricType_GAUGE:
		return Gauge
	case dto.MetricType_HISTOGRAM:
		return Histogram
	}
	return Type(strings.ToLower(t.String()))
}

var errBuckets = errors.New("buckets are not a fixed set of observability.md section 3.3")

func checkBuckets(name string, h *dto.Histogram) error {
	var bounds []float64
	for _, b := range h.GetBucket() {
		if !math.IsInf(b.GetUpperBound(), +1) {
			bounds = append(bounds, b.GetUpperBound())
		}
	}
	var sets [][]float64
	switch {
	case strings.HasSuffix(name, "_seconds"):
		sets = [][]float64{LatencyBuckets, DurationBuckets}
	case strings.HasSuffix(name, "_bytes"):
		sets = [][]float64{SizeBuckets}
	default:
		sets = [][]float64{CountBuckets}
	}
	for _, s := range sets {
		if slices.Equal(bounds, s) {
			return nil
		}
	}
	return fmt.Errorf("%s: %w: %v", name, errBuckets, bounds)
}

// checkValues reports the first label value of a sample that section 3.2
// does not allow.
func checkValues(name string, m *dto.Metric) error {
	for _, lp := range m.GetLabel() {
		if err := checkLabelValue(lp.GetName(), lp.GetValue()); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return nil
}
