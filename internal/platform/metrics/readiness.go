package metrics

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"

	dto "github.com/prometheus/client_model/go"
)

// Checks maps a component to the readiness check names that
// api/spec/observability.md section 2.2 requires of it.
type Checks map[string][]string

// checkRow matches a row of the "Checks per component" table:
// | control plane | `database` | Passes when ... |
var checkRow = regexp.MustCompile("^\\|\\s*(control plane|data plane|ray)\\s*\\|\\s*`([a-z0-9_]+)`\\s*\\|")

var componentNames = map[string]string{
	"control plane": ComponentControlPlane,
	"data plane":    ComponentDataPlane,
	"ray":           ComponentRay,
}

// ParseChecks reads the readiness checks per component from section 2.2 of
// the observability convention.
func ParseChecks(r io.Reader) (Checks, error) {
	sc := bufio.NewScanner(r)
	in := false
	out := Checks{}
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "### ") || strings.HasPrefix(line, "## ") {
			in = strings.HasPrefix(line, "### 2.2 ")
			continue
		}
		if !in {
			continue
		}
		if m := checkRow.FindStringSubmatch(line); m != nil {
			c := componentNames[m[1]]
			out[c] = append(out[c], m[2])
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	for _, c := range Components {
		if len(out[c]) == 0 {
			return nil, fmt.Errorf("metrics: spec lists no readiness checks for %s (section 2.2 not found?)", c)
		}
	}
	return out, nil
}

// LoadChecks parses the readiness checks of the repository's copy of the
// observability convention.
func LoadChecks() (Checks, error) {
	f, err := os.Open(SpecPath())
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return ParseChecks(f)
}

// CheckReadiness reports every readiness check that section 2.2 requires
// of component but that zeroray_<component>_ready does not expose as a
// check label value (FR-MON-01, FR-MON-02). A component MAY add checks, so
// extra values are allowed. The Zabbix templates and the alert rules key on
// these names.
func CheckReadiness(checks Checks, component string, mfs []*dto.MetricFamily) []error {
	name := "zeroray_" + component + "_ready"
	var have []string
	for _, mf := range mfs {
		if mf.GetName() != name {
			continue
		}
		for _, m := range mf.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "check" {
					have = append(have, l.GetValue())
				}
			}
		}
	}
	var errs []error
	for _, want := range checks[component] {
		if !slices.Contains(have, want) {
			errs = append(errs, fmt.Errorf("%s: readiness check %q of observability.md section 2.2 is not exposed (have %v)", name, want, have))
		}
	}
	return errs
}
