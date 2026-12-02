// Package zabbix holds the Zabbix 7.0 LTS templates for ZeroRay
// (FR-MON-03). The test checks the template file against
// api/spec/observability.md so the templates cannot drift from the metrics
// the binaries expose.
package zabbix

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/zerorayhq/zeroray/internal/platform/metrics"
)

type preprocessing struct {
	Type       string   `yaml:"type"`
	Parameters []string `yaml:"parameters"`
}

type trigger struct {
	UUID       string `yaml:"uuid"`
	Expression string `yaml:"expression"`
	Name       string `yaml:"name"`
	Priority   string `yaml:"priority"`
}

type item struct {
	UUID          string            `yaml:"uuid"`
	Name          string            `yaml:"name"`
	Type          string            `yaml:"type"`
	Key           string            `yaml:"key"`
	ValueType     string            `yaml:"value_type"`
	URL           string            `yaml:"url"`
	Preprocessing []preprocessing   `yaml:"preprocessing"`
	MasterItem    map[string]string `yaml:"master_item"`
	Triggers      []trigger         `yaml:"triggers"`
	Prototypes    []trigger         `yaml:"trigger_prototypes"`
}

type discovery struct {
	UUID       string `yaml:"uuid"`
	Key        string `yaml:"key"`
	Type       string `yaml:"type"`
	Prototypes []item `yaml:"item_prototypes"`
	MacroPaths []struct {
		Macro string `yaml:"lld_macro"`
		Path  string `yaml:"path"`
	} `yaml:"lld_macro_paths"`
	Preprocessing []preprocessing   `yaml:"preprocessing"`
	MasterItem    map[string]string `yaml:"master_item"`
}

type template struct {
	UUID      string      `yaml:"uuid"`
	Template  string      `yaml:"template"`
	Items     []item      `yaml:"items"`
	Discovery []discovery `yaml:"discovery_rules"`
	Macros    []struct {
		Macro string `yaml:"macro"`
	} `yaml:"macros"`
	Valuemaps []struct {
		UUID string `yaml:"uuid"`
	} `yaml:"valuemaps"`
}

type export struct {
	Export struct {
		Version string `yaml:"version"`
		Groups  []struct {
			UUID string `yaml:"uuid"`
			Name string `yaml:"name"`
		} `yaml:"template_groups"`
		Templates []template `yaml:"templates"`
	} `yaml:"zabbix_export"`
}

// uuidV4 is the form Zabbix 7.0 accepts for uuid fields.
var uuidV4 = regexp.MustCompile(`^[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}$`)

// metricName extracts the metric name of a Prometheus pattern parameter.
var metricName = regexp.MustCompile(`^([a-zA-Z_:][a-zA-Z0-9_:]*)`)

var componentOf = map[string]string{
	"ZeroRay control plane by HTTP": metrics.ComponentControlPlane,
	"ZeroRay data plane by HTTP":    metrics.ComponentDataPlane,
	"ZeroRay ray by HTTP":           metrics.ComponentRay,
}

// TestTemplates_FR_MON_03 checks the Zabbix 7.0 export: version, unique
// UUIDv4s, one template per component, every Prometheus pattern names a
// metric that api/spec/observability.md documents for that component,
// dependent items name an existing master item, trigger expressions
// reference keys of their own template, and the control plane template
// discovers data planes and rays from /status.json (FR-MON-03).
func TestTemplates_FR_MON_03(t *testing.T) {
	raw, err := os.ReadFile("zeroray_templates.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc export
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	spec, err := metrics.LoadSpec()
	if err != nil {
		t.Fatal(err)
	}
	checks, err := metrics.LoadChecks()
	if err != nil {
		t.Fatal(err)
	}
	if doc.Export.Version != "7.0" {
		t.Errorf("version = %q, want 7.0", doc.Export.Version)
	}
	uuids := map[string]string{}
	seenUUID := func(u, what string) {
		if !uuidV4.MatchString(u) {
			t.Errorf("%s: uuid %q is not a UUIDv4 without dashes", what, u)
		}
		if prev, ok := uuids[u]; ok {
			t.Errorf("%s: uuid %s already used by %s", what, u, prev)
		}
		uuids[u] = what
	}
	for _, g := range doc.Export.Groups {
		seenUUID(g.UUID, "group "+g.Name)
	}
	if len(doc.Export.Templates) != len(componentOf) {
		t.Fatalf("templates = %d, want %d", len(doc.Export.Templates), len(componentOf))
	}
	for _, tpl := range doc.Export.Templates {
		comp, ok := componentOf[tpl.Template]
		if !ok {
			t.Errorf("unexpected template %q", tpl.Template)
			continue
		}
		seenUUID(tpl.UUID, tpl.Template)
		for _, v := range tpl.Valuemaps {
			seenUUID(v.UUID, tpl.Template+" valuemap")
		}
		documented := map[string]bool{}
		for _, d := range spec[comp] {
			documented[d.Name] = true
		}
		keys := map[string]item{}
		for _, it := range tpl.Items {
			if _, dup := keys[it.Key]; dup {
				t.Errorf("%s: duplicate key %s", tpl.Template, it.Key)
			}
			keys[it.Key] = it
		}
		macros := map[string]bool{}
		for _, m := range tpl.Macros {
			macros[m.Macro] = true
		}
		checkItem := func(it item, master map[string]item) {
			what := tpl.Template + " " + it.Key
			seenUUID(it.UUID, what)
			switch it.Type {
			case "HTTP_AGENT":
				for _, m := range regexp.MustCompile(`\{\$[A-Z0-9_.]+\}`).FindAllString(it.URL, -1) {
					if !macros[m] {
						t.Errorf("%s: URL uses undefined macro %s", what, m)
					}
				}
			case "DEPENDENT":
				if _, ok := master[it.MasterItem["key"]]; !ok {
					t.Errorf("%s: master item %q not in template", what, it.MasterItem["key"])
				}
			default:
				t.Errorf("%s: unexpected item type %s", what, it.Type)
			}
			for _, p := range it.Preprocessing {
				if p.Type != "PROMETHEUS_PATTERN" {
					continue
				}
				name := metricName.FindString(p.Parameters[0])
				if strings.HasPrefix(name, "zeroray_") && !documented[name] {
					t.Errorf("%s: pattern uses %s, not documented for %s in observability.md", what, name, comp)
				}
				if !strings.HasPrefix(name, "zeroray_") && !strings.HasPrefix(name, "go_") && !strings.HasPrefix(name, "process_") {
					t.Errorf("%s: pattern uses unknown metric %q", what, name)
				}
			}
			for _, tr := range append(it.Triggers, it.Prototypes...) {
				seenUUID(tr.UUID, what+" trigger "+tr.Name)
				if !strings.Contains(tr.Expression, "/"+tpl.Template+"/"+it.Key+")") && !strings.Contains(tr.Expression, "/"+tpl.Template+"/"+it.Key+",") {
					t.Errorf("%s: trigger %q does not reference its item: %s", what, tr.Name, tr.Expression)
				}
			}
		}
		for _, it := range tpl.Items {
			checkItem(it, keys)
		}
		lld := map[string]bool{}
		for _, d := range tpl.Discovery {
			seenUUID(d.UUID, tpl.Template+" "+d.Key)
			if _, ok := keys[d.MasterItem["key"]]; !ok {
				t.Errorf("%s: discovery master %q not in template", d.Key, d.MasterItem["key"])
			}
			for _, p := range d.Prototypes {
				checkItem(p, keys)
				if !strings.Contains(p.Key, "{#ID}") {
					t.Errorf("%s: prototype key %s lacks {#ID}", d.Key, p.Key)
				}
			}
			for _, p := range d.Preprocessing {
				if p.Type == "JSONPATH" {
					lld[p.Parameters[0]] = true
				}
			}
		}
		if comp == metrics.ComponentControlPlane && (!lld["$.dataplanes"] || !lld["$.rays"]) {
			t.Errorf("control plane template must discover $.dataplanes and $.rays, has %v", lld)
		}
		// Every readiness check of observability.md section 2.2 has an item.
		for _, chk := range checks[comp] {
			found := false
			for k := range keys {
				found = found || strings.HasSuffix(k, ".ready["+chk+"]")
			}
			if !found {
				t.Errorf("%s: no item for readiness check %s", tpl.Template, chk)
			}
		}
	}
}
