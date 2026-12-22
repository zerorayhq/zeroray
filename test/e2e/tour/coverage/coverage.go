// Package coverage is the tour-coverage guard of the feature tour
// (ADR-0061): it validates the catalogue (test/e2e/tour/catalogue) against
// its JSON Schema and checks that the catalogue keeps up with the product.
//
// It fails when a catalogue entry is invalid; when an active feature has no
// spec or a spec has no catalogue entry; when a quarantine is past its date;
// when a requirement of gate V1 is neither in a feature nor excluded with a
// reason; and when an Admin API operation (web/admin/src/generated/operations.ts),
// an admin page (web/admin/src/nav.ts) or a portal route (web/portal/src/App.tsx)
// is not listed in the covers of any feature. Generated features (the RBAC
// matrix and the page baseline) do not count as functional coverage.
package coverage

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"

	"github.com/zerorayhq/zeroray/test/e2e/traceability"
)

// Paths of the guard's inputs relative to the repository root.
const (
	TourDir       = "test/e2e/tour"
	SpecPath      = "docs/spec/zeroray-specification.md"
	OperationsTS  = "web/admin/src/generated/operations.ts"
	NavTS         = "web/admin/src/nav.ts"
	PortalAppTSX  = "web/portal/src/App.tsx"
	catalogueDir  = TourDir + "/catalogue"
	schemaPath    = TourDir + "/schema/catalogue.schema.json"
	profileSchema = TourDir + "/schema/profile.schema.json"
	profilesDir   = TourDir + "/profiles"
	scenariosDir  = TourDir + "/scenarios"
	excludedFile  = "excluded.yaml"
	gateForGuard  = "V1"
	dateLayout    = "2006-01-02"
	maxCaseIDSize = 60
)

// Feature is the part of a catalogue entry the guard needs.
type Feature struct {
	ID            string              `json:"id"`
	Title         string              `json:"title"`
	Requirements  []string            `json:"requirements"`
	Status        string              `json:"status"`
	Level         string              `json:"level"`
	Generated     bool                `json:"generated"`
	Covers        Covers              `json:"covers"`
	Spec          string              `json:"spec"`
	Data          string              `json:"data"`
	Matrix        map[string][]string `json:"matrix"`
	Needs         []string            `json:"needs"`
	Roles         []string            `json:"roles"`
	OptionalRoles []string            `json:"optional_roles"`
	Until         string              `json:"until"`
	Area          string              `json:"-"`
	File          string              `json:"-"`
}

// Covers lists what a feature exercises.
type Covers struct {
	Pages        []string `json:"pages"`
	PortalRoutes []string `json:"portal_routes"`
	Operations   []string `json:"operations"`
}

// Result of a check.
type Result struct {
	Features []Feature
	Problems []string
	// Uncovered requirement IDs of gate V1 that are only excluded.
	Excluded []string
}

// Check runs every check against the repository at root. today decides
// whether a quarantine has expired.
func Check(root string, today time.Time) (Result, error) {
	var r Result
	schema, err := compileSchema(filepath.Join(root, schemaPath))
	if err != nil {
		return r, err
	}
	files, err := filepath.Glob(filepath.Join(root, catalogueDir, "*.yaml"))
	if err != nil {
		return r, err
	}
	sort.Strings(files)
	seen := map[string]string{}
	for _, f := range files {
		if filepath.Base(f) == excludedFile {
			continue
		}
		feats, problems, err := loadArea(f, schema)
		if err != nil {
			return r, err
		}
		r.Problems = append(r.Problems, problems...)
		for _, ft := range feats {
			if prev, ok := seen[ft.ID]; ok {
				r.Problems = append(r.Problems, fmt.Sprintf("%s: feature %s is also defined in %s", rel(root, f), ft.ID, prev))
				continue
			}
			seen[ft.ID] = rel(root, f)
			r.Features = append(r.Features, ft)
		}
	}
	if len(r.Features) == 0 {
		r.Problems = append(r.Problems, "the catalogue has no features")
	}

	specText, err := os.ReadFile(filepath.Join(root, SpecPath)) //nolint:gosec // path is built from the repository root
	if err != nil {
		return r, err
	}
	reqs := traceability.ParseRequirements(string(specText))
	known := map[string]bool{}
	for _, q := range reqs {
		known[q.ID] = true
	}
	r.Problems = append(r.Problems, checkFeatures(root, r.Features, known, today)...)
	r.Problems = append(r.Problems, checkSpecs(root, seen)...)

	excluded, problems, err := loadExcluded(filepath.Join(root, catalogueDir, excludedFile), known)
	if err != nil {
		return r, err
	}
	r.Problems = append(r.Problems, problems...)
	inFeature := map[string]bool{}
	for _, ft := range r.Features {
		for _, q := range ft.Requirements {
			inFeature[q] = true
		}
	}
	for _, q := range reqs {
		if !q.InGate(gateForGuard) {
			if _, ok := excluded[q.ID]; ok {
				r.Problems = append(r.Problems, fmt.Sprintf("excluded.yaml: %s is not a requirement of gate %s; remove it", q.ID, gateForGuard))
			}
			continue
		}
		switch {
		case inFeature[q.ID]:
		case excluded[q.ID] != "":
			r.Excluded = append(r.Excluded, q.ID)
		default:
			r.Problems = append(r.Problems, fmt.Sprintf("requirement %s (gate %s) is in no catalogue feature and not in excluded.yaml", q.ID, gateForGuard))
		}
	}

	ops, err := operations(filepath.Join(root, OperationsTS))
	if err != nil {
		return r, err
	}
	pages, err := navPages(filepath.Join(root, NavTS))
	if err != nil {
		return r, err
	}
	routes, err := portalRoutes(filepath.Join(root, PortalAppTSX))
	if err != nil {
		return r, err
	}
	r.Problems = append(r.Problems, checkCovers(r.Features, "operation", ops, func(c Covers) []string { return c.Operations }, OperationsTS)...)
	r.Problems = append(r.Problems, checkCovers(r.Features, "admin page", pages, func(c Covers) []string { return c.Pages }, NavTS)...)
	r.Problems = append(r.Problems, checkCovers(r.Features, "portal route", routes, func(c Covers) []string { return c.PortalRoutes }, PortalAppTSX)...)
	profileProblems, err := checkProfiles(root, r.Features)
	if err != nil {
		return r, err
	}
	r.Problems = append(r.Problems, profileProblems...)
	return r, nil
}

// checkProfiles validates the install profiles of the repository against
// schema/profile.schema.json. A repository without the schema (fixtures of
// the tests) has nothing to check. A profile with expect_run (the release
// gate profile, NFR-QA-02) must offer every capability an active feature
// needs, in capabilities or expect_capabilities, or list the feature under
// allow_not_run, or hand it to another profile with runs_elsewhere;
// allow_not_run, runs_elsewhere and scope may name active features only. A
// profile with a scope answers for those features only, and a feature handed
// over with runs_elsewhere must be in the scope of the named profile, which
// must have expect_run (ADR-0061, amendment of 2026-12-05).
func checkProfiles(root string, features []Feature) ([]string, error) {
	schemaFile := filepath.Join(root, profileSchema)
	if _, err := os.Stat(schemaFile); err != nil {
		return nil, nil //nolint:nilerr // no profile schema, nothing to validate
	}
	schema, err := compileSchema(schemaFile)
	if err != nil {
		return nil, err
	}
	files, err := filepath.Glob(filepath.Join(root, profilesDir, "*.yaml"))
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	var problems []string
	profiles := map[string]gateProfile{}
	var order []string
	for _, f := range files {
		raw, err := os.ReadFile(f) //nolint:gosec // profile file of the repository
		if err != nil {
			return nil, err
		}
		var doc any
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			problems = append(problems, fmt.Sprintf("%s: not valid YAML: %v", rel(root, f), err))
			continue
		}
		if err := schema.Validate(toJSONValue(doc)); err != nil {
			problems = append(problems, fmt.Sprintf("%s: does not match schema/profile.schema.json: %v", rel(root, f), err))
			continue
		}
		merged, err := extendProfile(root, raw)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", rel(root, f), err))
			continue
		}
		var p gateProfile
		if err := yaml.Unmarshal(merged, &p); err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", rel(root, f), err))
			continue
		}
		p.file = rel(root, f)
		name := strings.TrimSuffix(filepath.Base(f), ".yaml")
		profiles[name] = p
		order = append(order, name)
	}
	for _, name := range order {
		problems = append(problems, profiles[name].check(profiles[name].file, features, profiles)...)
	}
	problems = append(problems, ungated(features, profiles)...)
	return problems, nil
}

// extendProfile resolves "extends: <name>" of a profile file as
// framework/profile.ts readProfileFile does: the base profile under
// profiles/ with the top-level fields of raw replacing its own, one level
// only. A profile without extends is returned as it is.
func extendProfile(root string, raw []byte) ([]byte, error) {
	var own map[string]any
	if err := yaml.Unmarshal(raw, &own); err != nil {
		return nil, err
	}
	base, ok := own["extends"].(string)
	if !ok {
		return raw, nil
	}
	baseRaw, err := os.ReadFile(filepath.Join(root, profilesDir, base+".yaml")) //nolint:gosec // profile name matched the schema's pattern
	if err != nil {
		return nil, fmt.Errorf("extends %s, which is not in %s", base, profilesDir)
	}
	var merged map[string]any
	if err := yaml.Unmarshal(baseRaw, &merged); err != nil {
		return nil, fmt.Errorf("extends %s: %w", base, err)
	}
	if _, again := merged["extends"]; again {
		return nil, fmt.Errorf("extends %s, which extends another profile (one level only)", base)
	}
	for k, v := range own {
		if k != "extends" {
			merged[k] = v
		}
	}
	return yaml.Marshal(merged)
}

// ungated returns a problem for every active feature that no gate profile
// gates: once the repository has a profile with expect_run (a release gate
// profile, NFR-QA-02), each active feature needs at least one profile with
// expect_run that has no scope or lists it in its scope, and that does not
// hand it on with runs_elsewhere. Scoped profiles can only add to the
// whole-catalogue profile; a scope on that profile, or a chain of
// runs_elsewhere that ends nowhere, would leave features without a gate.
func ungated(features []Feature, profiles map[string]gateProfile) []string {
	haveGate := false
	gated := map[string]bool{}
	for _, p := range profiles {
		if !p.ExpectRun {
			continue
		}
		haveGate = true
		for _, ft := range features {
			if ft.Status != "active" || p.RunsElsewhere[ft.ID] != "" {
				continue
			}
			if len(p.Scope) == 0 || slices.Contains(p.Scope, ft.ID) {
				gated[ft.ID] = true
			}
		}
	}
	if !haveGate {
		return nil
	}
	var problems []string
	for _, ft := range features {
		if ft.Status == "active" && !gated[ft.ID] {
			problems = append(problems, fmt.Sprintf("active feature %s is gated by no profile: no profile with expect_run has it in its scope (or has no scope) without handing it on with runs_elsewhere", ft.ID))
		}
	}
	return problems
}

// gateProfile is the part of a profile the not-run guard needs.
type gateProfile struct {
	Capabilities       []string          `yaml:"capabilities"`
	ExpectCapabilities []string          `yaml:"expect_capabilities"`
	ExpectRun          bool              `yaml:"expect_run"`
	AllowNotRun        map[string]string `yaml:"allow_not_run"`
	Scope              []string          `yaml:"scope"`
	RunsElsewhere      map[string]string `yaml:"runs_elsewhere"`
	file               string
}

// check returns the problems of profile p (shown as file); profiles are all
// profiles of the repository by name, for runs_elsewhere.
func (p gateProfile) check(file string, features []Feature, profiles map[string]gateProfile) []string {
	var problems []string
	active := map[string]bool{}
	for _, ft := range features {
		if ft.Status == "active" {
			active[ft.ID] = true
		}
	}
	for _, id := range sortedKeys(p.AllowNotRun) {
		if !active[id] {
			problems = append(problems, fmt.Sprintf("%s: allow_not_run names %s, which is not an active feature", file, id))
		}
	}
	for _, id := range p.Scope {
		if !active[id] {
			problems = append(problems, fmt.Sprintf("%s: scope names %s, which is not an active feature", file, id))
		}
	}
	if len(p.Scope) > 0 && len(p.RunsElsewhere) > 0 {
		problems = append(problems, fmt.Sprintf("%s: a profile with a scope cannot hand features on with runs_elsewhere; leave them out of its scope", file))
	}
	for _, id := range sortedKeys(p.RunsElsewhere) {
		other := p.RunsElsewhere[id]
		o, ok := profiles[other]
		switch {
		case !active[id]:
			problems = append(problems, fmt.Sprintf("%s: runs_elsewhere names %s, which is not an active feature", file, id))
		case !ok:
			problems = append(problems, fmt.Sprintf("%s: runs_elsewhere hands %s to profile %s, which is not in %s", file, id, other, profilesDir))
		case !slices.Contains(o.Scope, id):
			problems = append(problems, fmt.Sprintf("%s: runs_elsewhere hands %s to profile %s, whose scope does not list it", file, id, other))
		case !o.ExpectRun:
			problems = append(problems, fmt.Sprintf("%s: runs_elsewhere hands %s to profile %s, which has no expect_run, so nothing would fail when it does not run", file, id, other))
		case o.RunsElsewhere[id] != "":
			problems = append(problems, fmt.Sprintf("%s: runs_elsewhere hands %s to profile %s, which hands it on again (to %s), so no run gates it", file, id, other, o.RunsElsewhere[id]))
		}
	}
	if !p.ExpectRun {
		return problems
	}
	offered := map[string]bool{}
	for _, c := range append(append([]string{}, p.Capabilities...), p.ExpectCapabilities...) {
		offered[c] = true
	}
	for _, ft := range features {
		if ft.Status != "active" || p.AllowNotRun[ft.ID] != "" || p.RunsElsewhere[ft.ID] != "" {
			continue
		}
		if len(p.Scope) > 0 && !slices.Contains(p.Scope, ft.ID) {
			continue
		}
		var missing []string
		for _, c := range ft.Needs {
			if !offered[c] {
				missing = append(missing, c)
			}
		}
		if len(missing) > 0 {
			problems = append(problems, fmt.Sprintf("%s: active feature %s needs %s, which the profile neither offers (capabilities, expect_capabilities) nor excuses (allow_not_run) nor hands to another profile (runs_elsewhere); with expect_run it would end not run and fail the run",
				file, ft.ID, strings.Join(missing, ", ")))
		}
	}
	return problems
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func rel(root, p string) string {
	if s, err := filepath.Rel(root, p); err == nil {
		return filepath.ToSlash(s)
	}
	return p
}

func compileSchema(path string) (*jsonschema.Schema, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // path is built from the repository root
	if err != nil {
		return nil, err
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	name := filepath.Base(path)
	if err := c.AddResource(name, doc); err != nil {
		return nil, err
	}
	return c.Compile(name)
}

// toJSONValue turns a YAML document into the values encoding/json produces,
// so the JSON Schema validator sees plain maps, strings and numbers.
func toJSONValue(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			out[k] = toJSONValue(x)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = toJSONValue(x)
		}
		return out
	case time.Time:
		return t.Format(dateLayout)
	case int:
		return json.Number(fmt.Sprint(t))
	case float64:
		return json.Number(fmt.Sprint(t))
	default:
		return v
	}
}

func loadArea(path string, schema *jsonschema.Schema) ([]Feature, []string, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // catalogue file of the repository
	if err != nil {
		return nil, nil, err
	}
	name := filepath.Base(path)
	var doc any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, []string{fmt.Sprintf("%s: not valid YAML: %v", name, err)}, nil
	}
	value := toJSONValue(doc)
	if err := schema.Validate(value); err != nil {
		return nil, []string{fmt.Sprintf("%s: does not match schema/catalogue.schema.json: %v", name, err)}, nil
	}
	buf, err := json.Marshal(value)
	if err != nil {
		return nil, nil, err
	}
	var area struct {
		Area     string    `json:"area"`
		Features []Feature `json:"features"`
	}
	if err := json.Unmarshal(buf, &area); err != nil {
		return nil, nil, err
	}
	var problems []string
	if area.Area+".yaml" != name {
		problems = append(problems, fmt.Sprintf("%s: area %q must match the file name", name, area.Area))
	}
	for i := range area.Features {
		area.Features[i].Area = area.Area
		area.Features[i].File = name
		if !strings.HasPrefix(area.Features[i].ID, area.Area+".") {
			problems = append(problems, fmt.Sprintf("%s: feature %s must start with %q", name, area.Features[i].ID, area.Area+"."))
		}
	}
	return area.Features, problems, nil
}

var featureCall = regexp.MustCompile(`\bfeature\(\s*['"]([a-z0-9.-]+)['"]`)

func checkFeatures(root string, feats []Feature, known map[string]bool, today time.Time) []string {
	var out []string
	for _, f := range feats {
		for _, q := range f.Requirements {
			if !known[q] {
				out = append(out, fmt.Sprintf("%s: %s names %s, which is not a requirement of the specification", f.File, f.ID, q))
			}
		}
		for _, r := range f.OptionalRoles {
			if !slices.Contains(f.Roles, r) {
				out = append(out, fmt.Sprintf("%s: %s lists %s under optional_roles but not under roles", f.File, f.ID, r))
			}
		}
		if f.Spec != "" {
			if !strings.HasPrefix(f.Spec, "scenarios/"+f.Area+"/") {
				out = append(out, fmt.Sprintf("%s: %s: the spec must be under scenarios/%s/", f.File, f.ID, f.Area))
			}
			src, err := os.ReadFile(filepath.Join(root, TourDir, f.Spec)) //nolint:gosec // path from the catalogue, inside the repository
			switch {
			case err != nil && f.Status != "planned":
				out = append(out, fmt.Sprintf("%s: %s is %s but its spec %s is missing", f.File, f.ID, f.Status, f.Spec))
			case err == nil:
				ids := featureCall.FindAllStringSubmatch(string(src), -1)
				if len(ids) != 1 || ids[0][1] != f.ID {
					out = append(out, fmt.Sprintf("%s: %s: the spec %s must call feature('%s') exactly once", f.File, f.ID, f.Spec, f.ID))
				}
			}
		}
		if f.Status == "quarantined" {
			until, err := time.Parse(dateLayout, f.Until)
			if err == nil && today.After(until.Add(24*time.Hour-time.Nanosecond)) {
				out = append(out, fmt.Sprintf("%s: the quarantine of %s ended on %s; fix it or extend it with a reason", f.File, f.ID, f.Until))
			}
		}
		if f.Data != "" {
			out = append(out, checkData(root, f)...)
		}
	}
	return out
}

func checkData(root string, f Feature) []string {
	raw, err := os.ReadFile(filepath.Join(root, catalogueDir, f.Data)) //nolint:gosec // path from the catalogue
	if err != nil {
		return []string{fmt.Sprintf("%s: %s: data file %s is missing", f.File, f.ID, f.Data)}
	}
	var doc struct {
		Cases []map[string]any `yaml:"cases"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return []string{fmt.Sprintf("%s: not valid YAML: %v", f.Data, err)}
	}
	if len(doc.Cases) == 0 {
		return []string{fmt.Sprintf("%s: no cases", f.Data)}
	}
	var out []string
	ids := map[string]bool{}
	caseID := regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	for i, c := range doc.Cases {
		id, _ := c["id"].(string)
		if !caseID.MatchString(id) || len(id) > maxCaseIDSize {
			out = append(out, fmt.Sprintf("%s: case %d needs an id in kebab-case", f.Data, i+1))
			continue
		}
		if ids[id] {
			out = append(out, fmt.Sprintf("%s: case %s is defined twice", f.Data, id))
		}
		ids[id] = true
	}
	return out
}

func checkSpecs(root string, catalogued map[string]string) []string {
	var out []string
	_ = filepath.WalkDir(filepath.Join(root, scenariosDir), func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".spec.ts") {
			return err
		}
		src, err := os.ReadFile(p) //nolint:gosec // walking the repository's scenarios
		if err != nil {
			return err
		}
		calls := featureCall.FindAllStringSubmatch(string(src), -1)
		if len(calls) == 0 {
			out = append(out, fmt.Sprintf("%s: a spec must call feature(<catalogue id>)", rel(root, p)))
		}
		for _, m := range calls {
			if _, ok := catalogued[m[1]]; !ok {
				out = append(out, fmt.Sprintf("%s: feature %s has no catalogue entry", rel(root, p), m[1]))
			}
		}
		return nil
	})
	return out
}

func loadExcluded(path string, known map[string]bool) (map[string]string, []string, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // catalogue file of the repository
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]string{}, nil, nil
		}
		return nil, nil, err
	}
	var doc struct {
		Excluded []struct {
			ID     string `yaml:"id"`
			Reason string `yaml:"reason"`
		} `yaml:"excluded"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, []string{fmt.Sprintf("excluded.yaml: not valid YAML: %v", err)}, nil
	}
	out := map[string]string{}
	var problems []string
	for _, e := range doc.Excluded {
		switch {
		case !known[e.ID]:
			problems = append(problems, fmt.Sprintf("excluded.yaml: %s is not a requirement of the specification", e.ID))
		case len(strings.TrimSpace(e.Reason)) < 10:
			problems = append(problems, fmt.Sprintf("excluded.yaml: %s needs a reason", e.ID))
		default:
			out[e.ID] = e.Reason
		}
	}
	return out, problems, nil
}

func checkCovers(feats []Feature, kind string, product []string, pick func(Covers) []string, source string) []string {
	var out []string
	inProduct := map[string]bool{}
	for _, p := range product {
		inProduct[p] = true
	}
	covered := map[string]bool{}
	for _, f := range feats {
		for _, c := range pick(f.Covers) {
			if !inProduct[c] {
				out = append(out, fmt.Sprintf("%s: %s covers %s %s, which %s does not have", f.File, f.ID, kind, c, source))
			}
			if !f.Generated {
				covered[c] = true
			}
		}
	}
	for _, p := range product {
		if !covered[p] {
			out = append(out, fmt.Sprintf("%s %s (%s) is not in the covers of any catalogue feature; add a scenario (status planned is enough to start)", kind, p, source))
		}
	}
	return out
}

var (
	operationLine = regexp.MustCompile(`(?m)^\s*(\w+): \{ method: "\w+", path: "[^"]+", roles: \[[^\]]*\] \},?$`)
	navEntry      = regexp.MustCompile(`\{ href: "([^"]+)", label: "[^"]+", op: "\w+" \}`)
	routeEquals   = regexp.MustCompile(`path === "(/[^"]*)"`)
	routeMatch    = regexp.MustCompile(`match\("(/[^"]*)"`)
)

func operations(path string) ([]string, error) {
	return extract(path, operationLine, 10)
}

func navPages(path string) ([]string, error) {
	return extract(path, navEntry, 5)
}

func portalRoutes(path string) ([]string, error) {
	a, err := extract(path, routeEquals, 1)
	if err != nil {
		return nil, err
	}
	b, err := extract(path, routeMatch, 0)
	if err != nil {
		return nil, err
	}
	return dedupe(append(a, b...)), nil
}

func extract(path string, re *regexp.Regexp, min int) ([]string, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // product file of the repository
	if err != nil {
		return nil, err
	}
	var out []string
	for _, m := range re.FindAllStringSubmatch(string(raw), -1) {
		out = append(out, m[1])
	}
	if len(out) < min {
		return nil, fmt.Errorf("%s: found %d entries, the guard's pattern no longer matches the file", path, len(out))
	}
	return dedupe(out), nil
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
