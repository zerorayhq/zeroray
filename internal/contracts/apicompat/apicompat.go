// Package apicompat is the breaking-change check of the public OpenAPI
// contracts (ADR-0083, issue #258). It compares each document in api/openapi
// with its copy from the last release in api/compat/baseline using the
// oasdiff checker, and adds the rules oasdiff does not know: deprecated
// elements carry an x-sunset date, x-stability-level is not used, and a
// document with changes raises its info.version within the same major.
//
// Breaking findings (oasdiff level warning or error) fail the check unless an
// entry in api/compat/accepted-breaking-changes.yaml accepts them; an entry
// that matches nothing fails as well, so the list cannot go stale.
package apicompat

import (
	"bytes"
	"fmt"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/oasdiff/oasdiff/checker"
	"github.com/oasdiff/oasdiff/diff"
	"github.com/oasdiff/oasdiff/load"
	"go.yaml.in/yaml/v3"
)

// Paths of the check's inputs, relative to the repository root.
const (
	CurrentDir   = "api/openapi"
	BaselineDir  = "api/compat/baseline"
	BaselineFile = "api/compat/baseline/baseline.yaml"
	AcceptedFile = "api/compat/accepted-breaking-changes.yaml"
)

// MinNotice is the shortest time between the release a deprecation is
// first compared against and the deprecated element's x-sunset date.
const MinNotice = 183 * 24 * time.Hour

// SunsetExtension names the removal date of a deprecated element. oasdiff
// reads the same extension, so removing an element before that date, or one
// that was not deprecated in the baseline release, is reported as breaking.
const SunsetExtension = "x-sunset"

// Baseline describes the released copies in api/compat/baseline.
type Baseline struct {
	// Release is the tag the copies come from, for example v0.1.0.
	Release string `yaml:"release"`
	// Released is the release date (YYYY-MM-DD); new deprecations need an
	// x-sunset at least MinNotice after it.
	Released string `yaml:"released"`
	// Documents are the checked documents by name (admin for admin.yaml).
	Documents []string `yaml:"documents"`
}

// Accepted is one reviewed breaking change.
type Accepted struct {
	Document  string `yaml:"document"`
	ID        string `yaml:"id"`
	Operation string `yaml:"operation"`
	Contains  string `yaml:"contains"`
	Issue     int    `yaml:"issue"`
	ADR       string `yaml:"adr"`
	Reason    string `yaml:"reason"`
}

type acceptedFile struct {
	Accepted []Accepted `yaml:"accepted"`
}

// Document is one contract in both versions.
type Document struct {
	Name     string
	Base     []byte
	Revision []byte
}

// Finding is one breaking change oasdiff reported.
type Finding struct {
	Document  string
	ID        string
	Level     string
	Operation string // "METHOD /path", empty outside an operation
	Text      string
	// AcceptedBy is the index of the entry in the accepted list that covers
	// the finding, or -1.
	AcceptedBy int
}

func (f Finding) String() string {
	op := f.Operation
	if op == "" {
		op = "-"
	}
	return fmt.Sprintf("%s: %s [%s] %s: %s", f.Document, f.Level, f.ID, op, f.Text)
}

// Report is the outcome of Check.
type Report struct {
	Findings []Finding
	// Problems are rule violations that are not oasdiff findings: unknown or
	// stale accepted entries, missing sunset dates, a missing version bump.
	Problems []string
	// Changes counts the non-breaking (oasdiff info) changes per document.
	Changes map[string]int
}

// Failed reports whether the check fails.
func (r Report) Failed() bool {
	if len(r.Problems) > 0 {
		return true
	}
	for _, f := range r.Findings {
		if f.AcceptedBy < 0 {
			return true
		}
	}
	return false
}

// String renders the report for people.
func (r Report) String() string {
	var b strings.Builder
	for _, f := range r.Findings {
		if f.AcceptedBy < 0 {
			fmt.Fprintf(&b, "BREAKING %s\n", f)
		} else {
			fmt.Fprintf(&b, "accepted %s (entry %d)\n", f, f.AcceptedBy+1)
		}
	}
	for _, p := range r.Problems {
		fmt.Fprintf(&b, "PROBLEM  %s\n", p)
	}
	return b.String()
}

// Check compares every document and applies the accepted list.
func Check(base Baseline, docs []Document, accepted []Accepted) (Report, error) {
	r := Report{Changes: map[string]int{}}
	known := map[string]bool{}
	for _, d := range docs {
		known[d.Name] = true
	}
	baseIsV1, err := atLeastV1(base.Release)
	if err != nil {
		return r, err
	}
	for i, a := range accepted {
		switch {
		case !known[a.Document]:
			r.Problems = append(r.Problems, fmt.Sprintf("accepted entry %d: unknown document %q", i+1, a.Document))
		case a.ID == "":
			r.Problems = append(r.Problems, fmt.Sprintf("accepted entry %d: id is required", i+1))
		case a.Issue <= 0:
			r.Problems = append(r.Problems, fmt.Sprintf("accepted entry %d: issue (the approving contract-change issue) is required", i+1))
		case strings.TrimSpace(a.Reason) == "":
			r.Problems = append(r.Problems, fmt.Sprintf("accepted entry %d: reason is required", i+1))
		case a.Document == "admin" && baseIsV1 && a.ADR == "":
			r.Problems = append(r.Problems, fmt.Sprintf("accepted entry %d: a breaking change to Admin API v1 after release %s needs an adr that approves the exception (ADR-0083)", i+1, base.Release))
		}
	}

	var released time.Time
	if base.Released != "" {
		if released, err = time.Parse(time.DateOnly, base.Released); err != nil {
			return r, fmt.Errorf("baseline released: %w", err)
		}
	}

	for _, d := range docs {
		findings, infos, err := compare(d)
		if err != nil {
			return r, fmt.Errorf("%s: %w", d.Name, err)
		}
		r.Findings = append(r.Findings, findings...)
		r.Changes[d.Name] = infos
		r.Problems = append(r.Problems, versionProblems(d, infos)...)
		r.Problems = append(r.Problems, lifecycleProblems(d, released)...)
	}

	used := make([]bool, len(accepted))
	for i := range r.Findings {
		f := &r.Findings[i]
		f.AcceptedBy = -1
		for j, a := range accepted {
			if a.Document == f.Document && a.ID == f.ID && a.Operation == f.Operation &&
				strings.Contains(f.Text, a.Contains) {
				f.AcceptedBy = j
				used[j] = true
				break
			}
		}
	}
	for j, u := range used {
		if !u {
			a := accepted[j]
			r.Problems = append(r.Problems, fmt.Sprintf("accepted entry %d (%s %s %q) matches no breaking change; remove it", j+1, a.Document, a.ID, a.Operation))
		}
	}
	return r, nil
}

// compare runs oasdiff on one document and returns the breaking findings and
// the number of non-breaking changes.
func compare(d Document) ([]Finding, int, error) {
	// The contracts are self-contained; external references stay disabled so
	// the check never reads files or the network.
	s1, err := load.NewSpecInfoFromData(openapi3.NewLoader(), d.Base, "baseline/"+d.Name+".yaml")
	if err != nil {
		return nil, 0, fmt.Errorf("load baseline: %w", err)
	}
	s2, err := load.NewSpecInfoFromData(openapi3.NewLoader(), d.Revision, "openapi/"+d.Name+".yaml")
	if err != nil {
		return nil, 0, fmt.Errorf("load current: %w", err)
	}
	report, sources, err := diff.GetWithOperationsSourcesMap(diff.NewConfig(), s1, s2)
	if err != nil {
		return nil, 0, fmt.Errorf("diff: %w", err)
	}
	// Deprecation days stay 0: the notice period is checked against the
	// baseline release date in lifecycleProblems, which does not depend on
	// the day the check runs.
	cfg := checker.NewConfig(checker.GetAllChecks(), checker.WithSeverityLevels(stricter))
	changes := checker.CheckBackwardCompatibilityUntilLevel(cfg, report, sources, checker.INFO)
	l := checker.NewDefaultLocalizer()
	var out []Finding
	infos := 0
	for _, c := range changes {
		if c.GetLevel() < checker.WARN {
			if c.GetId() != checker.APIVersionChangedId {
				infos++
			}
			continue
		}
		op := ""
		if c.GetOperation() != "" || c.GetPath() != "" {
			op = strings.TrimSpace(c.GetOperation() + " " + c.GetPath())
		}
		out = append(out, Finding{
			Document:   d.Name,
			ID:         c.GetId(),
			Level:      c.GetLevel().String(),
			Operation:  op,
			Text:       c.GetUncolorizedText(l),
			AcceptedBy: -1,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Operation != out[j].Operation {
			return out[i].Operation < out[j].Operation
		}
		return out[i].ID < out[j].ID
	})
	return out, infos, nil
}

// stricter raises oasdiff rules that it reports as information but that
// ADR-0083 counts as breaking: a client may read every documented response
// property and header, and generated clients (the admin UI, the OpenTofu
// provider) name their methods after operation IDs.
var stricter = map[string]checker.Level{
	checker.ResponseOptionalPropertyRemovedId: checker.ERR,
	checker.OptionalResponseHeaderRemovedId:   checker.ERR,
	checker.APIOperationIdRemovedId:           checker.ERR,
}

var semverRe = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$`)

func parseVersion(v string) ([3]int, bool) {
	m := semverRe.FindStringSubmatch(v)
	if m == nil {
		return [3]int{}, false
	}
	var out [3]int
	for i := range out {
		out[i], _ = strconv.Atoi(m[i+1])
	}
	return out, true
}

func less(a, b [3]int) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

// atLeastV1 reports whether a release tag (v<SemVer>) is 1.0.0 or later; a
// pre-release such as v1.0.0-rc.1 is not.
func atLeastV1(tag string) (bool, error) {
	v := strings.TrimPrefix(tag, "v")
	if strings.Contains(v, "-") {
		core, _, _ := strings.Cut(v, "-")
		if _, ok := parseVersion(core); !ok {
			return false, fmt.Errorf("baseline release %q is not v<SemVer>", tag)
		}
		return false, nil
	}
	p, ok := parseVersion(v)
	if !ok {
		return false, fmt.Errorf("baseline release %q is not v<SemVer>", tag)
	}
	return p[0] >= 1, nil
}

type infoDoc struct {
	Info struct {
		Version string `yaml:"version"`
	} `yaml:"info"`
}

// versionProblems enforces the info.version rule of ADR-0083: MAJOR.MINOR.PATCH,
// the major equals the baseline's (it matches the /v<major> base path), and
// a document with any change since the baseline has a higher version.
func versionProblems(d Document, changes int) []string {
	var b, c infoDoc
	if err := yaml.Unmarshal(d.Base, &b); err != nil {
		return []string{fmt.Sprintf("%s: baseline: %v", d.Name, err)}
	}
	if err := yaml.Unmarshal(d.Revision, &c); err != nil {
		return []string{fmt.Sprintf("%s: %v", d.Name, err)}
	}
	bv, ok := parseVersion(b.Info.Version)
	if !ok {
		return []string{fmt.Sprintf("%s: baseline info.version %q is not MAJOR.MINOR.PATCH", d.Name, b.Info.Version)}
	}
	cv, ok := parseVersion(c.Info.Version)
	if !ok {
		return []string{fmt.Sprintf("%s: info.version %q is not MAJOR.MINOR.PATCH", d.Name, c.Info.Version)}
	}
	var out []string
	if cv[0] != bv[0] {
		out = append(out, fmt.Sprintf("%s: info.version %s changes the major version of %s; a new major version is a new base path and a new document (ADR-0083)", d.Name, c.Info.Version, b.Info.Version))
	}
	if less(cv, bv) {
		out = append(out, fmt.Sprintf("%s: info.version %s is lower than the baseline's %s", d.Name, c.Info.Version, b.Info.Version))
	}
	if changes > 0 && cv == bv {
		out = append(out, fmt.Sprintf("%s: %d change(s) since the baseline but info.version is still %s; raise the minor version for additions, the patch version otherwise (ADR-0083)", d.Name, changes, c.Info.Version))
	}
	return out
}

// lifecycleProblems checks the deprecation markers of the current document:
// every element with deprecated: true carries an x-sunset date, a date that
// is new since the baseline lies at least MinNotice after the baseline
// release, and x-stability-level is not used (oasdiff would exempt alpha and
// draft operations from the check, which the v1 promise does not allow).
func lifecycleProblems(d Document, released time.Time) []string {
	var cur, base yaml.Node
	if err := yaml.Unmarshal(d.Revision, &cur); err != nil {
		return []string{fmt.Sprintf("%s: %v", d.Name, err)}
	}
	_ = yaml.Unmarshal(d.Base, &base)
	baseDeprecated := map[string]bool{}
	walk(&base, "", func(path string, m map[string]*yaml.Node) {
		if v, ok := m["deprecated"]; ok && v.Value == "true" {
			baseDeprecated[path] = true
		}
	})
	var out []string
	walk(&cur, "", func(path string, m map[string]*yaml.Node) {
		if _, ok := m["x-stability-level"]; ok {
			out = append(out, fmt.Sprintf("%s: %s: x-stability-level is not used in public contracts (ADR-0083)", d.Name, path))
		}
		v, ok := m["deprecated"]
		if !ok || v.Value != "true" {
			return
		}
		s, ok := m[SunsetExtension]
		if !ok {
			out = append(out, fmt.Sprintf("%s: %s: deprecated without %s (YYYY-MM-DD, ADR-0083)", d.Name, path, SunsetExtension))
			return
		}
		sunset, err := time.Parse(time.DateOnly, s.Value)
		if err != nil {
			out = append(out, fmt.Sprintf("%s: %s: %s %q is not YYYY-MM-DD", d.Name, path, SunsetExtension, s.Value))
			return
		}
		if !baseDeprecated[path] && !released.IsZero() && sunset.Before(released.Add(MinNotice)) {
			out = append(out, fmt.Sprintf("%s: %s: %s %s is less than six months after the baseline release (%s); deprecated elements stay at least six months and two minor releases (ADR-0083)", d.Name, path, SunsetExtension, s.Value, released.Format(time.DateOnly)))
		}
	})
	return out
}

// walk calls fn for every mapping node with its JSON pointer.
func walk(n *yaml.Node, path string, fn func(path string, m map[string]*yaml.Node)) {
	switch n.Kind {
	case yaml.DocumentNode:
		for _, c := range n.Content {
			walk(c, path, fn)
		}
	case yaml.MappingNode:
		m := make(map[string]*yaml.Node, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			m[n.Content[i].Value] = n.Content[i+1]
		}
		fn(pointer(path), m)
		for i := 0; i+1 < len(n.Content); i += 2 {
			walk(n.Content[i+1], path+"/"+escape(n.Content[i].Value), fn)
		}
	case yaml.SequenceNode:
		for i, c := range n.Content {
			walk(c, path+"/"+strconv.Itoa(i), fn)
		}
	}
}

func pointer(p string) string {
	if p == "" {
		return "/"
	}
	return p
}

func escape(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "~", "~0"), "/", "~1")
}

// LoadRepo reads the baseline, the current documents and the accepted list
// from a repository checkout.
func LoadRepo(root string) (Baseline, []Document, []Accepted, error) {
	var base Baseline
	// os.Root keeps every read inside the checkout, whatever the document
	// names in baseline.yaml say.
	repo, err := os.OpenRoot(root)
	if err != nil {
		return base, nil, nil, err
	}
	defer func() { _ = repo.Close() }()
	raw, err := repo.ReadFile(BaselineFile)
	if err != nil {
		return base, nil, nil, err
	}
	if err := strictUnmarshal(raw, &base); err != nil {
		return base, nil, nil, fmt.Errorf("%s: %w", BaselineFile, err)
	}
	if len(base.Documents) == 0 {
		return base, nil, nil, fmt.Errorf("%s: no documents", BaselineFile)
	}
	var docs []Document
	for _, name := range base.Documents {
		if !docNameRe.MatchString(name) {
			return base, nil, nil, fmt.Errorf("%s: document name %q", BaselineFile, name)
		}
		b, err := repo.ReadFile(path.Join(BaselineDir, name+".yaml"))
		if err != nil {
			return base, nil, nil, err
		}
		c, err := repo.ReadFile(path.Join(CurrentDir, name+".yaml"))
		if err != nil {
			return base, nil, nil, fmt.Errorf("%s was released in %s and must not be removed: %w", name, base.Release, err)
		}
		docs = append(docs, Document{Name: name, Base: b, Revision: c})
	}
	raw, err = repo.ReadFile(AcceptedFile)
	if err != nil {
		return base, nil, nil, err
	}
	var acc acceptedFile
	if err := strictUnmarshal(raw, &acc); err != nil {
		return base, nil, nil, fmt.Errorf("%s: %w", AcceptedFile, err)
	}
	return base, docs, acc.Accepted, nil
}

var docNameRe = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

func strictUnmarshal(raw []byte, v any) error {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	return dec.Decode(v)
}
