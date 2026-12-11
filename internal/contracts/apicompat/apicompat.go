// Package apicompat is the breaking-change check of the public OpenAPI
// contracts (ADR-0083, issue #258). It compares each document in api/openapi
// with its copy from the last release in api/compat/baseline using the
// oasdiff checker, and adds the rules oasdiff does not know: nothing is
// removed within a major version (not even after deprecation), x-sunset and
// x-stability-level are not used, and a document with changes raises its
// info.version within the same major.
//
// Breaking findings (oasdiff level warning or error, after the adjustments in
// severity) fail the check unless an entry in
// api/compat/accepted-breaking-changes.yaml accepts exactly one of them; an
// entry that matches nothing, or more than one finding, fails as well.
//
// Webhooks (the webhooks section of OpenAPI 3.1) run in the opposite
// direction: ZeroRay sends the request and reads the response. Before the
// comparison each webhook operation is rewritten into a synthetic path
// operation with request and response swapped (see swapWebhooks), so that
// oasdiff's request rules apply to what the external system sends and its
// response rules to what ZeroRay sends.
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
	ADRDir       = "docs/adr"
)

// WebhookPathPrefix starts the synthetic paths of rewritten webhooks:
// /webhooks/<name>/<status>.
const WebhookPathPrefix = "/webhooks/"

// Baseline describes the released copies in api/compat/baseline.
type Baseline struct {
	// Release is the tag the copies come from, for example v0.1.0.
	Release string `yaml:"release"`
	// Released is the date of the tag's commit (YYYY-MM-DD), for the record.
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

// Input is everything Check needs.
type Input struct {
	Baseline  Baseline
	Documents []Document
	Accepted  []Accepted
	// ADRs holds the existing ADR numbers ("ADR-0083"); an accepted entry's
	// adr must be one of them.
	ADRs map[string]bool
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
	// Problems are rule violations that are not oasdiff findings: invalid,
	// ambiguous or stale accepted entries, x-sunset or x-stability-level, a
	// missing version bump.
	Problems []string
	// Changes counts the changes per document that require a version bump:
	// every oasdiff finding, breaking (accepted or not) or not.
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

var adrRe = regexp.MustCompile(`^ADR-\d{4}$`)

// Check compares every document and applies the accepted list.
func Check(in Input) (Report, error) {
	r := Report{Changes: map[string]int{}}
	known := map[string]bool{}
	for _, d := range in.Documents {
		known[d.Name] = true
	}
	baseIsV1, err := atLeastV1(in.Baseline.Release)
	if err != nil {
		return r, err
	}
	valid := make([]bool, len(in.Accepted))
	for i, a := range in.Accepted {
		n := i + 1
		switch {
		case !known[a.Document]:
			r.Problems = append(r.Problems, fmt.Sprintf("accepted entry %d: unknown document %q", n, a.Document))
		case a.ID == "":
			r.Problems = append(r.Problems, fmt.Sprintf("accepted entry %d: id is required", n))
		case a.Issue <= 0:
			r.Problems = append(r.Problems, fmt.Sprintf("accepted entry %d: issue (the approving contract-change issue) is required", n))
		case strings.TrimSpace(a.Reason) == "":
			r.Problems = append(r.Problems, fmt.Sprintf("accepted entry %d: reason is required", n))
		case a.ADR != "" && !adrRe.MatchString(a.ADR):
			r.Problems = append(r.Problems, fmt.Sprintf("accepted entry %d: adr %q is not ADR-NNNN", n, a.ADR))
		case a.ADR != "" && !in.ADRs[a.ADR]:
			r.Problems = append(r.Problems, fmt.Sprintf("accepted entry %d: %s does not exist in %s", n, a.ADR, ADRDir))
		case a.Document == "admin" && baseIsV1 && a.ADR == "":
			r.Problems = append(r.Problems, fmt.Sprintf("accepted entry %d: a breaking change to Admin API v1 after release %s needs an adr that approves the exception (ADR-0083)", n, in.Baseline.Release))
		default:
			valid[i] = true
		}
	}

	for _, d := range in.Documents {
		findings, infos, err := compare(d)
		if err != nil {
			return r, fmt.Errorf("%s: %w", d.Name, err)
		}
		r.Findings = append(r.Findings, findings...)
		r.Changes[d.Name] = infos + len(findings)
		r.Problems = append(r.Problems, versionProblems(d, r.Changes[d.Name])...)
		r.Problems = append(r.Problems, lifecycleProblems(d)...)
	}

	matches := make([][]int, len(in.Accepted))
	for i, f := range r.Findings {
		for j, a := range in.Accepted {
			if a.Document == f.Document && a.ID == f.ID && a.Operation == f.Operation &&
				strings.Contains(f.Text, a.Contains) {
				matches[j] = append(matches[j], i)
			}
		}
	}
	for j, m := range matches {
		a := in.Accepted[j]
		switch {
		case len(m) == 0:
			r.Problems = append(r.Problems, fmt.Sprintf("accepted entry %d (%s %s %q) matches no breaking change; remove it", j+1, a.Document, a.ID, a.Operation))
		case len(m) > 1:
			r.Problems = append(r.Problems, fmt.Sprintf("accepted entry %d (%s %s %q) matches %d breaking changes; add contains with text that names one of them", j+1, a.Document, a.ID, a.Operation, len(m)))
		case valid[j]:
			if f := &r.Findings[m[0]]; f.AcceptedBy < 0 {
				f.AcceptedBy = j
			} else {
				r.Problems = append(r.Problems, fmt.Sprintf("accepted entry %d duplicates entry %d; remove it", j+1, f.AcceptedBy+1))
			}
		}
	}
	return r, nil
}

// severity adjusts oasdiff's levels to ADR-0083:
//
//   - Nothing is removed within a major version, deprecated or not, so the
//     removals oasdiff accepts after a deprecation are errors, and so is the
//     removal of an optional response property or header (a client may read
//     every documented one).
//   - Generated clients (the admin UI, the OpenTofu provider) name their
//     methods after operation IDs, so a changed operation ID is an error.
//   - Clients accept unknown values of response enums, so a new value of a
//     response enum is information, not an error.
var severity = map[string]checker.Level{
	checker.APIPathRemovedWithDeprecationId:                  checker.ERR,
	checker.APIRemovedWithDeprecationId:                      checker.ERR,
	checker.RequestParameterRemovedWithDeprecationId:         checker.ERR,
	checker.RequestPropertyRemovedWithDeprecationId:          checker.ERR,
	checker.ResponseRequiredPropertyRemovedWithDeprecationId: checker.ERR,
	checker.ResponseOptionalPropertyRemovedId:                checker.ERR,
	checker.OptionalResponseHeaderRemovedId:                  checker.ERR,
	checker.APIOperationIdRemovedId:                          checker.ERR,
	checker.ResponsePropertyEnumValueAddedId:                 checker.INFO,
	checker.ResponseMediaTypeEnumValueAddedId:                checker.INFO,
}

// webhookBreaking holds rules that are harmless for a path operation but
// breaking for a swapped webhook operation: a webhook call that ZeroRay
// stops authenticating (no security requirement left) breaks a receiver
// that verifies the signature.
var webhookBreaking = map[string]bool{
	checker.APISecurityAnonymousAccessAddedId: true,
}

// compare runs oasdiff on one document and returns the breaking findings and
// the number of non-breaking changes.
func compare(d Document) ([]Finding, int, error) {
	base, err := swapWebhooks(d.Base)
	if err != nil {
		return nil, 0, fmt.Errorf("baseline webhooks: %w", err)
	}
	rev, err := swapWebhooks(d.Revision)
	if err != nil {
		return nil, 0, fmt.Errorf("webhooks: %w", err)
	}
	// The contracts are self-contained; external references stay disabled so
	// the check never reads files or the network.
	s1, err := load.NewSpecInfoFromData(openapi3.NewLoader(), base, "baseline/"+d.Name+".yaml")
	if err != nil {
		return nil, 0, fmt.Errorf("load baseline: %w", err)
	}
	s2, err := load.NewSpecInfoFromData(openapi3.NewLoader(), rev, "openapi/"+d.Name+".yaml")
	if err != nil {
		return nil, 0, fmt.Errorf("load current: %w", err)
	}
	report, sources, err := diff.GetWithOperationsSourcesMap(diff.NewConfig(), s1, s2)
	if err != nil {
		return nil, 0, fmt.Errorf("diff: %w", err)
	}
	// Deprecation days stay 0 (oasdiff's default): x-sunset is refused by
	// lifecycleProblems, so no rule depends on the day the check runs.
	cfg := checker.NewConfig(checker.GetAllChecks(), checker.WithSeverityLevels(severity))
	changes := checker.CheckBackwardCompatibilityUntilLevel(cfg, report, sources, checker.INFO)
	l := checker.NewDefaultLocalizer()
	var out []Finding
	infos := 0
	for _, c := range changes {
		level := c.GetLevel()
		if webhookBreaking[c.GetId()] && strings.HasPrefix(c.GetPath(), WebhookPathPrefix) {
			level = checker.ERR
		}
		if level < checker.WARN {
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
			Level:      level.String(),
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
// the major equals the baseline's (it matches the /v<major> base path), the
// version never goes down, and a document with any change since the baseline
// has a higher version.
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

// lifecycleProblems refuses x-sunset (nothing is removed within v1, so there
// is no removal date to announce; oasdiff would also start failing once a
// sunset date passes) and x-stability-level (oasdiff would exempt alpha and
// draft operations from its checks). Example values and other extensions'
// contents are not contract structure and are skipped.
func lifecycleProblems(d Document) []string {
	var cur yaml.Node
	if err := yaml.Unmarshal(d.Revision, &cur); err != nil {
		return []string{fmt.Sprintf("%s: %v", d.Name, err)}
	}
	var out []string
	walk(&cur, "", func(path string, m map[string]*yaml.Node) {
		for _, key := range []string{"x-sunset", "x-stability-level"} {
			if _, ok := m[key]; ok {
				out = append(out, fmt.Sprintf("%s: %s: %s is not used in public contracts; deprecate with deprecated: true and keep the element until a new major version (ADR-0083)", d.Name, path, key))
			}
		}
	})
	return out
}

// skipped names subtrees that hold data rather than contract structure.
func skipped(key string) bool {
	return key == "example" || key == "examples" || strings.HasPrefix(key, "x-")
}

// walk calls fn for every mapping node with its JSON pointer, without
// descending into example values or extension contents.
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
			if skipped(n.Content[i].Value) {
				continue
			}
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

// LoadRepo reads the baseline, the current documents, the accepted list and
// the ADR numbers from a repository checkout.
func LoadRepo(root string) (Input, error) {
	var in Input
	// os.Root keeps every read inside the checkout, whatever the document
	// names in baseline.yaml say.
	repo, err := os.OpenRoot(root)
	if err != nil {
		return in, err
	}
	defer func() { _ = repo.Close() }()
	raw, err := repo.ReadFile(BaselineFile)
	if err != nil {
		return in, err
	}
	if err := strictUnmarshal(raw, &in.Baseline); err != nil {
		return in, fmt.Errorf("%s: %w", BaselineFile, err)
	}
	if len(in.Baseline.Documents) == 0 {
		return in, fmt.Errorf("%s: no documents", BaselineFile)
	}
	for _, name := range in.Baseline.Documents {
		if !docNameRe.MatchString(name) {
			return in, fmt.Errorf("%s: document name %q", BaselineFile, name)
		}
		b, err := repo.ReadFile(path.Join(BaselineDir, name+".yaml"))
		if err != nil {
			return in, err
		}
		c, err := repo.ReadFile(path.Join(CurrentDir, name+".yaml"))
		if err != nil {
			return in, fmt.Errorf("%s was released in %s and must not be removed: %w", name, in.Baseline.Release, err)
		}
		in.Documents = append(in.Documents, Document{Name: name, Base: b, Revision: c})
	}
	raw, err = repo.ReadFile(AcceptedFile)
	if err != nil {
		return in, err
	}
	var acc acceptedFile
	if err := strictUnmarshal(raw, &acc); err != nil {
		return in, fmt.Errorf("%s: %w", AcceptedFile, err)
	}
	in.Accepted = acc.Accepted
	in.ADRs = map[string]bool{}
	if dir, err := repo.Open(ADRDir); err == nil {
		names, _ := dir.Readdirnames(-1)
		_ = dir.Close()
		for _, n := range names {
			if m := adrFileRe.FindStringSubmatch(n); m != nil {
				in.ADRs["ADR-"+m[1]] = true
			}
		}
	}
	return in, nil
}

var (
	docNameRe = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	adrFileRe = regexp.MustCompile(`^(\d{4})-.+\.md$`)
)

func strictUnmarshal(raw []byte, v any) error {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	return dec.Decode(v)
}

// BufConfig is the buf configuration whose breaking.ignore_only entries
// record approved Protobuf breaks against the baseline release.
const BufConfig = "api/buf.yaml"

var (
	issueRefRe    = regexp.MustCompile(`#\d+`)
	bufBaselineRe = regexp.MustCompile(`baseline (v\S+)`)
)

// BufIgnoreProblems checks the breaking.ignore_only entries of a buf
// configuration (ADR-0083 decision 5): each rule carries a comment that names
// the approving contract-change issue (#<n>) and the baseline it was accepted
// against ("baseline v0.1.0"), and that baseline is the current one, so an
// entry does not outlive the baseline move.
func BufIgnoreProblems(bufYAML []byte, release string) []string {
	var doc yaml.Node
	if err := yaml.Unmarshal(bufYAML, &doc); err != nil {
		return []string{fmt.Sprintf("%s: %v", BufConfig, err)}
	}
	if len(doc.Content) == 0 {
		return nil
	}
	ignore := get(get(doc.Content[0], "breaking"), "ignore_only")
	if ignore == nil {
		return nil
	}
	var out []string
	for i := 0; i+1 < len(ignore.Content); i += 2 {
		k, v := ignore.Content[i], ignore.Content[i+1]
		comment := k.HeadComment + " " + k.LineComment + " " + v.HeadComment + " " + v.LineComment
		for _, c := range v.Content {
			comment += " " + c.HeadComment + " " + c.LineComment
		}
		if !issueRefRe.MatchString(comment) {
			out = append(out, fmt.Sprintf("%s: breaking.ignore_only.%s needs a comment naming the contract-change issue (#<n>)", BufConfig, k.Value))
		}
		m := bufBaselineRe.FindStringSubmatch(comment)
		switch {
		case m == nil:
			out = append(out, fmt.Sprintf("%s: breaking.ignore_only.%s needs a comment naming the baseline it was accepted against (baseline %s)", BufConfig, k.Value, release))
		case m[1] != release:
			out = append(out, fmt.Sprintf("%s: breaking.ignore_only.%s was accepted against baseline %s, the baseline is now %s; remove it", BufConfig, k.Value, m[1], release))
		}
	}
	return out
}
