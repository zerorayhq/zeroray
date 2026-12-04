// Package traceability builds the requirement traceability report of
// NFR-QA-01 and gate M1: every requirement of a priority must be named by at
// least one automated test that passed (section 11). It combines the
// requirement tables of the specification, the test-to-ID map of
// internal/platform/reqtrace, `go test -json` output and Playwright JSON
// reports.
//
// Evidence rules (ADR-0012):
//   - A Go test counts only when its top-level function passed; a skipped
//     test does not count, and a failure in any supplied run wins.
//   - A test in an end-to-end package (E2EPrefix) counts only when it logged
//     harness.TargetMarker with mode live. Simulated runs count only with
//     AllowSimulated.
//   - Contract self-tests (ContractPrefixes: the specification vectors and
//     fakes) check the contracts, not the product, and count only with
//     AllowContract.
//   - A Playwright test counts only when it passed ("expected") in every
//     required browser project, merged over all supplied reports.
package traceability

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/zerorayhq/zeroray/internal/platform/reqtrace"
)

// Requirement is one row of a requirement table in section 3.
type Requirement struct {
	ID       string
	// Priority is M, V1, L, R (release requirement, section 3.8), or ""
	// when the table has none. Only M and V1 belong to a gate; R rows are
	// exit criteria of a release and join the V1 gate only when the
	// specification moves them (NFR-QA-01, NFR-QA-02).
	Priority string
	// PartialM is set for rows such as "V1 (user, group: M)" whose M subset
	// belongs to the walking skeleton.
	PartialM bool
	Section  string
}

// InGate reports whether the requirement belongs to the given gate set:
// "M" (M rows and partial M rows) or "V1" (everything in M plus V1).
// Priorities L and R are in neither gate.
func (r Requirement) InGate(gate string) bool {
	switch gate {
	case "M":
		return r.Priority == "M" || r.PartialM
	case "V1":
		return r.Priority == "M" || r.Priority == "V1" || r.PartialM
	}
	return false
}

var (
	idCell     = regexp.MustCompile(`^(N?FR-[A-Z]+-\d{2})$`)
	sectionAll = regexp.MustCompile(`(?i)all are priority (M|V1|L|R)\b`)
)

// ParseRequirements reads the requirement tables from the specification.
// A table without a priority column takes the priority a sentence such as
// "All are priority V1." gives for its section.
func ParseRequirements(spec string) []Requirement {
	var out []Requirement
	section, sectionPrio := "", ""
	prioCol := -1
	seen := map[string]bool{}
	for _, line := range strings.Split(spec, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "#") {
			section, sectionPrio, prioCol = strings.TrimSpace(strings.TrimLeft(t, "#")), "", -1
			continue
		}
		if m := sectionAll.FindStringSubmatch(t); m != nil && !strings.HasPrefix(t, "|") {
			sectionPrio = strings.ToUpper(m[1])
			continue
		}
		if !strings.HasPrefix(t, "|") {
			continue
		}
		cells := splitRow(t)
		if len(cells) == 0 {
			continue
		}
		if strings.EqualFold(cells[0], "ID") {
			prioCol = -1
			for i, c := range cells {
				if strings.EqualFold(c, "Prio") || strings.EqualFold(c, "Priority") {
					prioCol = i
				}
			}
			continue
		}
		if !idCell.MatchString(cells[0]) || seen[cells[0]] {
			continue
		}
		r := Requirement{ID: cells[0], Section: section, Priority: sectionPrio}
		if prioCol >= 0 && prioCol < len(cells) {
			p := strings.ReplaceAll(cells[prioCol], "*", "")
			main, rest, _ := strings.Cut(p, "(")
			r.Priority = strings.TrimSpace(main)
			r.PartialM = r.Priority != "M" && regexp.MustCompile(`:\s*M\b`).MatchString(rest)
		}
		seen[r.ID] = true
		out = append(out, r)
	}
	return out
}

func splitRow(row string) []string {
	row = strings.Trim(row, "|")
	parts := strings.Split(row, "|")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

// Outcome of one test.
type Outcome string

// Outcomes, in the order a later event wins.
const (
	NotRun Outcome = "not run"
	Pass   Outcome = "pass"
	Fail   Outcome = "fail"
	Skip   Outcome = "skip"
)

// GoResult is the outcome of one top-level Go test.
type GoResult struct {
	Outcome Outcome
	// Mode is the end-to-end target the test logged (sim or live), or "".
	Mode string
}

type testEvent struct {
	Action  string
	Package string
	Test    string
	Output  string
}

// ParseGoTestJSON reads `go test -json` output and returns the results of
// top-level tests keyed by "<import path>.<TestName>". Results from several
// streams can be merged with Merge.
func ParseGoTestJSON(r io.Reader, marker string) (map[string]GoResult, error) {
	out := map[string]GoResult{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var e testEvent
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, fmt.Errorf("go test -json: %w", err)
		}
		if e.Test == "" {
			continue
		}
		top, _, _ := strings.Cut(e.Test, "/")
		key := e.Package + "." + top
		res := out[key]
		switch e.Action {
		case "pass":
			if top == e.Test {
				res.Outcome = Pass
			}
		case "fail":
			if top == e.Test {
				res.Outcome = Fail
			}
		case "skip":
			if top == e.Test {
				res.Outcome = Skip
			}
		case "output":
			if i := strings.Index(e.Output, marker); i >= 0 {
				mode := strings.Fields(e.Output[i+len(marker):])
				if len(mode) > 0 {
					res.Mode = mode[0]
				}
			}
		}
		out[key] = res
	}
	return out, sc.Err()
}

// Merge adds the results of b to a; a failure or skip in any run wins over a
// pass, so a flaky test does not count.
func Merge(a, b map[string]GoResult) {
	for k, v := range b {
		old, ok := a[k]
		if !ok || old.Outcome == Pass || old.Outcome == "" {
			if v.Mode == "" {
				v.Mode = old.Mode
			}
			a[k] = v
		}
	}
}

// BrowserTest is one Playwright test across its browser projects.
type BrowserTest struct {
	Title    string
	File     string
	Projects map[string]string // project name -> status
	IDs      []string
}

// DefaultBrowserProjects are the projects of test/e2e/browser that
// FR-ACC-01 requires: Chrome, Firefox, Edge and Safari (WebKit).
var DefaultBrowserProjects = []string{"chrome", "firefox", "edge", "webkit"}

// Passed reports whether the test passed in every required project; with no
// required projects, in every project it ran in.
func (b BrowserTest) Passed(required []string) bool {
	if len(b.Projects) == 0 {
		return false
	}
	for _, p := range required {
		if b.Projects[p] != "expected" {
			return false
		}
	}
	for _, st := range b.Projects {
		if st != "expected" {
			return false
		}
	}
	return true
}

// MergeBrowser combines the tests of several reports by file and title; per
// project a non-passing status wins over "expected".
func MergeBrowser(tests []BrowserTest) []BrowserTest {
	var out []BrowserTest
	idx := map[string]int{}
	for _, t := range tests {
		key := t.File + "\x00" + t.Title
		i, ok := idx[key]
		if !ok {
			idx[key] = len(out)
			c := t
			c.Projects = map[string]string{}
			for p, st := range t.Projects {
				c.Projects[p] = st
			}
			out = append(out, c)
			continue
		}
		for p, st := range t.Projects {
			if old, seen := out[i].Projects[p]; !seen || old == "expected" {
				out[i].Projects[p] = st
			}
		}
	}
	return out
}

type pwSuite struct {
	Title  string    `json:"title"`
	File   string    `json:"file"`
	Specs  []pwSpec  `json:"specs"`
	Suites []pwSuite `json:"suites"`
}

type pwSpec struct {
	Title string `json:"title"`
	File  string `json:"file"`
	Tests []struct {
		ProjectName string `json:"projectName"`
		Status      string `json:"status"`
	} `json:"tests"`
}

// ParsePlaywright reads a report of Playwright's JSON reporter.
func ParsePlaywright(r io.Reader) ([]BrowserTest, error) {
	var rep struct {
		Suites []pwSuite `json:"suites"`
	}
	if err := json.NewDecoder(r).Decode(&rep); err != nil {
		return nil, fmt.Errorf("playwright report: %w", err)
	}
	var out []BrowserTest
	var walk func(s pwSuite, titles []string)
	walk = func(s pwSuite, titles []string) {
		titles = append(titles, s.Title)
		for _, sp := range s.Specs {
			bt := BrowserTest{Title: sp.Title, File: sp.File, Projects: map[string]string{}}
			if bt.File == "" {
				bt.File = s.File
			}
			bt.IDs = reqtrace.IDsIn(strings.Join(append(titles, sp.Title), "\n"))
			for _, t := range sp.Tests {
				st := bt.Projects[t.ProjectName]
				if st == "" || st == "expected" {
					bt.Projects[t.ProjectName] = t.Status
				}
			}
			out = append(out, bt)
		}
		for _, c := range s.Suites {
			walk(c, titles)
		}
	}
	for _, s := range rep.Suites {
		walk(s, nil)
	}
	return out, nil
}

// Evidence is one test that names a requirement.
type Evidence struct {
	Test    string // file:line name, or file title [projects]
	Kind    string // go, e2e (live), e2e (simulated), browser
	Outcome Outcome
	Counts  bool
}

// Row is one requirement of the report.
type Row struct {
	Requirement
	Evidence []Evidence
}

// Covered reports whether any evidence counts.
func (r Row) Covered() bool {
	for _, e := range r.Evidence {
		if e.Counts {
			return true
		}
	}
	return false
}

// Options controls Build.
type Options struct {
	Gate           string // "M" or "V1"
	ModulePath     string // Go module path, to map files to packages
	AllowSimulated bool
	AllowContract  bool
	// E2EPrefix is the directory of end-to-end packages (default test/e2e/).
	E2EPrefix string
	// ContractPrefixes are directories of contract self-tests (default api/
	// and internal/contracts/).
	ContractPrefixes []string
	// BrowserProjects must all pass for a browser test (default
	// DefaultBrowserProjects).
	BrowserProjects []string
}

func (o *Options) defaults() {
	if o.E2EPrefix == "" {
		o.E2EPrefix = "test/e2e/"
	}
	if o.ContractPrefixes == nil {
		o.ContractPrefixes = []string{"api/", "internal/contracts/"}
	}
	if o.BrowserProjects == nil {
		o.BrowserProjects = DefaultBrowserProjects
	}
}

// Build assembles the report rows for the requirements in the gate.
func Build(reqs []Requirement, scan reqtrace.Report, goResults map[string]GoResult, browser []BrowserTest, o Options) []Row {
	o.defaults()
	browser = MergeBrowser(browser)
	var rows []Row
	for _, r := range reqs {
		if !r.InGate(o.Gate) {
			continue
		}
		row := Row{Requirement: r}
		for _, t := range scan[r.ID] {
			pkg := o.ModulePath
			if d := path.Dir(t.File); d != "." {
				pkg += "/" + d
			}
			res, ok := goResults[pkg+"."+t.Name]
			if !ok || res.Outcome == "" {
				res.Outcome = NotRun
			}
			ev := Evidence{Test: fmt.Sprintf("%s:%d %s", t.File, t.Line, t.Name), Kind: "go", Outcome: res.Outcome}
			ev.Counts = res.Outcome == Pass
			switch {
			case strings.HasPrefix(t.File, o.E2EPrefix):
				switch res.Mode {
				case "live":
					ev.Kind = "e2e (live)"
				case "sim":
					ev.Kind = "e2e (simulated)"
					ev.Counts = ev.Counts && o.AllowSimulated
				default:
					ev.Kind = "e2e (no target marker)"
					ev.Counts = false
				}
			case hasAnyPrefix(t.File, o.ContractPrefixes):
				ev.Kind = "contract"
				ev.Counts = ev.Counts && o.AllowContract
			}
			row.Evidence = append(row.Evidence, ev)
		}
		for _, b := range browser {
			for _, id := range b.IDs {
				if id != r.ID {
					continue
				}
				projects := make([]string, 0, len(b.Projects))
				for p := range b.Projects {
					projects = append(projects, p)
				}
				sort.Strings(projects)
				oc := Fail
				if b.Passed(o.BrowserProjects) {
					oc = Pass
				} else if allSkipped(b) {
					oc = Skip
				}
				row.Evidence = append(row.Evidence, Evidence{
					Test: fmt.Sprintf("%s %q [%s]", b.File, b.Title, strings.Join(projects, ", ")), Kind: "browser",
					Outcome: oc, Counts: oc == Pass,
				})
			}
		}
		rows = append(rows, row)
	}
	return rows
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func allSkipped(b BrowserTest) bool {
	for _, st := range b.Projects {
		if st != "skipped" {
			return false
		}
	}
	return len(b.Projects) > 0
}

// Missing returns the IDs of rows without counting evidence.
func Missing(rows []Row) []string {
	var out []string
	for _, r := range rows {
		if !r.Covered() {
			out = append(out, r.ID)
		}
	}
	return out
}

// WriteMarkdown renders the report.
func WriteMarkdown(w io.Writer, rows []Row, o Options) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# Requirement traceability (%s)\n\n", o.Gate)
	fmt.Fprintf(&b, "NFR-QA-01: every requirement of the gate needs at least one passing automated test that names it.\n")
	o.defaults()
	if !o.AllowSimulated {
		b.WriteString("End-to-end runs against the simulated system are listed but do not count (ADR-0012).\n")
	}
	if !o.AllowContract {
		b.WriteString("Contract self-tests (" + strings.Join(o.ContractPrefixes, ", ") + ") are listed but do not count.\n")
	}
	fmt.Fprintf(&b, "Browser tests count when they pass in every project: %s.\n", strings.Join(o.BrowserProjects, ", "))
	missing := Missing(rows)
	fmt.Fprintf(&b, "\n**%d of %d requirements covered.**", len(rows)-len(missing), len(rows))
	if len(missing) > 0 {
		fmt.Fprintf(&b, " Missing: %s.", strings.Join(missing, ", "))
	}
	b.WriteString("\n\n| Requirement | Priority | Status | Tests |\n| --- | --- | --- | --- |\n")
	for _, r := range rows {
		prio := r.Priority
		if r.PartialM {
			prio += " (M subset)"
		}
		status := "covered"
		if !r.Covered() {
			status = "**no passing test**"
		}
		var tests []string
		for _, e := range r.Evidence {
			mark := ""
			if !e.Counts {
				mark = " (does not count)"
			}
			tests = append(tests, fmt.Sprintf("%s, %s: %s%s", e.Kind, e.Outcome, strings.ReplaceAll(e.Test, "|", "\\|"), mark))
		}
		if len(tests) == 0 {
			tests = []string{"none"}
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", r.ID, prio, status, strings.Join(tests, "<br>"))
	}
	_, err := io.WriteString(w, b.String())
	return err
}
