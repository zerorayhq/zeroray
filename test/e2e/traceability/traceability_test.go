package traceability

import (
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/zerorayhq/zeroray/internal/platform/reqtrace"
)

// TestMRequirementsMatchGateM1 pins the parser to the M list of gate M1
// (issue #29): if the specification changes, this test points at the report.
//
//reqtrace:ignore
func TestMRequirementsMatchGateM1(t *testing.T) {
	spec, err := os.ReadFile("../../../docs/spec/zeroray-specification.md")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range ParseRequirements(string(spec)) {
		if r.InGate("M") {
			got = append(got, r.ID)
		}
	}
	sort.Strings(got)
	want := []string{"FR-ACC-01", "FR-ACC-02", "FR-ACC-04", "FR-ADM-03", "FR-AUD-01", "FR-CON-01", "FR-CON-02",
		"FR-CON-04", "FR-CRT-01", "FR-IDN-01", "FR-IDN-05", "FR-MON-01", "FR-MON-02", "FR-POL-01", "FR-POL-02"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("M requirements\n got %v\nwant %v", got, want)
	}
}

//reqtrace:ignore
func TestParseRequirementsReadsSectionPriorities(t *testing.T) {
	spec := `### 3.3 Policy
| ID | Requirement | Prio |
| --- | --- | --- |
| FR-POL-01 | Default deny | M |
| FR-POL-02 | Rule types | V1 (user, group: M) |
| FR-POL-09 | Later | L |

### 3.7 Added
All are priority V1.

| ID | Requirement |
| --- | --- |
| FR-REC-01 | Recording |

### 3.6 NFR
| ID | Requirement |
| --- | --- |
| NFR-QA-01 | Coverage |

### 3.8 Release
All are priority R (release v0.1.0).

| ID | Requirement |
| --- | --- |
| NFR-QA-02 | Release gate |
`
	got := map[string]Requirement{}
	for _, r := range ParseRequirements(spec) {
		got[r.ID] = r
	}
	if r := got["FR-POL-02"]; r.Priority != "V1" || !r.PartialM || !r.InGate("M") {
		t.Errorf("FR-POL-02: %+v", r)
	}
	if r := got["FR-POL-09"]; r.InGate("V1") {
		t.Errorf("FR-POL-09 in V1: %+v", r)
	}
	if r := got["FR-REC-01"]; r.Priority != "V1" {
		t.Errorf("FR-REC-01: %+v", r)
	}
	if r := got["NFR-QA-01"]; r.Priority != "" {
		t.Errorf("NFR-QA-01: %+v", r)
	}
	// Priority R (release v0.1.0, section 3.8) is read explicitly and stays
	// out of the M and V1 gates (NFR-QA-02, issue #157).
	if r := got["NFR-QA-02"]; r.Priority != "R" || r.InGate("M") || r.InGate("V1") {
		t.Errorf("NFR-QA-02: %+v", r)
	}
}

// TestSpecificationReleaseRequirementsArePriorityR pins the requirements of
// sections 3.8 and 3.9 to priority R and keeps them out of the strict V1 gate
// until the specification moves them (issue #157; FR-ADM-08 and FR-ADM-09
// from ADR-0085).
//
//reqtrace:ignore
func TestSpecificationReleaseRequirementsArePriorityR(t *testing.T) {
	spec, err := os.ReadFile("../../../docs/spec/zeroray-specification.md")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range ParseRequirements(string(spec)) {
		if r.Priority == "R" {
			got = append(got, r.ID)
			if r.InGate("M") || r.InGate("V1") {
				t.Errorf("%s (priority R) is in a gate: %+v", r.ID, r)
			}
		}
	}
	sort.Strings(got)
	want := []string{"FR-ADM-06", "FR-ADM-07", "FR-ADM-08", "FR-ADM-09", "FR-MON-04", "FR-MON-05", "NFR-QA-02"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("priority R requirements\n got %v\nwant %v", got, want)
	}
}

//reqtrace:ignore
func TestBuildCountsOnlyPassingLiveEvidence(t *testing.T) {
	const marker = "zeroray-e2e-target="
	goJSON := `{"Action":"output","Package":"m/a","Test":"TestUnit","Output":"x\n"}
{"Action":"pass","Package":"m/a","Test":"TestUnit/sub"}
{"Action":"pass","Package":"m/a","Test":"TestUnit"}
{"Action":"output","Package":"m/test/e2e","Test":"TestFlowSim","Output":"    main_test.go:30: zeroray-e2e-target=sim\n"}
{"Action":"pass","Package":"m/test/e2e","Test":"TestFlowSim"}
{"Action":"output","Package":"m/test/e2e","Test":"TestFlowLive","Output":"zeroray-e2e-target=live\n"}
{"Action":"pass","Package":"m/test/e2e","Test":"TestFlowLive"}
{"Action":"pass","Package":"m/test/e2e","Test":"TestFlowUnmarked"}
{"Action":"pass","Package":"m/api","Test":"TestVectors"}
{"Action":"skip","Package":"m/a","Test":"TestSkipped"}
{"Action":"fail","Package":"m/a","Test":"TestFailed"}
`
	res, err := ParseGoTestJSON(strings.NewReader(goJSON), marker)
	if err != nil {
		t.Fatal(err)
	}
	all4 := `{"projectName":"chrome","status":"expected"},{"projectName":"firefox","status":"expected"},{"projectName":"edge","status":"expected"},{"projectName":"webkit","status":"expected"}`
	report1 := `{"suites":[{"title":"flow-a.spec.ts","file":"flow-a.spec.ts","specs":[
	 {"title":"FR-ACC-01 browsers","tests":[` + all4 + `]},
	 {"title":"FR-ACC-02 subset","tests":[{"projectName":"chrome","status":"expected"},{"projectName":"webkit","status":"expected"}]},
	 {"title":"FR-ACC-04 merged","tests":[` + all4 + `]}]}]}`
	report2 := `{"suites":[{"title":"flow-a.spec.ts","file":"flow-a.spec.ts","specs":[
	 {"title":"FR-ACC-04 merged","tests":[{"projectName":"firefox","status":"unexpected"}]}]}]}`
	var browser []BrowserTest
	for _, rep := range []string{report1, report2} {
		b, err := ParsePlaywright(strings.NewReader(rep))
		if err != nil {
			t.Fatal(err)
		}
		browser = append(browser, b...)
	}
	scan := reqtrace.Report{
		"FR-A-01": {{File: "a/a_test.go", Name: "TestUnit", Line: 1}},
		"FR-B-01": {{File: "test/e2e/f_test.go", Name: "TestFlowSim", Line: 1}},
		"FR-C-01": {{File: "test/e2e/f_test.go", Name: "TestFlowLive", Line: 1}},
		"FR-D-01": {{File: "a/a_test.go", Name: "TestSkipped", Line: 1}, {File: "a/a_test.go", Name: "TestFailed", Line: 2}},
		"FR-E-01": {{File: "a/a_test.go", Name: "TestNeverRan", Line: 3}},
		"FR-F-01": {{File: "test/e2e/f_test.go", Name: "TestFlowUnmarked", Line: 4}},
		"FR-G-01": {{File: "api/v_test.go", Name: "TestVectors", Line: 5}},
	}
	var reqs []Requirement
	for _, id := range []string{"FR-A-01", "FR-B-01", "FR-C-01", "FR-D-01", "FR-E-01", "FR-F-01", "FR-G-01", "FR-ACC-01", "FR-ACC-02", "FR-ACC-04"} {
		reqs = append(reqs, Requirement{ID: id, Priority: "M"})
	}
	rows := Build(reqs, scan, res, browser, Options{Gate: "M", ModulePath: "m"})
	want := []string{"FR-B-01", "FR-D-01", "FR-E-01", "FR-F-01", "FR-G-01", "FR-ACC-02", "FR-ACC-04"}
	if got := Missing(rows); !reflect.DeepEqual(got, want) {
		t.Errorf("missing %v, want %v", got, want)
	}
	rows = Build(reqs, scan, res, browser, Options{Gate: "M", ModulePath: "m", AllowSimulated: true, AllowContract: true})
	want = []string{"FR-D-01", "FR-E-01", "FR-F-01", "FR-ACC-02", "FR-ACC-04"}
	if got := Missing(rows); !reflect.DeepEqual(got, want) {
		t.Errorf("missing with simulated runs and contract tests %v, want %v", got, want)
	}
	var md strings.Builder
	if err := WriteMarkdown(&md, rows, Options{Gate: "M"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(md.String(), "5 of 10 requirements covered") {
		t.Errorf("markdown summary:\n%s", md.String())
	}
}

//reqtrace:ignore
func TestMergeLetsAFailureWin(t *testing.T) {
	a := map[string]GoResult{"p.T": {Outcome: Pass}}
	Merge(a, map[string]GoResult{"p.T": {Outcome: Fail}})
	Merge(a, map[string]GoResult{"p.T": {Outcome: Pass}})
	if a["p.T"].Outcome != Fail {
		t.Errorf("outcome %s, want fail", a["p.T"].Outcome)
	}
}
