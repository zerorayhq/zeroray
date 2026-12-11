package apicompat

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// repoRoot is the repository root seen from this package.
const repoRoot = "../../.."

// TestPublicContractsCompatibleWithBaseline_NFR_QA_01 is the CI check of
// ADR-0083: the public OpenAPI contracts on this commit have no breaking
// change against the last release that the accepted list does not cover.
// make lint runs it; the report names each finding with its oasdiff rule.
func TestPublicContractsCompatibleWithBaseline_NFR_QA_01(t *testing.T) {
	base, docs, accepted, err := LoadRepo(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Check(base, docs, accepted)
	if err != nil {
		t.Fatal(err)
	}
	if s := r.String(); s != "" {
		t.Logf("against %s:\n%s", base.Release, s)
	}
	if r.Failed() {
		t.Fatalf("breaking changes against %s; see ADR-0083 and %s", base.Release, AcceptedFile)
	}
	for _, want := range []string{"admin", "enroll", "portal", "webhook"} {
		found := false
		for _, d := range docs {
			found = found || d.Name == want
		}
		if !found {
			t.Errorf("%s does not list %s", BaselineFile, want)
		}
	}
}

// TestBaselineMatchesReleaseTag_NFR_QA_01 checks that the baseline copies
// are exactly the documents of the release tag, when git and the tag are
// available.
func TestBaselineMatchesReleaseTag_NFR_QA_01(t *testing.T) {
	base, docs, _, err := LoadRepo(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	// The Lint step of CI fetches the tag and sets
	// ZERORAY_REQUIRE_BASELINE_TAG, so there a missing tag fails instead of
	// skipping.
	skip := t.Skipf
	if os.Getenv("ZERORAY_REQUIRE_BASELINE_TAG") != "" {
		skip = t.Fatalf
	}
	if _, err := exec.LookPath("git"); err != nil {
		skip("git not available")
	}
	if err := exec.Command("git", "-C", repoRoot, "rev-parse", "--verify", "--quiet", base.Release+"^{commit}").Run(); err != nil {
		skip("tag %s not in this checkout (git fetch origin tag %s)", base.Release, base.Release)
	}
	for _, d := range docs {
		out, err := exec.Command("git", "-C", repoRoot, "show", base.Release+":"+CurrentDir+"/"+d.Name+".yaml").Output()
		if err != nil {
			t.Fatalf("git show %s: %v", d.Name, err)
		}
		if string(out) != string(d.Base) {
			t.Errorf("%s/%s.yaml differs from %s; refresh it with make api-baseline RELEASE=%s", BaselineDir, d.Name, base.Release, base.Release)
		}
	}
	date, err := exec.Command("git", "-C", repoRoot, "log", "-1", "--format=%cs", base.Release).Output()
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(date)); got != base.Released {
		t.Errorf("%s released %s, tag commit date %s", BaselineFile, base.Released, got)
	}
}

const baseDoc = `openapi: 3.1.0
info:
  title: Test API
  version: 1.0.0
paths:
  /widgets:
    get:
      operationId: listWidgets
      responses:
        '200':
          description: OK
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Widget'
    post:
      operationId: createWidget
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/WidgetCreate'
      responses:
        '201':
          description: Created
  /widgets/{id}:
    delete:
      operationId: deleteWidget
      parameters:
        - name: id
          in: path
          required: true
          schema: {type: string}
      responses:
        '204':
          description: Deleted
components:
  schemas:
    Widget:
      type: object
      required: [id, name]
      properties:
        id: {type: string}
        name: {type: string}
        color: {type: string, enum: [red, blue]}
    WidgetCreate:
      type: object
      required: [name]
      properties:
        name: {type: string}
`

func edit(t *testing.T, s string, pairs ...string) []byte {
	t.Helper()
	for i := 0; i+1 < len(pairs); i += 2 {
		if !strings.Contains(s, pairs[i]) {
			t.Fatalf("fixture lacks %q", pairs[i])
		}
		s = strings.Replace(s, pairs[i], pairs[i+1], 1)
	}
	return []byte(s)
}

var testBaseline = Baseline{Release: "v0.1.0", Released: "2026-12-06", Documents: []string{"admin"}}

func run(t *testing.T, base Baseline, revision []byte, accepted ...Accepted) Report {
	t.Helper()
	r, err := Check(base, []Document{{Name: "admin", Base: []byte(baseDoc), Revision: revision}}, accepted)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func ids(r Report) []string {
	var out []string
	for _, f := range r.Findings {
		out = append(out, f.ID)
	}
	return out
}

func TestCheckFailsOnBreakingChanges_NFR_QA_01(t *testing.T) {
	cases := []struct {
		name   string
		rev    []byte
		wantID string
	}{
		{"removed endpoint", edit(t, baseDoc, "  /widgets/{id}:\n    delete:", "  /gadgets/{id}:\n    delete:", "version: 1.0.0", "version: 1.1.0"), "api-path-removed-without-deprecation"},
		{"removed operation", edit(t, baseDoc, "    post:\n      operationId: createWidget", "    put:\n      operationId: createWidget", "version: 1.0.0", "version: 1.1.0"), "api-removed-without-deprecation"},
		{"removed response field", edit(t, baseDoc, "        color: {type: string, enum: [red, blue]}\n", "", "version: 1.0.0", "version: 1.0.1"), "response-optional-property-removed"},
		{"changed operation ID", edit(t, baseDoc, "operationId: listWidgets", "operationId: getWidgets", "version: 1.0.0", "version: 1.0.1"), "api-operation-id-removed"},
		{"new response enum value", edit(t, baseDoc, "enum: [red, blue]", "enum: [red, blue, green]", "version: 1.0.0", "version: 1.0.1"), "response-property-enum-value-added"},
		{"removed required response field", edit(t, baseDoc, "      required: [id, name]\n      properties:\n        id: {type: string}\n        name: {type: string}\n", "      required: [id]\n      properties:\n        id: {type: string}\n", "version: 1.0.0", "version: 1.0.1"), "response-required-property-removed"},
		{"new required request field", edit(t, baseDoc, "      required: [name]\n      properties:\n        name: {type: string}\n", "      required: [name, size]\n      properties:\n        name: {type: string}\n        size: {type: integer}\n", "version: 1.0.0", "version: 1.1.0"), "new-required-request-property"},
		{"changed field type", edit(t, baseDoc, "        id: {type: string}", "        id: {type: integer}", "version: 1.0.0", "version: 1.0.1"), "response-property-type-changed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := run(t, testBaseline, c.rev)
			if !r.Failed() {
				t.Fatalf("check passed, want failure with %s:\n%s", c.wantID, r)
			}
			found := false
			for _, id := range ids(r) {
				found = found || id == c.wantID
			}
			if !found {
				t.Fatalf("findings %v, want %s:\n%s", ids(r), c.wantID, r)
			}
		})
	}
}

func TestCheckPassesAdditiveChanges_NFR_QA_01(t *testing.T) {
	cases := []struct {
		name string
		rev  []byte
	}{
		{"unchanged", []byte(baseDoc)},
		{"optional request field", edit(t, baseDoc, "      required: [name]\n      properties:\n        name: {type: string}\n", "      required: [name]\n      properties:\n        name: {type: string}\n        label: {type: string}\n", "version: 1.0.0", "version: 1.1.0")},
		{"new response field", edit(t, baseDoc, "        color: {type: string, enum: [red, blue]}\n", "        color: {type: string, enum: [red, blue]}\n        size: {type: integer}\n", "version: 1.0.0", "version: 1.1.0")},
		{"new endpoint", edit(t, baseDoc, "components:\n", "  /gadgets:\n    get:\n      operationId: listGadgets\n      responses:\n        '200':\n          description: OK\ncomponents:\n", "version: 1.0.0", "version: 1.1.0")},
		{"deprecated with sunset", edit(t, baseDoc, "      operationId: deleteWidget\n", "      operationId: deleteWidget\n      deprecated: true\n      x-sunset: '2027-07-01'\n", "version: 1.0.0", "version: 1.1.0")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if r := run(t, testBaseline, c.rev); r.Failed() {
				t.Fatalf("check failed, want pass:\n%s", r)
			}
		})
	}
}

// withoutDelete removes the path /widgets/{id} from doc and raises the
// version.
func withoutDelete(t *testing.T, doc string) []byte {
	t.Helper()
	start := strings.Index(doc, "  /widgets/{id}:\n")
	end := strings.Index(doc, "components:\n")
	if start < 0 || end < start {
		t.Fatal("fixture lacks /widgets/{id}")
	}
	return edit(t, doc[:start]+doc[end:], "version: 1.0.0", "version: 1.1.0")
}

// TestCheckOpenEnum_NFR_QA_01: a response enum documented as open with
// x-extensible-enum may grow (ADR-0083), a closed enum may not (see above).
func TestCheckOpenEnum_NFR_QA_01(t *testing.T) {
	open := strings.Replace(baseDoc, "enum: [red, blue]", "x-extensible-enum: [red, blue]", 1)
	grown := edit(t, open, "x-extensible-enum: [red, blue]", "x-extensible-enum: [red, blue, green]", "version: 1.0.0", "version: 1.1.0")
	r, err := Check(testBaseline, []Document{{Name: "admin", Base: []byte(open), Revision: grown}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.Failed() {
		t.Fatalf("new value of an open enum failed:\n%s", r)
	}
}

func TestCheckRemovalAfterDeprecation_NFR_QA_01(t *testing.T) {
	deprecated := string(edit(t, baseDoc, "      operationId: deleteWidget\n", "      operationId: deleteWidget\n      deprecated: true\n      x-sunset: '2026-01-01'\n"))
	removed := withoutDelete(t, deprecated)
	r, err := Check(testBaseline, []Document{{Name: "admin", Base: []byte(deprecated), Revision: removed}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.Failed() {
		t.Fatalf("removal of an element deprecated in the baseline after its sunset failed:\n%s", r)
	}
	future := string(edit(t, baseDoc, "      operationId: deleteWidget\n", "      operationId: deleteWidget\n      deprecated: true\n      x-sunset: '2999-01-01'\n"))
	removed = withoutDelete(t, future)
	r, err = Check(testBaseline, []Document{{Name: "admin", Base: []byte(future), Revision: removed}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Failed() {
		t.Fatalf("removal before the sunset date passed:\n%s", r)
	}
}

func TestCheckDeprecationRules_NFR_QA_01(t *testing.T) {
	cases := []struct {
		name, insert, want string
	}{
		{"missing sunset", "      deprecated: true\n", "deprecated without x-sunset"},
		{"bad sunset", "      deprecated: true\n      x-sunset: 'next year'\n", "is not YYYY-MM-DD"},
		{"short notice", "      deprecated: true\n      x-sunset: '2027-02-01'\n", "less than six months"},
		{"stability level", "      x-stability-level: alpha\n", "x-stability-level is not used"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rev := edit(t, baseDoc, "      operationId: deleteWidget\n", "      operationId: deleteWidget\n"+c.insert, "version: 1.0.0", "version: 1.1.0")
			r := run(t, testBaseline, rev)
			if !strings.Contains(r.String(), c.want) {
				t.Fatalf("report lacks %q:\n%s", c.want, r)
			}
		})
	}
}

func TestCheckVersionRules_NFR_QA_01(t *testing.T) {
	added := "        color: {type: string, enum: [red, blue]}\n        size: {type: integer}\n"
	cases := []struct {
		name string
		rev  []byte
		want string
	}{
		{"change without bump", edit(t, baseDoc, "        color: {type: string, enum: [red, blue]}\n", added), "info.version is still 1.0.0"},
		{"major bump", edit(t, baseDoc, "        color: {type: string, enum: [red, blue]}\n", added, "version: 1.0.0", "version: 2.0.0"), "changes the major version"},
		{"lower version", edit(t, baseDoc, "version: 1.0.0", "version: 1.0.0-rc.1"), "is not MAJOR.MINOR.PATCH"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := run(t, testBaseline, c.rev)
			if !r.Failed() || !strings.Contains(r.String(), c.want) {
				t.Fatalf("want failure with %q:\n%s", c.want, r)
			}
		})
	}
	// A description-only edit is not a change that needs a bump.
	rev := edit(t, baseDoc, "          description: Deleted", "          description: The widget is gone.")
	if r := run(t, testBaseline, rev); r.Failed() {
		t.Fatalf("description edit failed:\n%s", r)
	}
}

func TestAcceptedBreakingChanges_NFR_QA_01(t *testing.T) {
	rev := edit(t, baseDoc, "        color: {type: string, enum: [red, blue]}\n", "", "version: 1.0.0", "version: 1.0.1")
	ok := Accepted{Document: "admin", ID: "response-optional-property-removed", Operation: "GET /widgets", Contains: "color", Issue: 1, Reason: "test"}
	if r := run(t, testBaseline, rev, ok); r.Failed() {
		t.Fatalf("accepted change still fails:\n%s", r)
	}
	for name, a := range map[string]Accepted{
		"no issue":        {Document: "admin", ID: ok.ID, Operation: ok.Operation, Reason: "x"},
		"no reason":       {Document: "admin", ID: ok.ID, Operation: ok.Operation, Issue: 1},
		"wrong operation": {Document: "admin", ID: ok.ID, Operation: "POST /widgets", Issue: 1, Reason: "x"},
		"wrong text":      {Document: "admin", ID: ok.ID, Operation: ok.Operation, Contains: "shape", Issue: 1, Reason: "x"},
		"unknown doc":     {Document: "billing", ID: ok.ID, Operation: ok.Operation, Issue: 1, Reason: "x"},
	} {
		t.Run(name, func(t *testing.T) {
			if r := run(t, testBaseline, rev, a); !r.Failed() {
				t.Fatalf("entry %+v accepted:\n%s", a, r)
			}
		})
	}
	t.Run("stale entry", func(t *testing.T) {
		r := run(t, testBaseline, []byte(baseDoc), ok)
		if !r.Failed() || !strings.Contains(r.String(), "matches no breaking change") {
			t.Fatalf("stale entry not reported:\n%s", r)
		}
	})
	t.Run("after v1 needs an ADR", func(t *testing.T) {
		v1 := Baseline{Release: "v1.0.0", Released: "2027-03-01", Documents: []string{"admin"}}
		if r := run(t, v1, rev, ok); !r.Failed() || !strings.Contains(r.String(), "needs an adr") {
			t.Fatalf("post-1.0 entry without adr accepted:\n%s", r)
		}
		withADR := ok
		withADR.ADR = "ADR-0099"
		if r := run(t, v1, rev, withADR); r.Failed() {
			t.Fatalf("post-1.0 entry with adr refused:\n%s", r)
		}
	})
}

func TestLoadRepoRejectsUnknownFields_NFR_QA_01(t *testing.T) {
	dir := t.TempDir()
	for _, p := range []string{BaselineDir, CurrentDir} {
		if err := os.MkdirAll(filepath.Join(dir, p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(p, s string) {
		if err := os.WriteFile(filepath.Join(dir, p), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(BaselineFile, "release: v0.1.0\nreleased: 2026-12-06\ndocuments: [admin]\n")
	write(filepath.Join(BaselineDir, "admin.yaml"), baseDoc)
	write(filepath.Join(CurrentDir, "admin.yaml"), baseDoc)
	write(AcceptedFile, "accepted:\n  - document: admin\n    rule: x\n")
	if _, _, _, err := LoadRepo(dir); err == nil {
		t.Fatal("unknown field in the accepted list was not rejected")
	}
	write(AcceptedFile, "accepted: []\n")
	if err := os.Remove(filepath.Join(dir, CurrentDir, "admin.yaml")); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := LoadRepo(dir); err == nil || !strings.Contains(err.Error(), "must not be removed") {
		t.Fatalf("removed document: err %v", err)
	}
}
