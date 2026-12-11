package apicompat

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The checker guards the versioned REST API of FR-ADM-03 (ADR-0083); for the
// enrollment and portal APIs it keeps rolling upgrades with older rays and
// portal pages working (NFR-OPS-01).

// repoRoot is the repository root seen from this package.
const repoRoot = "../../.."

// TestPublicContractsCompatibleWithBaseline_FR_ADM_03_NFR_OPS_01 is the CI
// check of ADR-0083: the public OpenAPI contracts on this commit have no
// breaking change against the last release that the accepted list does not
// cover. make lint runs it; the report names each finding with its oasdiff
// rule.
func TestPublicContractsCompatibleWithBaseline_FR_ADM_03_NFR_OPS_01(t *testing.T) {
	in, err := LoadRepo(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Check(in)
	if err != nil {
		t.Fatal(err)
	}
	if s := r.String(); s != "" {
		t.Logf("against %s:\n%s", in.Baseline.Release, s)
	}
	if r.Failed() {
		t.Fatalf("breaking changes against %s; see ADR-0083 and %s", in.Baseline.Release, AcceptedFile)
	}
	for _, want := range []string{"admin", "enroll", "portal", "webhook"} {
		found := false
		for _, d := range in.Documents {
			found = found || d.Name == want
		}
		if !found {
			t.Errorf("%s does not list %s", BaselineFile, want)
		}
	}
	buf, err := os.ReadFile(filepath.Join(repoRoot, BufConfig))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range BufIgnoreProblems(buf, in.Baseline.Release) {
		t.Error(p)
	}
	if !in.ADRs["ADR-0083"] {
		t.Errorf("ADR list from %s lacks ADR-0083", ADRDir)
	}
}

// TestBaselineMatchesReleaseTag_FR_ADM_03 checks that the baseline copies
// are exactly the documents of the release tag, when git and the tag are
// available.
func TestBaselineMatchesReleaseTag_FR_ADM_03(t *testing.T) {
	in, err := LoadRepo(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	base := in.Baseline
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
	for _, d := range in.Documents {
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
      parameters:
        - name: color
          in: query
          schema: {type: string}
      responses:
        '200':
          description: OK
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Widget'
              example:
                id: w1
                name: First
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
        label: {type: string}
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

// bump applies the edits and raises the fixture's info.version, so that the
// version rule is not what a case tests.
func bump(t *testing.T, s string, pairs ...string) []byte {
	t.Helper()
	return edit(t, s, append(pairs, "version: 1.0.0", "version: 1.1.0")...)
}

var (
	pre1 = Baseline{Release: "v0.1.0", Released: "2026-12-06", Documents: []string{"admin"}}
	v1   = Baseline{Release: "v1.0.0", Released: "2027-03-01", Documents: []string{"admin"}}
	adrs = map[string]bool{"ADR-0083": true, "ADR-0099": true}
)

func runDoc(t *testing.T, b Baseline, base string, revision []byte, accepted ...Accepted) Report {
	t.Helper()
	r, err := Check(Input{
		Baseline:  b,
		Documents: []Document{{Name: "admin", Base: []byte(base), Revision: revision}},
		Accepted:  accepted,
		ADRs:      adrs,
	})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func run(t *testing.T, b Baseline, revision []byte, accepted ...Accepted) Report {
	t.Helper()
	return runDoc(t, b, baseDoc, revision, accepted...)
}

func hasID(r Report, id string) bool {
	for _, f := range r.Findings {
		if f.ID == id {
			return true
		}
	}
	return false
}

// withoutPath removes one path item (from its key line up to the next path
// or components) from doc.
func withoutPath(t *testing.T, doc, key string) string {
	t.Helper()
	start := strings.Index(doc, "  "+key+":\n")
	if start < 0 {
		t.Fatalf("fixture lacks %s", key)
	}
	rest := doc[start+len(key)+4:]
	end := strings.Index(rest, "\n  /")
	if c := strings.Index(rest, "\ncomponents:"); end < 0 || (c >= 0 && c < end) {
		end = c
	}
	return doc[:start] + rest[end+1:]
}

func TestCheckFailsOnBreakingChanges_FR_ADM_03(t *testing.T) {
	cases := []struct {
		name   string
		rev    []byte
		wantID string
	}{
		{"removed endpoint", bump(t, withoutPath(t, baseDoc, "/widgets/{id}")), "api-path-removed-without-deprecation"},
		{"removed operation", bump(t, baseDoc, "    post:\n      operationId: createWidget", "    put:\n      operationId: createWidget"), "api-removed-without-deprecation"},
		{"removed parameter", bump(t, baseDoc, "      parameters:\n        - name: color\n          in: query\n          schema: {type: string}\n", ""), "request-parameter-removed"},
		{"removed request property", bump(t, baseDoc, "        label: {type: string}\n", ""), "request-property-removed"},
		{"removed response field", bump(t, baseDoc, "        color: {type: string, enum: [red, blue]}\n", ""), "response-optional-property-removed"},
		{"removed required response field", bump(t, baseDoc, "      required: [id, name]\n      properties:\n        id: {type: string}\n        name: {type: string}\n", "      required: [id]\n      properties:\n        id: {type: string}\n"), "response-required-property-removed"},
		{"new required request field", bump(t, baseDoc, "      required: [name]\n", "      required: [name, label]\n"), "request-property-became-required"},
		{"changed field type", bump(t, baseDoc, "        id: {type: string}", "        id: {type: integer}"), "response-property-type-changed"},
		{"changed operation ID", bump(t, baseDoc, "operationId: listWidgets", "operationId: getWidgets"), "api-operation-id-removed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := run(t, pre1, c.rev)
			if !r.Failed() || !hasID(r, c.wantID) {
				t.Fatalf("want failure with %s:\n%s", c.wantID, r)
			}
		})
	}
}

func TestCheckPassesAdditiveChanges_FR_ADM_03(t *testing.T) {
	cases := []struct {
		name string
		rev  []byte
	}{
		{"unchanged", []byte(baseDoc)},
		{"optional request field", bump(t, baseDoc, "        label: {type: string}\n", "        label: {type: string}\n        note: {type: string}\n")},
		{"new response field", bump(t, baseDoc, "        color: {type: string, enum: [red, blue]}\n", "        color: {type: string, enum: [red, blue]}\n        size: {type: integer}\n")},
		{"new endpoint", bump(t, baseDoc, "components:\n", "  /gadgets:\n    get:\n      operationId: listGadgets\n      responses:\n        '200':\n          description: OK\ncomponents:\n")},
		{"new response enum value", bump(t, baseDoc, "enum: [red, blue]", "enum: [red, blue, green]")},
		{"deprecated operation", bump(t, baseDoc, "      operationId: deleteWidget\n", "      operationId: deleteWidget\n      deprecated: true\n")},
		{"description only", edit(t, baseDoc, "          description: Deleted", "          description: The widget is gone.")},
		{"x-sunset inside an example", edit(t, baseDoc, "                name: First\n", "                name: First\n                x-sunset: example data\n")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if r := run(t, pre1, c.rev); r.Failed() {
				t.Fatalf("check failed, want pass:\n%s", r)
			}
		})
	}
}

// TestCheckNoRemovalAfterDeprecation_FR_ADM_03: within v1 a deprecated
// element stays until a new major version.
func TestCheckNoRemovalAfterDeprecation_FR_ADM_03(t *testing.T) {
	deprecatedOp := string(edit(t, baseDoc, "      operationId: deleteWidget\n", "      operationId: deleteWidget\n      deprecated: true\n"))
	deprecatedProp := string(edit(t, baseDoc, "        color: {type: string, enum: [red, blue]}", "        color: {type: string, enum: [red, blue], deprecated: true}"))
	deprecatedParam := string(edit(t, baseDoc, "          in: query\n", "          in: query\n          deprecated: true\n"))
	deprecatedReq := string(edit(t, baseDoc, "        label: {type: string}", "        label: {type: string, deprecated: true}"))
	cases := []struct {
		name, base string
		rev        []byte
		id, op     string
	}{
		{"path", deprecatedOp, bump(t, withoutPath(t, deprecatedOp, "/widgets/{id}")), "api-path-removed-with-deprecation", "DELETE /widgets/{id}"},
		{"operation", deprecatedOp, bump(t, deprecatedOp, "    delete:\n      operationId: deleteWidget", "    put:\n      operationId: deleteWidget"), "api-removed-with-deprecation", "DELETE /widgets/{id}"},
		{"response property", deprecatedProp, bump(t, deprecatedProp, "        color: {type: string, enum: [red, blue], deprecated: true}\n", ""), "response-optional-property-removed", "GET /widgets"},
		{"parameter", deprecatedParam, bump(t, deprecatedParam, "      parameters:\n        - name: color\n          in: query\n          deprecated: true\n          schema: {type: string}\n", ""), "request-parameter-removed-with-deprecation", "GET /widgets"},
		{"request property", deprecatedReq, bump(t, deprecatedReq, "        label: {type: string, deprecated: true}\n", ""), "request-property-removed-with-deprecation", "POST /widgets"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := runDoc(t, pre1, c.base, c.rev)
			if !r.Failed() || !hasID(r, c.id) {
				t.Fatalf("removal after deprecation passed or lacks %s:\n%s", c.id, r)
			}
			ok := Accepted{Document: "admin", ID: c.id, Operation: c.op, Issue: 1, Reason: "test"}
			if r := runDoc(t, pre1, c.base, c.rev, ok); r.Failed() {
				t.Fatalf("accepted removal before 1.0 still fails:\n%s", r)
			}
			if r := runDoc(t, v1, c.base, c.rev, ok); !r.Failed() || !strings.Contains(r.String(), "needs an adr") {
				t.Fatalf("removal after a 1.0.0 baseline accepted without adr:\n%s", r)
			}
			withADR := ok
			withADR.ADR = "ADR-0099"
			if r := runDoc(t, v1, c.base, c.rev, withADR); r.Failed() {
				t.Fatalf("removal after a 1.0.0 baseline with adr refused:\n%s", r)
			}
			// An accepted removal is still a change: info.version must rise.
			noBump := []byte(strings.Replace(string(c.rev), "version: 1.1.0", "version: 1.0.0", 1))
			if r := runDoc(t, pre1, c.base, noBump, ok); !strings.Contains(r.String(), "info.version is still 1.0.0") {
				t.Fatalf("accepted removal without version bump passed:\n%s", r)
			}
		})
	}
}

func TestCheckLifecycleExtensions_FR_ADM_03(t *testing.T) {
	for _, ext := range []string{"x-sunset: '2027-07-01'", "x-stability-level: alpha"} {
		t.Run(ext, func(t *testing.T) {
			rev := bump(t, baseDoc, "      operationId: deleteWidget\n", "      operationId: deleteWidget\n      deprecated: true\n      "+ext+"\n")
			r := run(t, pre1, rev)
			if !r.Failed() || !strings.Contains(r.String(), "is not used in public contracts") {
				t.Fatalf("%s not refused:\n%s", ext, r)
			}
		})
	}
}

func TestCheckVersionRules_FR_ADM_03(t *testing.T) {
	added := "        color: {type: string, enum: [red, blue]}\n        size: {type: integer}\n"
	higher := strings.Replace(baseDoc, "version: 1.0.0", "version: 1.2.0", 1)
	cases := []struct {
		name, base string
		rev        []byte
		want       string
	}{
		{"change without bump", baseDoc, edit(t, baseDoc, "        color: {type: string, enum: [red, blue]}\n", added), "info.version is still 1.0.0"},
		{"breaking change without bump", baseDoc, edit(t, baseDoc, "        color: {type: string, enum: [red, blue]}\n", ""), "info.version is still 1.0.0"},
		{"major bump", baseDoc, edit(t, baseDoc, "        color: {type: string, enum: [red, blue]}\n", added, "version: 1.0.0", "version: 2.0.0"), "changes the major version"},
		{"lower version", higher, edit(t, higher, "version: 1.2.0", "version: 1.1.0"), "is lower than the baseline's 1.2.0"},
		{"not semver", baseDoc, edit(t, baseDoc, "version: 1.0.0", "version: 1.0.0-rc.1"), "is not MAJOR.MINOR.PATCH"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := runDoc(t, pre1, c.base, c.rev)
			if !r.Failed() || !strings.Contains(r.String(), c.want) {
				t.Fatalf("want failure with %q:\n%s", c.want, r)
			}
		})
	}
}

func TestAcceptedBreakingChanges_FR_ADM_03(t *testing.T) {
	rev := bump(t, baseDoc, "        color: {type: string, enum: [red, blue]}\n", "")
	ok := Accepted{Document: "admin", ID: "response-optional-property-removed", Operation: "GET /widgets", Contains: "color", Issue: 1, Reason: "test"}
	if r := run(t, pre1, rev, ok); r.Failed() {
		t.Fatalf("accepted change still fails:\n%s", r)
	}
	for name, c := range map[string]struct {
		a    Accepted
		want string
	}{
		"no issue":        {Accepted{Document: "admin", ID: ok.ID, Operation: ok.Operation, Reason: "x"}, "issue"},
		"no reason":       {Accepted{Document: "admin", ID: ok.ID, Operation: ok.Operation, Issue: 1}, "reason is required"},
		"wrong operation": {Accepted{Document: "admin", ID: ok.ID, Operation: "POST /widgets", Issue: 1, Reason: "x"}, "matches no breaking change"},
		"wrong text":      {Accepted{Document: "admin", ID: ok.ID, Operation: ok.Operation, Contains: "shape", Issue: 1, Reason: "x"}, "matches no breaking change"},
		"unknown doc":     {Accepted{Document: "billing", ID: ok.ID, Operation: ok.Operation, Issue: 1, Reason: "x"}, "unknown document"},
		"bad adr":         {Accepted{Document: "admin", ID: ok.ID, Operation: ok.Operation, Issue: 1, Reason: "x", ADR: "ADR-99"}, "is not ADR-NNNN"},
		"missing adr":     {Accepted{Document: "admin", ID: ok.ID, Operation: ok.Operation, Issue: 1, Reason: "x", ADR: "ADR-0042"}, "does not exist"},
	} {
		t.Run(name, func(t *testing.T) {
			if r := run(t, pre1, rev, c.a); !r.Failed() || !strings.Contains(r.String(), c.want) {
				t.Fatalf("entry %+v: want failure with %q:\n%s", c.a, c.want, r)
			}
		})
	}
	t.Run("stale entry", func(t *testing.T) {
		if r := run(t, pre1, []byte(baseDoc), ok); !r.Failed() || !strings.Contains(r.String(), "matches no breaking change") {
			t.Fatalf("stale entry not reported:\n%s", r)
		}
	})
	t.Run("entry matching two findings", func(t *testing.T) {
		both := "        color: {type: string, enum: [red, blue]}\n        size: {type: integer}\n"
		base := strings.Replace(baseDoc, "        color: {type: string, enum: [red, blue]}\n", both, 1)
		broad := ok
		broad.Contains = ""
		if r := runDoc(t, pre1, base, bump(t, base, both, ""), broad); !r.Failed() || !strings.Contains(r.String(), "matches 2 breaking changes") {
			t.Fatalf("broad entry accepted:\n%s", r)
		}
	})
	t.Run("duplicate entry", func(t *testing.T) {
		if r := run(t, pre1, rev, ok, ok); !r.Failed() || !strings.Contains(r.String(), "duplicates entry 1") {
			t.Fatalf("duplicate entry not reported:\n%s", r)
		}
	})
}

const webhookDoc = `openapi: 3.1.0
info:
  title: Webhook test
  version: 1.0.0
paths:
  /verdicts:
    post:
      operationId: pushVerdict
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/Push'
      responses:
        '204':
          description: Accepted
webhooks:
  verdictRequest:
    post:
      operationId: requestVerdict
      security:
        - webhookSignature: []
      parameters:
        - $ref: '#/components/parameters/Signature'
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/VerdictRequest'
      responses:
        '200':
          description: Verdict now
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/VerdictResponse'
        '202':
          description: Later
components:
  securitySchemes:
    webhookSignature:
      type: apiKey
      in: header
      name: Zeroray-Signature
  parameters:
    Signature:
      name: Zeroray-Signature
      in: header
      required: true
      schema: {type: string}
  schemas:
    Push:
      type: object
      required: [verdict]
      properties:
        verdict: {type: string}
    VerdictRequest:
      type: object
      required: [decision_id, user]
      properties:
        decision_id: {type: string}
        user: {type: string}
    VerdictResponse:
      type: object
      required: [verdict]
      properties:
        verdict: {type: string}
        ttl: {type: integer}
`

// TestWebhookDirection_FR_ADM_03: for a webhook ZeroRay is the client, so
// what it sends follows the response rules and what it reads the request
// rules.
func TestWebhookDirection_FR_ADM_03(t *testing.T) {
	fails := map[string][]byte{
		"stops sending a required field":     bump(t, webhookDoc, "      required: [decision_id, user]\n", "      required: [decision_id]\n"),
		"drops a field":                      bump(t, webhookDoc, "        user: {type: string}\n", "", "required: [decision_id, user]", "required: [decision_id]"),
		"requires a response field":          bump(t, webhookDoc, "      required: [verdict]\n      properties:\n        verdict: {type: string}\n        ttl:", "      required: [verdict, ttl]\n      properties:\n        verdict: {type: string}\n        ttl:"),
		"stops sending a required header":    bump(t, webhookDoc, "      required: true\n      schema: {type: string}\n", "      required: false\n      schema: {type: string}\n"),
		"webhook removed":                    bump(t, webhookDoc, "  verdictRequest:\n", "  verdictAsk:\n"),
		"stops signing":                      bump(t, webhookDoc, "      security:\n        - webhookSignature: []\n", ""),
		"narrows what the endpoint may send": bump(t, webhookDoc, "        verdict: {type: string}\n        ttl:", "        verdict: {type: string, enum: [allow, deny]}\n        ttl:"),
	}
	for name, rev := range fails {
		t.Run("fails/"+name, func(t *testing.T) {
			if r := runDoc(t, pre1, webhookDoc, rev); !r.Failed() {
				t.Fatalf("breaking webhook change passed:\n%s", r)
			}
		})
	}
	passes := map[string][]byte{
		"sends a new field":                bump(t, webhookDoc, "        user: {type: string}\n", "        user: {type: string}\n        groups: {type: array, items: {type: string}}\n"),
		"reads a new optional field":       bump(t, webhookDoc, "        ttl: {type: integer}\n", "        ttl: {type: integer}\n        reason: {type: string}\n"),
		"stops requiring a response field": bump(t, webhookDoc, "      required: [verdict]\n      properties:\n        verdict: {type: string}\n        ttl:", "      properties:\n        verdict: {type: string}\n        ttl:"),
	}
	for name, rev := range passes {
		t.Run("passes/"+name, func(t *testing.T) {
			if r := runDoc(t, pre1, webhookDoc, rev); r.Failed() {
				t.Fatalf("compatible webhook change failed:\n%s", r)
			}
		})
	}
}

func TestLoadRepoRejectsUnknownFields_FR_ADM_03(t *testing.T) {
	dir := t.TempDir()
	for _, p := range []string{BaselineDir, CurrentDir, ADRDir} {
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
	write(filepath.Join(ADRDir, "0007-something.md"), "# ADR-0007\n")
	write(AcceptedFile, "accepted:\n  - document: admin\n    rule: x\n")
	if _, err := LoadRepo(dir); err == nil {
		t.Fatal("unknown field in the accepted list was not rejected")
	}
	write(AcceptedFile, "accepted: []\n")
	in, err := LoadRepo(dir)
	if err != nil || !in.ADRs["ADR-0007"] || len(in.ADRs) != 1 {
		t.Fatalf("LoadRepo: %v, ADRs %v", err, in.ADRs)
	}
	if err := os.Remove(filepath.Join(dir, CurrentDir, "admin.yaml")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRepo(dir); err == nil || !strings.Contains(err.Error(), "must not be removed") {
		t.Fatalf("removed document: err %v", err)
	}
}

// TestBufIgnoreOnlyEntries_FR_ADM_03: an approved Protobuf break is an
// ignore_only entry that names its issue and the baseline it belongs to.
func TestBufIgnoreOnlyEntries_FR_ADM_03(t *testing.T) {
	head := "version: v2\nmodules:\n  - path: proto\nbreaking:\n  use: [FILE]\n"
	cases := []struct {
		name, cfg, want string
	}{
		{"none", head, ""},
		{"documented", head + "  ignore_only:\n    # contract-change #123, baseline v0.1.0\n    FIELD_SAME_TYPE:\n      - proto/zeroray/edge/v1/edge.proto\n", ""},
		{"no issue", head + "  ignore_only:\n    # baseline v0.1.0\n    FIELD_SAME_TYPE:\n      - proto/zeroray/edge/v1/edge.proto\n", "contract-change issue"},
		{"no baseline", head + "  ignore_only:\n    FIELD_SAME_TYPE: # #123\n      - proto/zeroray/edge/v1/edge.proto\n", "needs a comment naming the baseline"},
		{"old baseline", head + "  ignore_only:\n    # #123, baseline v0.0.9\n    FIELD_SAME_TYPE:\n      - proto/zeroray/edge/v1/edge.proto\n", "remove it"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := strings.Join(BufIgnoreProblems([]byte(c.cfg), "v0.1.0"), "\n")
			if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
				t.Fatalf("got %q, want %q", got, c.want)
			}
		})
	}
}
