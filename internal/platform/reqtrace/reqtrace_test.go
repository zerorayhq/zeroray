package reqtrace

import (
	"reflect"
	"testing"
)

// TestIDsIn covers the ID normalization used for NFR-QA-01 traceability.
//
//reqtrace:ignore
func TestIDsIn(t *testing.T) {
	got := IDsIn("covers FR-CON-04 and NFR_SEC_01, FR-CON-04 again, TestX_FR_POL_02, not XFR-A-01, FR-CON-4 or FR-CON-041")
	want := []string{"FR-CON-04", "FR-POL-02", "NFR-SEC-01"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("IDsIn = %v, want %v", got, want)
	}
}

// TestScan checks that IDs are found in test names, doc comments and
// subtest names, and that helpers and non-test files are ignored
// (NFR-QA-01 tooling).
//
//reqtrace:ignore
func TestScan(t *testing.T) {
	r, err := Scan("testdata/sample")
	if err != nil {
		t.Fatal(err)
	}
	names := func(id string) []string {
		var out []string
		for _, tc := range r[id] {
			out = append(out, tc.Name)
		}
		return out
	}
	cases := map[string][]string{
		"FR-CON-04":  {"TestGrant_FR_CON_04"},
		"FR-POL-01":  {"TestPolicy"},
		"NFR-SEC-03": {"TestPolicy"},
		"FR-AUD-02":  {"TestChain"},
	}
	for id, want := range cases {
		if got := names(id); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %v, want %v", id, got, want)
		}
	}
	if _, ok := r["FR-IDN-01"]; ok {
		t.Errorf("FR-IDN-01 comes from a helper and must not count as covered")
	}
	if got := r.Missing([]string{"FR-CON-04", "FR-IDN-01", "FR-ACC-01"}); !reflect.DeepEqual(got, []string{"FR-ACC-01", "FR-IDN-01"}) {
		t.Errorf("Missing = %v", got)
	}
}

// TestScanTypeScript checks Vitest and Playwright tests: IDs in titles,
// comments above, bodies and enclosing describe blocks count; skipped,
// fixme and ignored tests, skipped blocks, hooks, helpers and non-test files
// do not; Scan itself stays Go only (issue #50, NFR-QA-01 tooling).
//
//reqtrace:ignore
func TestScanTypeScript(t *testing.T) {
	r, err := ScanTypeScript("testdata/sample")
	if err != nil {
		t.Fatal(err)
	}
	names := func(id string) []string {
		var out []string
		for _, tc := range r[id] {
			out = append(out, tc.Name)
		}
		return out
	}
	cases := map[string][]string{
		"FR-UI-01":   {"FR-ACC-04: lists the allowed applications", "opens an application"},
		"FR-ACC-04":  {"FR-ACC-04: lists the allowed applications"},
		"FR-ACC-02":  {"opens an application"},
		"NFR-SEC-02": {"opens an application"},
		"FR-ACC-05":  {"FR-ACC-05: outside the block"},
	}
	for id, want := range cases {
		if got := names(id); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %v, want %v", id, got, want)
		}
	}
	for _, id := range []string{"FR-REC-01", "FR-REC-02", "FR-IDN-03", "FR-AUD-03", "FR-POL-03", "FR-AUD-04", "FR-AUD-05", "FR-AUD-06"} {
		if got := names(id); len(got) != 0 {
			t.Errorf("%s must not count as covered, got %v", id, got)
		}
	}
	if got := r["FR-ACC-05"]; len(got) != 1 || got[0].Line != 31 || got[0].File != "web/sample.spec.ts" {
		t.Errorf("FR-ACC-05 position: %+v", got)
	}

	goOnly, err := Scan("testdata/sample")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := goOnly["FR-ACC-04"]; ok {
		t.Error("Scan returned a TypeScript test; the traceability report expects Go tests only")
	}
	goOnly.Merge(r)
	if len(goOnly["FR-ACC-04"]) != 1 || len(goOnly["FR-CON-04"]) != 1 {
		t.Errorf("Merge: %v", goOnly)
	}
}
