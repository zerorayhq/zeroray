package coverage

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// repoRoot is the repository root seen from this package.
const repoRoot = "../../../.."

var today = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

// TestRepositoryCatalogue is the guard on the real repository: the catalogue
// is valid and covers every V1 requirement, operation, admin page and portal
// route (NFR-QA-01, FR-ADM-03).
func TestRepositoryCatalogue(t *testing.T) {
	r, err := Check(repoRoot, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range r.Problems {
		t.Error(p)
	}
	if len(r.Features) < 40 {
		t.Errorf("only %d features in the catalogue", len(r.Features))
	}
}

// fixture copies the guard's inputs into a temporary repository.
func fixture(t *testing.T) string {
	t.Helper()
	dst := t.TempDir()
	for _, p := range []string{SpecPath, OperationsTS, NavTS, PortalAppTSX} {
		copyFile(t, filepath.Join(repoRoot, p), filepath.Join(dst, p))
	}
	for _, dir := range []string{catalogueDir, TourDir + "/schema", scenariosDir, profilesDir} {
		err := filepath.WalkDir(filepath.Join(repoRoot, dir), func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			rel, _ := filepath.Rel(repoRoot, p)
			copyFile(t, p, filepath.Join(dst, rel))
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return dst
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from) //nolint:gosec // test fixture
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func edit(t *testing.T, path, old, replacement string) {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // test fixture
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), old) {
		t.Fatalf("%s does not contain %q", path, old)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(b), old, replacement, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
}

func problems(t *testing.T, root string) []string {
	t.Helper()
	r, err := Check(root, today)
	if err != nil {
		t.Fatal(err)
	}
	return r.Problems
}

func wantProblem(t *testing.T, root, substr string) {
	t.Helper()
	for _, p := range problems(t, root) {
		if strings.Contains(p, substr) {
			return
		}
	}
	t.Errorf("no problem containing %q; got %q", substr, problems(t, root))
}

// A fabricated new Admin API operation fails the guard until a feature covers it
// (brief acceptance criterion; FR-ADM-03).
func TestNewOperationNeedsCoverage(t *testing.T) {
	root := fixture(t)
	edit(t, filepath.Join(root, OperationsTS),
		`  getDashboard: {`,
		"  exportDashboard: { method: \"POST\", path: \"/dashboard:export\", roles: [\"Auditor\"] },\n  getDashboard: {")
	wantProblem(t, root, "operation exportDashboard")

	edit(t, filepath.Join(root, catalogueDir, "connectivity.yaml"),
		"operations: [getDashboard, listIssues, getIssue]",
		"operations: [getDashboard, listIssues, getIssue, exportDashboard]")
	if p := problems(t, root); len(p) != 0 {
		t.Errorf("covered operation still fails: %q", p)
	}
}

func TestNewPageAndRouteNeedCoverage(t *testing.T) {
	root := fixture(t)
	edit(t, filepath.Join(root, NavTS),
		`{ href: "/issues", label: "nav.issues", op: "listIssues" },`,
		`{ href: "/issues", label: "nav.issues", op: "listIssues" }, { href: "/reports", label: "nav.issues", op: "listIssues" },`)
	edit(t, filepath.Join(root, PortalAppTSX), `if (path === "/logged-out")`, `if (path === "/help") return null; if (path === "/logged-out")`)
	wantProblem(t, root, "admin page /reports")
	wantProblem(t, root, "portal route /help")
}

func TestGeneratedFeaturesDoNotCount(t *testing.T) {
	root := fixture(t)
	edit(t, filepath.Join(root, catalogueDir, "connectivity.yaml"),
		"operations: [getDashboard, listIssues, getIssue]",
		"operations: [listIssues, getIssue]")
	edit(t, filepath.Join(root, catalogueDir, "admin-roles.yaml"),
		"    generated: true\n    roles: [system-admin, policy-admin, auditor, access-approver]\n    matrix: { role: [system-admin, policy-admin, auditor, access-approver] }\n    covers: {}\n    given: The role table",
		"    generated: true\n    roles: [system-admin, policy-admin, auditor, access-approver]\n    matrix: { role: [system-admin, policy-admin, auditor, access-approver] }\n    covers: { operations: [getDashboard] }\n    given: The role table")
	wantProblem(t, root, "operation getDashboard")
}

func TestRequirementNeedsFeatureOrExclusion(t *testing.T) {
	root := fixture(t)
	edit(t, filepath.Join(root, catalogueDir, "excluded.yaml"), "  - id: FR-MON-03\n", "  - id: FR-MON-99\n")
	wantProblem(t, root, "requirement FR-MON-03")
	wantProblem(t, root, "FR-MON-99 is not a requirement")
}

func TestInvalidEntriesFail(t *testing.T) {
	root := fixture(t)
	edit(t, filepath.Join(root, catalogueDir, "audit.yaml"), "    level: smoke\n    roles: [auditor]\n    covers:\n      operations: [verifyAuditChain]", "    level: sometimes\n    roles: [auditor]\n    covers:\n      operations: [verifyAuditChain]")
	wantProblem(t, root, "audit.yaml: does not match schema")
}

func TestActiveFeatureNeedsSpecAndSpecNeedsEntry(t *testing.T) {
	root := fixture(t)
	if err := os.Remove(filepath.Join(root, scenariosDir, "audit/chain-verifies.spec.ts")); err != nil {
		t.Fatal(err)
	}
	copyFile(t, filepath.Join(repoRoot, scenariosDir, "audit/immutable.spec.ts"), filepath.Join(root, scenariosDir, "audit/orphan.spec.ts"))
	edit(t, filepath.Join(root, scenariosDir, "audit/orphan.spec.ts"), "feature('audit.immutable'", "feature('audit.orphan'")
	wantProblem(t, root, "audit.chain-verifies is active but its spec")
	wantProblem(t, root, "feature audit.orphan has no catalogue entry")
}

func TestExpiredQuarantineFails(t *testing.T) {
	root := fixture(t)
	edit(t, filepath.Join(root, catalogueDir, "audit.yaml"),
		"    status: active\n    level: smoke\n    roles: [auditor]\n    covers:\n      operations: [verifyAuditChain]",
		"    status: quarantined\n    issue: 999\n    until: 2026-11-01\n    note: Flaky on loaded runners, see the issue.\n    level: smoke\n    roles: [auditor]\n    covers:\n      operations: [verifyAuditChain]")
	wantProblem(t, root, "the quarantine of audit.chain-verifies ended on 2026-11-01")
}

func TestUnknownRequirementFails(t *testing.T) {
	root := fixture(t)
	edit(t, filepath.Join(root, catalogueDir, "audit.yaml"), "requirements: [FR-AUD-03]\n    status: active\n    level: smoke", "requirements: [FR-AUD-77]\n    status: active\n    level: smoke")
	wantProblem(t, root, "FR-AUD-77, which is not a requirement")
}

// A profile that does not match schema/profile.schema.json fails the guard.
func TestInvalidProfileFails(t *testing.T) {
	root := fixture(t)
	edit(t, filepath.Join(root, profilesDir, "example.yaml"), "kind: other", "kind: mainframe")
	wantProblem(t, root, "profiles/example.yaml: does not match schema/profile.schema.json")
}

// TestGateProfileNotRunGuard: a profile with expect_run must offer every
// capability of an active feature or excuse the feature, and may excuse
// active features only (NFR-QA-02).
func TestGateProfileNotRunGuard(t *testing.T) {
	features := []Feature{
		{ID: "a.runs", Status: "active", Needs: []string{"echo-target"}},
		{ID: "a.lacks", Status: "active", Needs: []string{"webauthn-user"}},
		{ID: "a.planned", Status: "planned", Needs: []string{"kit-ray"}},
	}
	p := gateProfile{Capabilities: []string{"app-routing"}, ExpectCapabilities: []string{"echo-target"}, ExpectRun: true}
	got := strings.Join(p.check("profiles/k3d.yaml", features, nil), "\n")
	if !strings.Contains(got, "a.lacks needs webauthn-user") || strings.Contains(got, "a.runs") || strings.Contains(got, "a.planned") {
		t.Fatalf("problems: %s", got)
	}
	p.AllowNotRun = map[string]string{"a.lacks": "no security key account here", "a.planned": "not active"}
	got = strings.Join(p.check("profiles/k3d.yaml", features, nil), "\n")
	if strings.Contains(got, "a.lacks needs") || !strings.Contains(got, "allow_not_run names a.planned, which is not an active feature") {
		t.Fatalf("problems with allow_not_run: %s", got)
	}
	p = gateProfile{}
	if got := p.check("profiles/example.yaml", features, nil); len(got) != 0 {
		t.Fatalf("a profile without expect_run: %v", got)
	}
}

// TestScopedProfileAndRunsElsewhere: a feature that only a scoped profile's
// installation can run (the Prometheus Operator in the nightly workflow) is
// handed over with runs_elsewhere; the scoped profile must list it in its
// scope and have expect_run, and checks only the features of its scope
// (ADR-0061, amendment of 2026-12-05; NFR-QA-02, FR-MON-04).
func TestScopedProfileAndRunsElsewhere(t *testing.T) {
	features := []Feature{
		{ID: "a.runs", Status: "active", Needs: []string{"echo-target"}},
		{ID: "a.nightly", Status: "active", Needs: []string{"prometheus-operator"}},
		{ID: "a.planned", Status: "planned"},
	}
	whole := gateProfile{ExpectCapabilities: []string{"echo-target"}, ExpectRun: true}
	scoped := gateProfile{ExpectCapabilities: []string{"prometheus-operator"}, ExpectRun: true, Scope: []string{"a.nightly"}}
	profiles := map[string]gateProfile{"k3d": whole, "k3d-monitoring": scoped}

	if got := strings.Join(whole.check("profiles/k3d.yaml", features, profiles), "\n"); !strings.Contains(got, "a.nightly needs prometheus-operator") {
		t.Fatalf("without runs_elsewhere: %s", got)
	}
	whole.RunsElsewhere = map[string]string{"a.nightly": "k3d-monitoring"}
	profiles["k3d"] = whole
	if got := whole.check("profiles/k3d.yaml", features, profiles); len(got) != 0 {
		t.Fatalf("handed over: %v", got)
	}
	// The scoped profile checks its scope only: a.runs needs echo-target,
	// which it does not offer, and that is fine.
	if got := scoped.check("profiles/k3d-monitoring.yaml", features, profiles); len(got) != 0 {
		t.Fatalf("scoped profile: %v", got)
	}

	cases := map[string]struct {
		elsewhere map[string]string
		scoped    gateProfile
		want      string
	}{
		"unknown profile":  {map[string]string{"a.nightly": "nowhere"}, scoped, "hands a.nightly to profile nowhere, which is not in"},
		"not in scope":     {map[string]string{"a.nightly": "k3d-monitoring"}, gateProfile{ExpectRun: true, Scope: []string{"a.runs"}}, "whose scope does not list it"},
		"no expect_run":    {map[string]string{"a.nightly": "k3d-monitoring"}, gateProfile{Scope: []string{"a.nightly"}}, "which has no expect_run"},
		"inactive feature": {map[string]string{"a.planned": "k3d-monitoring"}, scoped, "runs_elsewhere names a.planned, which is not an active feature"},
	}
	for name, tc := range cases {
		w := gateProfile{ExpectCapabilities: []string{"echo-target", "prometheus-operator"}, ExpectRun: true, RunsElsewhere: tc.elsewhere}
		got := strings.Join(w.check("profiles/k3d.yaml", features, map[string]gateProfile{"k3d": w, "k3d-monitoring": tc.scoped}), "\n")
		if !strings.Contains(got, tc.want) {
			t.Errorf("%s: want %q in %s", name, tc.want, got)
		}
	}
	bad := gateProfile{ExpectRun: true, Scope: []string{"a.planned"}}
	if got := strings.Join(bad.check("profiles/x.yaml", features, nil), "\n"); !strings.Contains(got, "scope names a.planned, which is not an active feature") {
		t.Fatalf("scope with a planned feature: %s", got)
	}
}

// Review of #209, B1: a scope on the whole-catalogue gate profile leaves
// the other active features without a gate (NFR-QA-02).
func TestScopeOnTheGateProfileLeavesFeaturesUngated(t *testing.T) {
	root := fixture(t)
	edit(t, filepath.Join(root, profilesDir, "k3d.yaml"), "expect_run: true\n", "expect_run: true\nscope: [monitoring.prometheus-operator]\n")
	wantProblem(t, root, "active feature audit.chain-verifies is gated by no profile")
}

// Review of #209, B2: a scoped profile that hands its features to itself,
// or a chain A -> B -> A, gates nothing.
func TestRunsElsewhereLoopsFail(t *testing.T) {
	root := fixture(t)
	edit(t, filepath.Join(root, profilesDir, "k3d-monitoring.yaml"), "expect_run: true\n",
		"expect_run: true\nruns_elsewhere:\n  monitoring.prometheus-operator: k3d-monitoring\n")
	wantProblem(t, root, "k3d-monitoring.yaml: a profile with a scope cannot hand features on")
	wantProblem(t, root, "hands monitoring.prometheus-operator to profile k3d-monitoring, which hands it on again")
	wantProblem(t, root, "active feature monitoring.prometheus-operator is gated by no profile")

	root = fixture(t)
	edit(t, filepath.Join(root, profilesDir, "k3d-monitoring.yaml"), "expect_run: true\n",
		"expect_run: true\nruns_elsewhere:\n  monitoring.prometheus-operator: k3d\n")
	wantProblem(t, root, "profiles/k3d.yaml: runs_elsewhere hands monitoring.prometheus-operator to profile k3d-monitoring, which hands it on again (to k3d)")
	wantProblem(t, root, "active feature monitoring.prometheus-operator is gated by no profile")
}

// TestProfileExtends: a profile with extends starts from the base profile
// and replaces the top-level fields it sets (profiles/k3d-browsers.yaml,
// FR-ACC-01, issue #268); the gate checks see the merged profile, and a
// missing or extending base fails the guard.
func TestProfileExtends(t *testing.T) {
	root := fixture(t)
	// The merged profile hands the monitoring features on like its base and
	// excuses the feature its own capabilities lack: no problem.
	r, err := Check(root, today)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range r.Problems {
		if strings.Contains(p, "k3d-browsers") {
			t.Errorf("unexpected problem: %s", p)
		}
	}
	// Without the excuse, the capability its own list drops is missing.
	root = fixture(t)
	edit(t, filepath.Join(root, profilesDir, "k3d-browsers.yaml"), "allow_not_run:\n  access-requests.expiry:", "allow_not_run:\n  access-requests.request-and-approve:")
	wantProblem(t, root, "profiles/k3d-browsers.yaml: active feature access-requests.expiry needs long-running")

	root = fixture(t)
	edit(t, filepath.Join(root, profilesDir, "k3d-browsers.yaml"), "extends: k3d\n", "extends: nowhere\n")
	wantProblem(t, root, "profiles/k3d-browsers.yaml: extends nowhere, which is not in")

	root = fixture(t)
	edit(t, filepath.Join(root, profilesDir, "k3d.yaml"), "name: k3d\n", "name: k3d\nextends: example\n")
	wantProblem(t, root, "profiles/k3d-browsers.yaml: extends k3d, which extends another profile")
}
