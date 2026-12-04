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
	got := strings.Join(p.check("profiles/k3d.yaml", features), "\n")
	if !strings.Contains(got, "a.lacks needs webauthn-user") || strings.Contains(got, "a.runs") || strings.Contains(got, "a.planned") {
		t.Fatalf("problems: %s", got)
	}
	p.AllowNotRun = map[string]string{"a.lacks": "no security key account here", "a.planned": "not active"}
	got = strings.Join(p.check("profiles/k3d.yaml", features), "\n")
	if strings.Contains(got, "a.lacks needs") || !strings.Contains(got, "allow_not_run names a.planned, which is not an active feature") {
		t.Fatalf("problems with allow_not_run: %s", got)
	}
	p = gateProfile{}
	if got := p.check("profiles/example.yaml", features); len(got) != 0 {
		t.Fatalf("a profile without expect_run: %v", got)
	}
}
