package harness

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"

	"github.com/google/uuid"
)

func liveEnv(extra map[string]string) func(string) string {
	env := map[string]string{
		"ZERORAY_E2E_TARGET": "live", "ZERORAY_E2E_ADMIN_URL": "https://admin.x.test/api/admin/v1",
		"ZERORAY_E2E_ADMIN_TOKEN": "sysadmin", "ZERORAY_E2E_PORTAL_URL": "https://portal.x.test",
		"ZERORAY_E2E_ALLOWED_PASSWORD": "a", "ZERORAY_E2E_DENIED_PASSWORD": "d",
		"ZERORAY_E2E_TOTP_FILE": "", "ZERORAY_E2E_RAY_CMD": "true", "ZERORAY_E2E_TARGET_HOST": "web",
	}
	for k, v := range extra {
		env[k] = v
	}
	return func(k string) string { return env[k] }
}

// Policy writes belong to the Policy Administrator (section 5.9, FR-POL-01):
// the optional policy token is used when set, the admin token otherwise.
func TestPolicyAdminTokenFallsBackToAdminToken(t *testing.T) {
	c, err := LoadConfig(liveEnv(map[string]string{"ZERORAY_E2E_TOTP_FILE": "/tmp/t"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.PolicyAdminToken != "sysadmin" {
		t.Errorf("without ZERORAY_E2E_POLICY_ADMIN_TOKEN: policy token %q, want the admin token", c.PolicyAdminToken)
	}
	c, err = LoadConfig(liveEnv(map[string]string{"ZERORAY_E2E_TOTP_FILE": "/tmp/t", "ZERORAY_E2E_POLICY_ADMIN_TOKEN": " policyadmin "}))
	if err != nil {
		t.Fatal(err)
	}
	if c.PolicyAdminToken != "policyadmin" || c.AdminToken != "sysadmin" {
		t.Errorf("with ZERORAY_E2E_POLICY_ADMIN_TOKEN: policy %q, admin %q", c.PolicyAdminToken, c.AdminToken)
	}
}

// CreatePolicy and AssignPolicy send the policy token; other calls keep the
// System Administrator token (FR-POL-01).
func TestPolicyCallsUseThePolicyAdminToken(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]string{}
	policyID, appID := uuid.New(), uuid.New()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.Method+" "+r.URL.Path] = r.Header.Get("Authorization")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/admin/v1/policies":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"` + policyID.String() + `"}`))
		case r.Method == http.MethodPut:
			w.Header().Set("ETag", `"2"`)
			_, _ = w.Write([]byte(`{}`))
		default:
			w.Header().Set("ETag", `"1"`)
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()

	c, err := LoadConfig(liveEnv(map[string]string{
		"ZERORAY_E2E_ADMIN_URL":          srv.URL + "/api/admin/v1",
		"ZERORAY_E2E_TOTP_FILE":          filepath.Join(t.TempDir(), "totp.env"),
		"ZERORAY_E2E_POLICY_ADMIN_TOKEN": "policyadmin",
	}))
	if err != nil {
		t.Fatal(err)
	}
	sys, err := NewLive(c)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	got, err := CreatePolicy(ctx, sys, "p", map[string]any{"type": "allow"})
	if err != nil || got != policyID {
		t.Fatalf("CreatePolicy = %v, %v", got, err)
	}
	app := &HTTPApp{ID: appID, Slug: "app"}
	if err := AssignPolicy(ctx, sys, app, policyID); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()
	appPath := "/api/admin/v1/applications/" + appID.String()
	for call, want := range map[string]string{
		"POST /api/admin/v1/policies": "Bearer policyadmin",
		"PUT " + appPath + "/policy":  "Bearer policyadmin",
		"GET " + appPath:              "Bearer sysadmin",
	} {
		if seen[call] != want {
			t.Errorf("%s sent %q, want %q", call, seen[call], want)
		}
	}
}

// The approver of the access request scenario (FR-ADM-05, ADR-0069) defaults
// to the allowed user and group; a separate approver needs a password.
func TestApproverDefaultsToTheAllowedUser(t *testing.T) {
	c, err := LoadConfig(liveEnv(map[string]string{"ZERORAY_E2E_TOTP_FILE": "/tmp/t"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Approver != c.Allowed || c.ApproverGroup != c.AllowedGroup {
		t.Errorf("default approver %q in %q, want %q in %q", c.Approver.Username, c.ApproverGroup, c.Allowed.Username, c.AllowedGroup)
	}
	c, err = LoadConfig(liveEnv(map[string]string{"ZERORAY_E2E_TOTP_FILE": "/tmp/t", "ZERORAY_E2E_APPROVER_USER": "alice", "ZERORAY_E2E_APPROVER_PASSWORD": "p", "ZERORAY_E2E_APPROVER_GROUP": "approvers"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Approver != (User{Username: "alice", Password: "p"}) || c.ApproverGroup != "approvers" {
		t.Errorf("configured approver %q in %q", c.Approver.Username, c.ApproverGroup)
	}
	if _, err := LoadConfig(liveEnv(map[string]string{"ZERORAY_E2E_TOTP_FILE": "/tmp/t", "ZERORAY_E2E_APPROVER_USER": "alice"})); err == nil {
		t.Error("an approver without password was accepted")
	}
}
