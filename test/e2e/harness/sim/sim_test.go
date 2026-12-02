package sim

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/zerorayhq/zeroray/test/e2e/harness"
)

// The scenarios only prove something if the login driver and the simulation
// fail where a real installation would. These tests pin the negative paths.

func TestLoginRejectsAWrongPassword(t *testing.T) {
	s := New(t)
	bob, _ := s.Users()
	bob.Password += "x"
	_, err := harness.LoginAs(t.Context(), s, bob)
	if err == nil || !strings.Contains(err.Error(), "rejected the user name or password") {
		t.Fatalf("login with a wrong password: %v", err)
	}
}

func TestSecondLoginUsesTheEnrolledTOTPSecret(t *testing.T) {
	s := New(t)
	bob, _ := s.Users()
	if _, err := harness.LoginAs(t.Context(), s, bob); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.TOTP().Secret("bob"); !ok {
		t.Fatal("first login did not store the TOTP secret")
	}
	if _, err := harness.LoginAs(t.Context(), s, bob); err != nil {
		t.Fatalf("second login with the stored secret: %v", err)
	}
}

func TestLoginWithoutStoredSecretFailsForEnrolledUser(t *testing.T) {
	s := New(t)
	bob, _ := s.Users()
	if _, err := harness.LoginAs(t.Context(), s, bob); err != nil {
		t.Fatal(err)
	}
	s.totp, _ = harness.OpenTOTPStore("")
	if _, err := harness.LoginAs(t.Context(), s, bob); err == nil || !strings.Contains(err.Error(), "holds no secret") {
		t.Fatalf("login without the secret: %v", err)
	}
}

func TestAdminAPIRejectsAWrongToken(t *testing.T) {
	s := New(t)
	other, err := harness.AdminClient(s.admin.URL+"/api/admin/v1", "wrong", s.admin.Client.Transport)
	if err != nil {
		t.Fatal(err)
	}
	res, err := other.ListRaysWithResponse(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode() != 401 {
		t.Fatalf("wrong token: status %d", res.StatusCode())
	}
}

// TestRequestsReachTheTargetOnlyThroughTheRay pins that nothing in the
// simulation stands in for the data path: the target is reached through
// the real edge, tunnel server and ray, and not at all once the
// ray stops.
func TestRequestsReachTheTargetOnlyThroughTheRay(t *testing.T) {
	s := New(t)
	ctx := t.Context()
	conn, err := harness.EnrollRay(ctx, s, "sim-selftest")
	if err != nil {
		t.Fatal(err)
	}
	app, err := harness.CreateHTTPApp(ctx, s, conn.GroupID, "selftest", "Self test")
	if err != nil {
		t.Fatal(err)
	}
	pol, err := harness.CreatePolicy(ctx, s, "selftest", harness.GroupRule(s.idpID, s.AllowedGroup()))
	if err != nil {
		t.Fatal(err)
	}
	if err := harness.AssignPolicy(ctx, s, app, pol); err != nil {
		t.Fatal(err)
	}
	bob, _ := s.Users()
	sess, err := harness.LoginAs(ctx, s, bob)
	if err != nil {
		t.Fatal(err)
	}
	var page *harness.Page
	err = harness.Eventually(ctx, s.Timeout(), func(ctx context.Context) (bool, error) {
		var err error
		page, err = sess.Open(ctx, app.URL)
		return err == nil && page.Status == http.StatusOK, err
	})
	if err != nil {
		t.Fatalf("application not served: %v", err)
	}
	// The identity header is added by the edge and the request carried
	// over the tunnel; the target echoes it.
	if !strings.Contains(page.Body, "X-Zeroray-User: bob") {
		t.Fatalf("target did not see the identity header: %s", page.Body)
	}
	for _, m := range []string{"/zeroray.edge.v1.EnrollmentService/Enroll", "/zeroray.edge.v1.AccessService/Authorize",
		"/zeroray.edge.v1.TunnelRegistryService/ReportTunnels"} {
		if len(s.edgeAPI.CallsTo(m)) == 0 {
			t.Errorf("the data plane never called %s", m)
		}
	}
	for _, c := range s.EdgeCalls() {
		if len(c.Invalid) > 0 {
			t.Errorf("%s: request violates the contract: %v", c.Method, c.Invalid)
		}
	}

	conn.Stop()
	err = harness.Eventually(ctx, s.Timeout(), func(ctx context.Context) (bool, error) {
		var err error
		page, err = sess.Open(ctx, app.URL)
		return err == nil && page.Status == http.StatusBadGateway, err
	})
	if err != nil || strings.Contains(page.Body, "X-Zeroray-User") {
		t.Fatalf("application still served without a ray: %v", err)
	}
}
