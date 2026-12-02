package contracts

import (
	"context"
	"testing"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
)

// TestPrincipalContext covers the IF-1 principal hand-over between WS1's
// middleware and the handlers (FR-ADM-02, issue #51).
func TestPrincipalContext(t *testing.T) {
	if _, ok := PrincipalFromContext(context.Background()); ok {
		t.Fatal("empty context reported a principal")
	}
	p := Principal{ID: "u1", Name: "a@example.test", Roles: []adminapi.PrincipalRoles{adminapi.PrincipalRolesAuditor}}
	got, ok := PrincipalFromContext(WithPrincipal(context.Background(), p))
	if !ok || got.ID != "u1" || !got.HasRole(adminapi.PrincipalRolesAuditor) || got.HasRole(adminapi.PrincipalRolesSystemAdministrator) {
		t.Fatalf("got %+v, %v", got, ok)
	}
}

// TestRequestSourceContext covers the request source used for the source of
// IF-8 audit entries (FR-AUD-01, FR-AUD-02) and the per-IP bearer failure
// limit (issue #31).
func TestRequestSourceContext(t *testing.T) {
	if _, ok := RequestSourceFromContext(context.Background()); ok {
		t.Fatal("empty context reported a source")
	}
	src := RequestSource{ClientIP: "192.0.2.10", UserAgent: "ua", RequestID: "r1"}
	got, ok := RequestSourceFromContext(WithRequestSource(context.Background(), src))
	if !ok || got != src {
		t.Fatalf("got %+v, %v", got, ok)
	}
}
