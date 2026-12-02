package pki

import (
	"context"
	"testing"

	"github.com/zerorayhq/zeroray/internal/contracts"
)

// TestPrincipalName covers issue #37 gap 7: created_by comes from the Admin
// API principal that WS1's RBAC middleware stores (contracts.Principal).
func TestPrincipalName(t *testing.T) {
	if got := principalName(context.Background()); got != "unknown" {
		t.Fatalf("no principal: %q", got)
	}
	ctx := contracts.WithPrincipal(context.Background(), contracts.Principal{ID: "u1", Name: "admin@example.com"})
	if got := principalName(ctx); got != "admin@example.com" {
		t.Fatalf("principal: %q", got)
	}
}
