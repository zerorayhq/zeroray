package policy

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/google/uuid"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
)

// TestPolicyDescriptionNullClears_FR_ADM_06 covers issue #190 (RFC 7396,
// ADR-0075): an absent description is kept and null clears it.
func TestPolicyDescriptionNullClears_FR_ADM_06(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	id := uuid.MustParse(h.createPolicy(t, "Described", KindPolicy, groupRule("grp-ops")))
	hd := h.svc.AdminHandlers()
	update := func(body string) adminapi.Policy {
		t.Helper()
		cur, err := hd.GetPolicy(ctx, adminapi.GetPolicyRequestObject{Id: id})
		if err != nil {
			t.Fatal(err)
		}
		var b adminapi.PolicyUpdate
		if err := json.Unmarshal([]byte(body), &b); err != nil {
			t.Fatal(err)
		}
		r, err := hd.UpdatePolicy(ctx, adminapi.UpdatePolicyRequestObject{Id: id,
			Params: adminapi.UpdatePolicyParams{IfMatch: *cur.(adminapi.GetPolicy200JSONResponse).Body.Etag}, Body: &b})
		if err != nil {
			t.Fatal(err)
		}
		ok, isOK := r.(adminapi.UpdatePolicy200JSONResponse)
		if !isOK {
			t.Fatalf("%s: %s", body, problemDetail(r))
		}
		return ok.Body
	}
	if got := update(`{"description":"Ops staff only"}`); got.Description == nil || *got.Description != "Ops staff only" {
		t.Fatalf("set: %v", got.Description)
	}
	if got := update(`{"name":"Described 2"}`); got.Description == nil || *got.Description != "Ops staff only" {
		t.Fatalf("absent description must be kept: %v", got.Description)
	}
	if got := update(`{"description":null}`); got.Description != nil {
		t.Fatalf("null description: %q", *got.Description)
	}
}
