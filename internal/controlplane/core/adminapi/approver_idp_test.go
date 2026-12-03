package adminapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/uuid"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
)

// Identity providers of the approver identity provider tests.
const (
	approverIdP = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a01"
	disabledIdP = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a02"
	unknownIdP  = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a03"
)

// fakeIdentities is a contracts.IdentityReader with fixed providers.
type fakeIdentities map[string]adminapi.IdentityProvider

func (f fakeIdentities) GetIdentityProvider(_ context.Context, id string) (adminapi.IdentityProvider, error) {
	p, ok := f[id]
	if !ok {
		return adminapi.IdentityProvider{}, contracts.ErrNotFound
	}
	return p, nil
}

func (f fakeIdentities) ListIdentityProviders(context.Context, contracts.ListOptions) (contracts.Page[adminapi.IdentityProvider], error) {
	out := contracts.Page[adminapi.IdentityProvider]{}
	for _, p := range f {
		out.Items = append(out.Items, p)
	}
	return out, nil
}

func idp(id string, enabled bool) adminapi.IdentityProvider {
	u := uuid.MustParse(id)
	return adminapi.IdentityProvider{Id: &u, DisplayName: "IdP " + id[len(id)-2:], Enabled: enabled}
}

// approverSetting reads policy.access_approver_idp_id of a settings body;
// present is false when the member is missing.
func approverSetting(t *testing.T, body []byte) (value *string, present bool) {
	t.Helper()
	var got struct {
		Policy map[string]json.RawMessage `json:"policy"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("settings body: %v %s", err, body)
	}
	raw, ok := got.Policy["access_approver_idp_id"]
	if !ok {
		return nil, false
	}
	var v *string
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("access_approver_idp_id: %v %s", err, raw)
	}
	return v, true
}

// lastSettingsEvent returns the details of the newest admin.update event of
// the settings in the audit outbox.
func lastSettingsEvent(t *testing.T, h *harness) map[string]any {
	t.Helper()
	events, err := store.PendingAudit(context.Background(), h.pool, 1000)
	if err != nil {
		t.Fatal(err)
	}
	for i := len(events) - 1; i >= 0; i-- {
		var ev map[string]any
		if err := json.Unmarshal(events[i].EventJSON, &ev); err != nil {
			t.Fatal(err)
		}
		tg, _ := ev["target"].(map[string]any)
		if ev["class"] == "admin" && ev["action"] == "update" && tg["type"] == "setting" {
			if err := auditSchema(t).Validate(ev); err != nil {
				t.Fatalf("settings event violates IF-8: %v", err)
			}
			return ev["details"].(map[string]any)
		}
	}
	t.Fatal("no admin.update event of the settings")
	return nil
}

func policyMember(details map[string]any, side string) any {
	pol, _ := details[side].(map[string]any)["policy"].(map[string]any)
	return pol["access_approver_idp_id"]
}

// TestSettingsAccessApproverIdP covers the approver identity provider
// setting (FR-ADM-05, FR-AUD-02; ADR-0069 decision 5, amendment #147): it
// round-trips, null clears it, an absent field leaves it alone, an unknown
// ID fails with 422 validation_failed at /policy/access_approver_idp_id, a
// disabled provider is accepted, a stale ETag gets 412, and every change
// writes admin.update with before and after.
func TestSettingsAccessApproverIdP(t *testing.T) {
	h := newHarness(t)
	h.server.Identities = fakeIdentities{approverIdP: idp(approverIdP, true), disabledIdP: idp(disabledIdP, false)}
	patch := func(etag, body string) (reply, []byte) {
		t.Helper()
		return h.do(t, http.MethodPatch, "/settings", "application/merge-patch+json", body, "If-Match", etag)
	}

	resp, body := h.do(t, http.MethodGet, "/settings", "", "")
	if v, _ := approverSetting(t, body); v != nil {
		t.Fatalf("default access_approver_idp_id = %v, want null", *v)
	}
	etag := resp.Header.Get("ETag")

	// Unknown ID: 422 validation_failed at the field, nothing stored.
	resp, body = patch(etag, `{"policy":{"access_approver_idp_id":"`+unknownIdP+`"}}`)
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("unknown ID: %d %s", resp.StatusCode, body)
	}
	var prob struct {
		Code   string `json:"code"`
		Errors []struct {
			Pointer string `json:"pointer"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(body, &prob); err != nil || prob.Code != "validation_failed" || len(prob.Errors) != 1 || prob.Errors[0].Pointer != "/policy/access_approver_idp_id" {
		t.Fatalf("unknown ID problem: %s", body)
	}

	// Set: round-trips through the API and the settings reader.
	resp, body = patch(etag, `{"policy":{"access_approver_idp_id":"`+approverIdP+`"}}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("set: %d %s", resp.StatusCode, body)
	}
	if v, _ := approverSetting(t, body); v == nil || *v != approverIdP {
		t.Fatalf("after set: %s", body)
	}
	d := lastSettingsEvent(t, h)
	if policyMember(d, "before") != nil || policyMember(d, "after") != approverIdP {
		t.Errorf("set event before/after = %v / %v", policyMember(d, "before"), policyMember(d, "after"))
	}
	if v, err := h.server.GetSettingsValue(context.Background()); err != nil || v.Policy.AccessApproverIdpId == nil || v.Policy.AccessApproverIdpId.String() != approverIdP {
		t.Fatalf("settings reader after set: %v %v", v.Policy.AccessApproverIdpId, err)
	}
	staleETag, etag := etag, resp.Header.Get("ETag")

	// A stale ETag gets 412 and changes nothing.
	if resp, body := patch(staleETag, `{"policy":{"access_approver_idp_id":null}}`); resp.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("stale ETag: %d %s", resp.StatusCode, body)
	}

	// An absent field leaves the setting alone.
	resp, body = patch(etag, `{"policy":{"access_request_pending_timeout_seconds":7200}}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("other field: %d %s", resp.StatusCode, body)
	}
	if v, _ := approverSetting(t, body); v == nil || *v != approverIdP {
		t.Fatalf("absent field changed the setting: %s", body)
	}
	// The before of the event holds the old values, not the merged ones.
	d = lastSettingsEvent(t, h)
	timeout := func(side string) any {
		return d[side].(map[string]any)["policy"].(map[string]any)["access_request_pending_timeout_seconds"]
	}
	if timeout("before") != float64(86400) || timeout("after") != float64(7200) || policyMember(d, "before") != approverIdP {
		t.Errorf("other field event before/after = %v / %v", timeout("before"), timeout("after"))
	}
	etag = resp.Header.Get("ETag")

	// A disabled provider is accepted (decisions then fail closed).
	resp, body = patch(etag, `{"policy":{"access_approver_idp_id":"`+disabledIdP+`"}}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("disabled provider: %d %s", resp.StatusCode, body)
	}
	if v, _ := approverSetting(t, body); v == nil || *v != disabledIdP {
		t.Fatalf("after disabled provider: %s", body)
	}
	d = lastSettingsEvent(t, h)
	if policyMember(d, "before") != approverIdP || policyMember(d, "after") != disabledIdP {
		t.Errorf("change event before/after = %v / %v", policyMember(d, "before"), policyMember(d, "after"))
	}
	etag = resp.Header.Get("ETag")

	// Null clears it.
	resp, body = patch(etag, `{"policy":{"access_approver_idp_id":null}}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("clear: %d %s", resp.StatusCode, body)
	}
	if v, _ := approverSetting(t, body); v != nil {
		t.Fatalf("after clear: %s", body)
	}
	d = lastSettingsEvent(t, h)
	if policyMember(d, "before") != disabledIdP || policyMember(d, "after") != nil {
		t.Errorf("clear event before/after = %v / %v", policyMember(d, "before"), policyMember(d, "after"))
	}
	if v, err := h.server.GetSettingsValue(context.Background()); err != nil || v.Policy.AccessApproverIdpId != nil {
		t.Fatalf("settings reader after clear: %v %v", v.Policy.AccessApproverIdpId, err)
	}
}
