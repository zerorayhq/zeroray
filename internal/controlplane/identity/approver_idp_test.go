package identity

import (
	"errors"
	"testing"
)

// TestDeleteApproverIdentityProvider covers FR-ADM-05 (ADR-0069 decision 5,
// amendment #147): deleting the identity provider that
// Settings.policy.access_approver_idp_id names fails with 409 in_use and
// succeeds after the setting is cleared or changed; disabling it succeeds
// and leaves the setting unchanged.
func TestDeleteApproverIdentityProvider(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.BreakGlassToken = testBreakGlass })
	srv := adminServer(t, h)
	c := &apiClient{t: t, srv: srv, token: testBreakGlass}

	create := func(name, issuer, domain string) map[string]any {
		t.Helper()
		code, idp, _ := c.do("POST", "/identity-providers", map[string]any{
			"display_name": name, "type": "keycloak", "issuer": issuer, "client_id": "zeroray-portal",
			"client_secret": "portal-secret-value", "email_domains": []string{domain},
			"admin_client": map[string]any{"client_id": "zeroray-admin", "client_secret": "admin-secret-value"},
		})
		if code != 201 {
			t.Fatalf("create %s = %d %v", name, code, idp)
		}
		return idp
	}
	del := func(idp map[string]any) (int, map[string]any) {
		t.Helper()
		_, cur, _ := c.do("GET", "/identity-providers/"+idp["id"].(string), nil)
		code, p, _ := c.do("DELETE", "/identity-providers/"+idp["id"].(string), nil, "If-Match", cur["etag"].(string))
		return code, p
	}
	first := create("Staff", "https://sso.example.net/realms/staff", "staff.example.org")
	second := create("Partners", "https://sso.example.net/realms/partners", "partners.example.org")
	third := create("Contractors", "https://sso.example.net/realms/contractors", "contractors.example.org")

	// The setting names the first provider: delete is refused with in_use.
	h.settings.mu.Lock()
	h.settings.approverIdP = first["id"].(string)
	h.settings.mu.Unlock()
	code, p := del(first)
	if code != 409 || p["code"] != "in_use" {
		t.Fatalf("delete of the approver provider = %d %v, want 409 in_use", code, p)
	}
	if code, _, _ := c.do("GET", "/identity-providers/"+first["id"].(string), nil); code != 200 {
		t.Fatalf("approver provider gone after refused delete: %d", code)
	}

	// Disabling the approver provider stays allowed and keeps the setting.
	_, cur, _ := c.do("GET", "/identity-providers/"+first["id"].(string), nil)
	code, upd, _ := c.do("PATCH", "/identity-providers/"+first["id"].(string), map[string]any{"enabled": false}, "If-Match", cur["etag"].(string))
	if code != 200 || upd["enabled"] != false {
		t.Fatalf("disable of the approver provider = %d %v", code, upd)
	}
	if st, _ := h.settings.GetSettings(t.Context()); st.Policy.AccessApproverIdpId == nil || st.Policy.AccessApproverIdpId.String() != first["id"] {
		t.Fatalf("setting changed by disable: %v", st.Policy.AccessApproverIdpId)
	}
	// Still refused while disabled.
	if code, p := del(first); code != 409 || p["code"] != "in_use" {
		t.Fatalf("delete of the disabled approver provider = %d %v, want 409 in_use", code, p)
	}

	// Another provider is deletable while the setting names the first.
	if code, p := del(third); code != 204 {
		t.Fatalf("delete of a provider the setting does not name = %d %v", code, p)
	}

	// Changing the setting to another provider frees the first.
	h.settings.mu.Lock()
	h.settings.approverIdP = second["id"].(string)
	h.settings.mu.Unlock()
	if code, p := del(first); code != 204 {
		t.Fatalf("delete after the setting changed = %d %v", code, p)
	}
	if code, p := del(second); code != 409 || p["code"] != "in_use" {
		t.Fatalf("delete of the new approver provider = %d %v, want 409 in_use", code, p)
	}

	// Clearing the setting frees the second.
	h.settings.mu.Lock()
	h.settings.approverIdP = ""
	h.settings.mu.Unlock()
	if code, p := del(second); code != 204 {
		t.Fatalf("delete after the setting was cleared = %d %v", code, p)
	}
}

// TestDeleteIdentityProviderUnreadableSetting covers FR-ADM-05 (ADR-0069
// decision 5, amendment #147): when the approver identity provider setting
// cannot be read, the delete is refused (fail closed) and the provider
// stays; once the setting is readable again and names another provider,
// the delete succeeds.
func TestDeleteIdentityProviderUnreadableSetting(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.BreakGlassToken = testBreakGlass })
	srv := adminServer(t, h)
	c := &apiClient{t: t, srv: srv, token: testBreakGlass}
	code, idp, _ := c.do("POST", "/identity-providers", map[string]any{
		"display_name": "Staff", "type": "keycloak", "issuer": "https://sso.example.net/realms/staff", "client_id": "zeroray-portal",
		"client_secret": "portal-secret-value", "email_domains": []string{"staff.example.org"},
	})
	if code != 201 {
		t.Fatalf("create = %d %v", code, idp)
	}
	id := idp["id"].(string)

	h.settings.mu.Lock()
	h.settings.err = errors.New("settings store down")
	h.settings.mu.Unlock()
	if code, p, _ := c.do("DELETE", "/identity-providers/"+id, nil, "If-Match", idp["etag"].(string)); code < 500 {
		t.Fatalf("delete with an unreadable setting = %d %v, want a server error", code, p)
	}
	if code, _, _ := c.do("GET", "/identity-providers/"+id, nil); code != 200 {
		t.Fatalf("provider gone after a refused delete: %d", code)
	}

	h.settings.mu.Lock()
	h.settings.err = nil
	h.settings.mu.Unlock()
	if code, p, _ := c.do("DELETE", "/identity-providers/"+id, nil, "If-Match", idp["etag"].(string)); code != 204 {
		t.Fatalf("delete with a readable setting = %d %v", code, p)
	}
}
