package identity

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

// The tests in this file cover issue #190 for the WS2 areas (FR-ADM-06,
// RFC 7396, ADR-0075): null clears an optional member of an identity
// provider or an admin role mapping, and a write response carries the
// timestamps a following read returns (microseconds, the stored
// precision).

// sameAsRead fails unless GET path returns exactly written.
func sameAsRead(t *testing.T, c *apiClient, path string, written map[string]any, ignore ...string) {
	t.Helper()
	code, read, _ := c.do(http.MethodGet, path, nil)
	if code != http.StatusOK {
		t.Fatalf("GET %s = %d %v", path, code, read)
	}
	w, r := map[string]any{}, map[string]any{}
	for k, v := range written {
		w[k] = v
	}
	for k, v := range read {
		r[k] = v
	}
	for _, k := range ignore {
		delete(w, k)
		delete(r, k)
	}
	wb, _ := json.Marshal(w)
	rb, _ := json.Marshal(r)
	if string(wb) != string(rb) {
		t.Fatalf("write response differs from the read of %s:\nwrite: %s\nread:  %s", path, wb, rb)
	}
}

// TestIdentityProviderMergePatchNullClears_FR_ADM_06 clears email_domains,
// person_id_claim and admin_client with null; entra cannot be cleared.
func TestIdentityProviderMergePatchNullClears_FR_ADM_06(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.BreakGlassToken = testBreakGlass })
	c := &apiClient{t: t, srv: adminServer(t, h), token: testBreakGlass}
	f := newFakeIdP(t, "zeroray-portal", "first-secret-value", h.clock.Now)
	// A clock with sub-microsecond digits, as in production.
	h.clock.Add(1234567891 * time.Nanosecond)

	code, idp, _ := c.do(http.MethodPost, "/identity-providers", map[string]any{
		"display_name": "Staff", "type": "keycloak", "issuer": f.issuer(), "client_id": "zeroray-portal",
		"client_secret": "first-secret-value", "email_domains": []string{"staff.example.org"}, "person_id_claim": "keycloak_id",
		"admin_client": map[string]any{"client_id": "zeroray-admin", "client_secret": "admin-secret-value"},
	})
	if code != http.StatusCreated {
		t.Fatalf("create = %d %v", code, idp)
	}
	id := idp["id"].(string)
	path := "/identity-providers/" + id
	sameAsRead(t, c, path, idp)

	h.clock.Add(time.Second + 987654321*time.Nanosecond)
	code, upd, _ := c.do(http.MethodPatch, path, map[string]any{"display_name": "Staff login"}, "If-Match", idp["etag"].(string))
	if code != http.StatusOK || upd["person_id_claim"] != "keycloak_id" || upd["admin_client"] == nil {
		t.Fatalf("absent members must be kept: %d %v", code, upd)
	}
	sameAsRead(t, c, path, upd)

	code, upd, _ = c.do(http.MethodPatch, path, map[string]any{"email_domains": nil, "person_id_claim": nil, "admin_client": nil},
		"If-Match", upd["etag"].(string))
	if code != http.StatusOK {
		t.Fatalf("clear = %d %v", code, upd)
	}
	if d, _ := upd["email_domains"].([]any); len(d) != 0 {
		t.Errorf("email_domains = %v, want empty", upd["email_domains"])
	}
	if upd["person_id_claim"] != defaultPersonIDClaim {
		t.Errorf("person_id_claim = %v, want the default %s", upd["person_id_claim"], defaultPersonIDClaim)
	}
	if upd["admin_client"] != nil {
		t.Errorf("admin_client = %v, want it removed", upd["admin_client"])
	}
	sameAsRead(t, c, path, upd)
	var adminID, adminSecret []byte
	var claim *string
	if err := h.db.QueryRow(context.Background(), `SELECT admin_client_id::bytea, admin_client_secret_sealed, person_id_claim
		FROM identity_providers WHERE id = $1`, id).Scan(&adminID, &adminSecret, &claim); err != nil {
		t.Fatal(err)
	}
	if adminID != nil || adminSecret != nil || claim != nil {
		t.Errorf("stored admin client %q, sealed secret %d bytes, claim %v; want all NULL", adminID, len(adminSecret), claim)
	}
	// A new admin client needs its secret again.
	if code, p, _ := c.do(http.MethodPatch, path, map[string]any{"admin_client": map[string]any{"client_id": "zeroray-admin"}},
		"If-Match", upd["etag"].(string)); code != http.StatusUnprocessableEntity {
		t.Errorf("admin client without secret after clearing: %d %v", code, p)
	}
	// entra is required for an entra provider and absent otherwise; for a
	// keycloak provider null leaves it absent.
	code, upd, _ = c.do(http.MethodPatch, path, map[string]any{"entra": nil}, "If-Match", upd["etag"].(string))
	if code != http.StatusOK || upd["entra"] != nil {
		t.Errorf("entra null on keycloak = %d %v", code, upd)
	}
}

// TestAdminRoleMappingDisplayNameNullClears_FR_ADM_06: null clears the
// group display name, which is filled again from the known group, and the
// write responses of create and update equal the reads.
func TestAdminRoleMappingDisplayNameNullClears_FR_ADM_06(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.BreakGlassToken = testBreakGlass })
	c := &apiClient{t: t, srv: adminServer(t, h), token: testBreakGlass}
	f := newFakeIdP(t, "zeroray-portal", "first-secret-value", h.clock.Now)
	h.clock.Add(1234567891 * time.Nanosecond)
	code, idp, _ := c.do(http.MethodPost, "/identity-providers", map[string]any{
		"display_name": "Staff", "type": "keycloak", "issuer": f.issuer(), "client_id": "zeroray-portal",
		"client_secret": "first-secret-value",
		"admin_client":  map[string]any{"client_id": "zeroray-admin", "client_secret": "admin-secret-value"},
	})
	if code != http.StatusCreated {
		t.Fatalf("create provider = %d %v", code, idp)
	}
	code, m, _ := c.do(http.MethodPost, "/admin-role-mappings", map[string]any{
		"idp_id": idp["id"], "group_id": "ops-admins", "group_display_name": "Ops admins", "role": "Auditor",
	})
	if code != http.StatusCreated {
		t.Fatalf("create mapping = %d %v", code, m)
	}
	path := "/admin-role-mappings/" + m["id"].(string)
	sameAsRead(t, c, path, m)

	h.clock.Add(time.Second + 987654321*time.Nanosecond)
	code, upd, _ := c.do(http.MethodPatch, path, map[string]any{"group_display_name": nil}, "If-Match", m["etag"].(string))
	if code != http.StatusOK {
		t.Fatalf("clear = %d %v", code, upd)
	}
	if n, _ := upd["group_display_name"].(string); n != "" {
		t.Errorf("group_display_name = %q, want it cleared (the group is unknown)", n)
	}
	sameAsRead(t, c, path, upd)
}

// TestAPITokenWriteMatchesRead_FR_ADM_06: the created token carries the
// timestamps a read returns, also for an expiry with nanoseconds.
func TestAPITokenWriteMatchesRead_FR_ADM_06(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.BreakGlassToken = testBreakGlass })
	c := &apiClient{t: t, srv: adminServer(t, h), token: testBreakGlass}
	h.clock.Add(1234567891 * time.Nanosecond)
	expires := h.clock.Now().Add(30*24*time.Hour + 123456789*time.Nanosecond).Format(time.RFC3339Nano)
	code, issued, _ := c.do(http.MethodPost, "/api-tokens", map[string]any{"name": "tofu", "role": "Auditor", "expires_at": expires})
	if code != http.StatusCreated {
		t.Fatalf("create token = %d %v", code, issued)
	}
	delete(issued, "token")
	sameAsRead(t, c, "/api-tokens/"+issued["id"].(string), issued, "last_used_at")
}
