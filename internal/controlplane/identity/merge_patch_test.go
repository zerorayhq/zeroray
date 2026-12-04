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
	// entra: null is rejected with 422 by the Admin API request validator
	// (the contract says it cannot be cleared); this harness has no
	// validator, see internal/contracts/oas TestMergePatchNullValidation.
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

// TestAdminClientNullEndsAdminSessions_FR_ADM_06_FR_IDN_06: removing the
// admin client with null ends the admin sessions established through it
// at once, with their grants revoked and an audited termination, and the
// update is audited with the admin client before and none after
// (FR-AUD-02). A session whose provider lost its admin client otherwise
// (for example a restored backup) ends at its next refresh instead of
// being postponed as a transient failure.
func TestAdminClientNullEndsAdminSessions_FR_ADM_06_FR_IDN_06(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.BreakGlassToken = testBreakGlass; c.AdminURL = testAdminURL })
	f := newFakeIdP(t, "zeroray-admin", "test-client-secret-mp", h.clock.Now)
	f.addUser(&fakeUser{sub: "sub-alice", username: "alice", groups: []string{"/zeroray-admins"}})
	h.seedIdP(idpA, f, providerKeycloak)
	h.seedAdminClient(idpA, f)
	srv := adminServer(t, h)
	bg := &apiClient{t: t, srv: srv, token: testBreakGlass}
	ctx := context.Background()
	if code, m, _ := bg.do(http.MethodPost, "/admin-role-mappings", map[string]any{"idp_id": idpA, "group_id": "/zeroray-admins", "role": RoleSystemAdministrator}); code != http.StatusCreated {
		t.Fatalf("mapping = %d %v", code, m)
	}
	login := func() map[string]string {
		t.Helper()
		code, body, hdr := adminLogin(t, srv.URL, f, idpA, "alice", "")
		token := cookieFrom(t, hdr, AdminSessionCookie)
		if code != http.StatusFound || token == "" {
			t.Fatalf("admin login = %d %v", code, body)
		}
		jar := map[string]string{AdminSessionCookie: token}
		if code, me, _ := rawCall(t, srv.URL, http.MethodGet, "/me", nil, jar); code != http.StatusOK {
			t.Fatalf("/me = %d %v", code, me)
		}
		return jar
	}
	jar := login()
	// A portal session of the same provider is not tied to the admin
	// client and stays active through every change below.
	portal := h.login(f, idpA, "alice", "")
	portalActive := func(step string) {
		t.Helper()
		var ended bool
		if err := h.db.QueryRow(ctx, `SELECT ended_at IS NOT NULL FROM sessions WHERE id = $1`, portal.Session.SessionId).Scan(&ended); err != nil || ended {
			t.Fatalf("portal session after %s: ended %v, %v; want active", step, ended, err)
		}
	}

	_, idp, _ := bg.do(http.MethodGet, "/identity-providers/"+idpA, nil)
	code, upd, _ := bg.do(http.MethodPatch, "/identity-providers/"+idpA, map[string]any{"admin_client": nil}, "If-Match", idp["etag"].(string))
	if code != http.StatusOK || upd["admin_client"] != nil {
		t.Fatalf("clear admin client = %d %v", code, upd)
	}
	if code, _, _ := rawCall(t, srv.URL, http.MethodGet, "/me", nil, jar); code != http.StatusUnauthorized {
		t.Fatalf("/me with the session of the removed admin client = %d, want 401", code)
	}
	var reason string
	if err := h.db.QueryRow(ctx, `SELECT ended_reason FROM sessions WHERE kind = 'admin'`).Scan(&reason); err != nil || reason != endTerminated {
		t.Fatalf("admin session end reason %q, %v; want %s", reason, err, endTerminated)
	}
	h.flush()
	if revs := h.revoker.list(); len(revs) == 0 {
		t.Error("the ended admin session's grants were not revoked")
	}
	if len(h.audit.find("auth", "terminate")) != 1 {
		t.Errorf("auth terminate events: %v", h.audit.all())
	}
	updates := h.audit.find("admin", "update")
	if len(updates) != 1 {
		t.Fatalf("admin update events: %v", updates)
	}
	d := updates[0]["details"].(map[string]any)
	before, _ := d["before"].(map[string]any)
	after, _ := d["after"].(map[string]any)
	if before["admin_client"] == nil || after["admin_client"] != nil {
		t.Errorf("null clear audited with before %v and after %v, want the admin client before and none after", before["admin_client"], after["admin_client"])
	}
	portalActive("removing the admin client")

	// Rotating only the secret keeps the admin sessions; changing the
	// client ID ends them like a removal.
	h.seedAdminClient(idpA, f)
	jar = login()
	_, idp, _ = bg.do(http.MethodGet, "/identity-providers/"+idpA, nil)
	if code, m, _ := bg.do(http.MethodPatch, "/identity-providers/"+idpA, map[string]any{"admin_client": map[string]any{"client_secret": "rotated-secret-mp"}}, "If-Match", idp["etag"].(string)); code != http.StatusOK {
		t.Fatalf("rotate admin client secret = %d %v", code, m)
	}
	if code, me, _ := rawCall(t, srv.URL, http.MethodGet, "/me", nil, jar); code != http.StatusOK {
		t.Fatalf("/me after rotating only the secret = %d %v, want 200", code, me)
	}
	_, idp, _ = bg.do(http.MethodGet, "/identity-providers/"+idpA, nil)
	if code, m, _ := bg.do(http.MethodPatch, "/identity-providers/"+idpA, map[string]any{"admin_client": map[string]any{"client_id": "zeroray-admin-other", "client_secret": "other-secret-mp"}}, "If-Match", idp["etag"].(string)); code != http.StatusOK {
		t.Fatalf("change admin client ID = %d %v", code, m)
	}
	if code, _, _ := rawCall(t, srv.URL, http.MethodGet, "/me", nil, jar); code != http.StatusUnauthorized {
		t.Fatalf("/me after changing the admin client ID = %d, want 401", code)
	}
	h.flush()
	if n := len(h.audit.find("auth", "terminate")); n != 2 {
		t.Errorf("auth terminate events after the client ID change = %d, want 2", n)
	}
	portalActive("changing the admin client ID")

	// The refresh path: the admin client vanishes without the Admin API.
	h.seedAdminClient(idpA, f)
	login()
	var sid string
	if err := h.db.QueryRow(ctx, `SELECT id FROM sessions WHERE kind = 'admin' AND ended_at IS NULL`).Scan(&sid); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.Exec(ctx, `UPDATE identity_providers SET admin_client_id = NULL, admin_client_secret_sealed = NULL WHERE id = $1`, idpA); err != nil {
		t.Fatal(err)
	}
	if err := h.s.RefreshSession(ctx, sid); err != nil {
		t.Fatal(err)
	}
	if err := h.db.QueryRow(ctx, `SELECT coalesce(ended_reason, '') FROM sessions WHERE id = $1`, sid).Scan(&reason); err != nil || reason != endRefreshFailed {
		t.Fatalf("refresh without admin client: end reason %q, %v; want %s (not postponed)", reason, err, endRefreshFailed)
	}
}

// TestAdminClientRemovalDoesNotDeadlockWithRefresh_FR_ADM_06_FR_IDN_06: a
// claim refresh holds its session row lock and then inserts groups that
// reference the provider, while removing the admin client locks the
// provider and then waits for that session. The update locks the provider
// FOR NO KEY UPDATE so the group insert's foreign key check does not wait
// for it, and both transactions complete.
func TestAdminClientRemovalDoesNotDeadlockWithRefresh_FR_ADM_06_FR_IDN_06(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.BreakGlassToken = testBreakGlass; c.AdminURL = testAdminURL })
	f := newFakeIdP(t, "zeroray-admin", "test-client-secret-mp", h.clock.Now)
	f.addUser(&fakeUser{sub: "sub-alice", username: "alice", groups: []string{"/zeroray-admins"}})
	h.seedIdP(idpA, f, providerKeycloak)
	h.seedAdminClient(idpA, f)
	srv := adminServer(t, h)
	bg := &apiClient{t: t, srv: srv, token: testBreakGlass}
	ctx := context.Background()
	if code, m, _ := bg.do(http.MethodPost, "/admin-role-mappings", map[string]any{"idp_id": idpA, "group_id": "/zeroray-admins", "role": RoleSystemAdministrator}); code != http.StatusCreated {
		t.Fatalf("mapping = %d %v", code, m)
	}
	if code, body, _ := adminLogin(t, srv.URL, f, idpA, "alice", ""); code != http.StatusFound {
		t.Fatalf("admin login = %d %v", code, body)
	}
	_, idp, _ := bg.do(http.MethodGet, "/identity-providers/"+idpA, nil)

	// The refresh side: lock the admin session as RefreshSession does.
	tx, err := h.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT id FROM sessions WHERE kind = 'admin' AND ended_at IS NULL FOR UPDATE`); err != nil {
		t.Fatal(err)
	}

	done := make(chan int, 1)
	go func() {
		code, _, _ := bg.do(http.MethodPatch, "/identity-providers/"+idpA, map[string]any{"admin_client": nil}, "If-Match", idp["etag"].(string))
		done <- code
	}()
	// Wait until the update holds the provider and waits for the session.
	deadline := time.Now().Add(10 * time.Second)
	for {
		var n int
		if err := h.db.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
			WHERE wait_event_type = 'Lock' AND query LIKE '%FROM sessions s JOIN%'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the update never waited for the locked admin session")
		}
		time.Sleep(20 * time.Millisecond)
	}
	// The group sync of the refresh: its foreign key check must not wait
	// for the update's provider lock.
	if _, err := tx.Exec(ctx, `INSERT INTO groups (id, idp_id, external_id, display_name, created_at, last_seen_at)
		VALUES (gen_random_uuid(), $1, '/new-group', 'new-group', now(), now())`, idpA); err != nil {
		t.Fatalf("group insert while the provider update waits: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-done:
		if code != http.StatusOK {
			t.Fatalf("clear admin client = %d, want 200", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the provider update did not complete")
	}
}
