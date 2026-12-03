package identity

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/rbac"
	"github.com/zerorayhq/zeroray/internal/platform/migrate"
	"github.com/zerorayhq/zeroray/internal/platform/pgtest"
)

// Tests of the stable person identifier, the Access Approver role and the
// self-decision data of time-limited access requests (priority L,
// FR-ADM-05, ADR-0069 decision 5).

const testOID = "4d1f0c1a-9b7e-4c55-8f39-2a6b1d3e5f70"

// personKeyOf reads users.person_key of the record (idp_id, subject); ""
// stands for NULL.
func (h *harness) personKeyOf(idpID, subject string) (string, bool) {
	h.t.Helper()
	var key *string
	err := h.db.QueryRow(context.Background(), `SELECT person_key FROM users WHERE idp_id = $1 AND subject = $2`,
		idpID, subject).Scan(&key)
	if err != nil {
		h.t.Fatalf("read person_key of %s: %v", subject, err)
	}
	if key == nil {
		return "", false
	}
	return *key, true
}

// TestNormalizeIdentifier covers FR-ADM-05 (ADR-0069 decision 5): email
// and username compare after Unicode NFC, simple case folding and removal
// of surrounding white space.
func TestNormalizeIdentifier(t *testing.T) {
	same := [][2]string{
		{"Alice@Example.ORG", "alice@example.org"},
		{"  alice@example.org\t", "alice@example.org"},
		{" alice ", "alice"},                      // no-break space
		{"josé@example.org", "josé@example.org"}, // NFC: e + combining acute = é
		{"JOSÉ", "josé"},                         // NFC and folding together
		{"Kelvin", "kelvin"},                      // KELVIN SIGN folds to k
		{"Σισυφος", "σισυφοσ"},                    // final sigma
		{"ſam", "sam"},                            // LATIN SMALL LETTER LONG S folds to s
		{"STRAẞE", "straße"},                      // capital sharp s folds to ß (simple)
	}
	for _, c := range same {
		a, b := NormalizeIdentifier(c[0]), NormalizeIdentifier(c[1])
		if a != b {
			t.Errorf("NormalizeIdentifier(%q) = %q, NormalizeIdentifier(%q) = %q; want equal", c[0], a, c[1], b)
		}
	}
	differ := [][2]string{
		{"straße", "strasse"},    // full folding is not applied
		{"İstanbul", "istanbul"}, // no Turkic mapping of dotted I
		{"ı", "i"},               // dotless i stays
		{"alice", "alice2"},
		{"al ice", "alice"}, // inner white space is kept
	}
	for _, c := range differ {
		if a, b := NormalizeIdentifier(c[0]), NormalizeIdentifier(c[1]); a == b {
			t.Errorf("NormalizeIdentifier(%q) = NormalizeIdentifier(%q) = %q; want different", c[0], c[1], a)
		}
	}
	if got := NormalizeIdentifier(" \t "); got != "" {
		t.Errorf("white space only = %q, want empty", got)
	}
	if got := NormalizeIdentifier("Alice@Example.ORG"); got != "alice@example.org" {
		t.Errorf("representative = %q, want lower case", got)
	}
	// Every member of a folding class maps to the same rune.
	for r := rune(0); r < 0x20000; r++ {
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if simpleFold(f) != simpleFold(r) {
				t.Fatalf("simpleFold(%U) = %U but simpleFold(%U) = %U", f, simpleFold(f), r, simpleFold(r))
			}
		}
	}
}

// TestSamePerson covers FR-ADM-05 (ADR-0069 decision 5): the self-decision
// rule matches by users.id, by identity provider and person_key, and by
// identity provider and normalised email or username; empty values never
// match and different identity providers match only by users.id.
func TestSamePerson(t *testing.T) {
	const u1, u2, p1, p2 = "0193a3e5-0000-7000-8000-000000000001", "0193a3e5-0000-7000-8000-000000000002", idpA, idpB
	cases := []struct {
		name string
		a, b PersonIdentity
		want bool
	}{
		{"same users.id", PersonIdentity{UserID: u1}, PersonIdentity{UserID: u1}, true},
		{"same users.id, nothing else", PersonIdentity{UserID: u1, IdpID: p1}, PersonIdentity{UserID: u1, IdpID: p2}, true},
		{"same provider and person_key", PersonIdentity{UserID: u1, IdpID: p1, PersonKey: "t/o"}, PersonIdentity{UserID: u2, IdpID: p1, PersonKey: "t/o"}, true},
		{"same person_key at another provider", PersonIdentity{UserID: u1, IdpID: p1, PersonKey: "k"}, PersonIdentity{UserID: u2, IdpID: p2, PersonKey: "k"}, false},
		{"same provider and email", PersonIdentity{UserID: u1, IdpID: p1, Email: "a@x"}, PersonIdentity{UserID: u2, IdpID: p1, Email: "a@x"}, true},
		{"same email at another provider", PersonIdentity{UserID: u1, IdpID: p1, Email: "a@x"}, PersonIdentity{UserID: u2, IdpID: p2, Email: "a@x"}, false},
		{"same provider and username", PersonIdentity{UserID: u1, IdpID: p1, Username: "alice"}, PersonIdentity{UserID: u2, IdpID: p1, Username: "alice"}, true},
		{"empty values never match", PersonIdentity{UserID: u1, IdpID: p1}, PersonIdentity{UserID: u2, IdpID: p1}, false},
		{"different everything", PersonIdentity{UserID: u1, IdpID: p1, PersonKey: "a", Email: "a@x", Username: "a"},
			PersonIdentity{UserID: u2, IdpID: p1, PersonKey: "b", Email: "b@x", Username: "b"}, false},
		{"empty users.id never matches", PersonIdentity{}, PersonIdentity{}, false},
	}
	for _, c := range cases {
		if got := SamePerson(c.a, c.b); got != c.want {
			t.Errorf("%s: SamePerson = %v, want %v", c.name, got, c.want)
		}
		if got := SamePerson(c.b, c.a); got != c.want {
			t.Errorf("%s (swapped): SamePerson = %v, want %v", c.name, got, c.want)
		}
	}
}

// TestPersonKeyFromClaims covers FR-ADM-05 (ADR-0069 decision 5): Entra ID
// uses "<tid>/<oid>", Keycloak the configured claim or sub; a missing,
// empty, non-string or oversized value yields no key.
func TestPersonKeyFromClaims(t *testing.T) {
	raw := func(m map[string]any) map[string]json.RawMessage {
		out := map[string]json.RawMessage{}
		for k, v := range m {
			b, _ := json.Marshal(v)
			out[k] = b
		}
		return out
	}
	entra := &idpRow{Type: providerEntra}
	kc := &idpRow{Type: providerKeycloak}
	kcClaim := &idpRow{Type: providerKeycloak, PersonIDClaim: ptr("user_id")}
	cases := []struct {
		name   string
		p      *idpRow
		claims map[string]any
		want   string
	}{
		{"entra", entra, map[string]any{"sub": "pairwise", "tid": strings.ToUpper(testTenant), "oid": testOID}, testTenant + "/" + testOID},
		{"entra without oid", entra, map[string]any{"sub": "pairwise", "tid": testTenant}, ""},
		{"entra without tid", entra, map[string]any{"sub": "pairwise", "oid": testOID}, ""},
		{"keycloak default sub", kc, map[string]any{"sub": "f81d4fae-7dec-11d0-a765-00a0c91e6bf6"}, "f81d4fae-7dec-11d0-a765-00a0c91e6bf6"},
		{"keycloak claim", kcClaim, map[string]any{"sub": "pairwise", "user_id": "kc-42"}, "kc-42"},
		{"keycloak claim missing", kcClaim, map[string]any{"sub": "pairwise"}, ""},
		{"keycloak claim not a string", kcClaim, map[string]any{"sub": "pairwise", "user_id": 42}, ""},
		{"keycloak claim blank", kcClaim, map[string]any{"sub": "pairwise", "user_id": "  "}, ""},
		{"keycloak claim too long", kcClaim, map[string]any{"sub": "pairwise", "user_id": strings.Repeat("x", maxPersonKeyLen+1)}, ""},
		{"keycloak claim at the length limit", kcClaim, map[string]any{"sub": "pairwise", "user_id": strings.Repeat("x", maxPersonKeyLen)}, strings.Repeat("x", maxPersonKeyLen)},
		{"keycloak claim with U+0000", kcClaim, map[string]any{"sub": "pairwise", "user_id": "kc\u0000-42"}, ""},
		{"entra oid with U+0000", entra, map[string]any{"sub": "pairwise", "tid": testTenant, "oid": "a\u0000b"}, ""},
	}
	for _, c := range cases {
		if got := personKeyFrom(c.p, raw(c.claims)); got != c.want {
			t.Errorf("%s: person key = %q, want %q", c.name, got, c.want)
		}
	}
}

// TestPersonKeyEntraPortalAndAdminLogin covers FR-ADM-05 (ADR-0069 decision
// 5) against a fake Entra ID that issues a different sub per client: the
// portal login and the admin login of the same person (same tid and oid)
// yield two users records with the same person_key, which the user reader
// reports as the same person. An IdP group mapped to Access Approver yields
// a principal with that role only, whose ID is the users.id of the admin
// record.
func TestPersonKeyEntraPortalAndAdminLogin(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.BreakGlassToken = testBreakGlass; c.AdminURL = testAdminURL })
	f := newFakeIdP(t, "zeroray-entra", "test-client-secret-pk", h.clock.Now)
	f.tid = testTenant
	f.addUser(&fakeUser{sub: "pairwise-portal-sub", username: "dana@example.org", email: "Dana@Example.org",
		groups: []string{"approvers-group-id"}, extra: map[string]any{"oid": testOID}})
	h.seedIdP(idpA, f, providerEntra)
	h.seedAdminClient(idpA, f)
	srv := adminServer(t, h)
	bg := &apiClient{t: t, srv: srv, token: testBreakGlass}
	if code, body, _ := bg.do("POST", "/admin-role-mappings", map[string]any{
		"idp_id": idpA, "group_id": "approvers-group-id", "role": RoleAccessApprover,
	}); code != 201 {
		t.Fatalf("create Access Approver mapping = %d %v", code, body)
	}

	portal := h.login(f, idpA, "dana@example.org", "")
	// The admin client gets its own pairwise sub.
	f.setSubject("dana@example.org", "pairwise-admin-sub")
	code, body, hdr := adminLogin(t, srv.URL, f, idpA, "dana@example.org", "")
	if code != 302 {
		t.Fatalf("admin login = %d %v", code, body)
	}
	want := testTenant + "/" + testOID
	for _, sub := range []string{"pairwise-portal-sub", "pairwise-admin-sub"} {
		if got, ok := h.personKeyOf(idpA, sub); !ok || got != want {
			t.Errorf("person_key of %s = %q (set %v), want %q", sub, got, ok, want)
		}
	}

	jar := map[string]string{AdminSessionCookie: cookieFrom(t, hdr, AdminSessionCookie)}
	code, me, _ := rawCall(t, srv.URL, "GET", "/me", nil, jar)
	if code != 200 {
		t.Fatalf("/me = %d %v", code, me)
	}
	if roles, _ := me["roles"].([]any); len(roles) != 1 || roles[0] != RoleAccessApprover {
		t.Errorf("roles = %v, want only Access Approver", me["roles"])
	}
	var adminUserID string
	if err := h.db.QueryRow(context.Background(), `SELECT id FROM users WHERE idp_id = $1 AND subject = 'pairwise-admin-sub'`,
		idpA).Scan(&adminUserID); err != nil {
		t.Fatal(err)
	}
	if me["id"] != adminUserID {
		t.Errorf("principal id = %v, want users.id %s", me["id"], adminUserID)
	}
	if adminUserID == portal.Session.User.UserId {
		t.Fatal("pairwise subjects produced one users record; the test needs two")
	}

	// The role grants nothing but what section 5.9 gives an Access
	// Approver (the matrix itself is WS1's).
	m := rbac.MustLoad()
	for _, op := range m.Operations() {
		if !op.Allows([]rbac.Role{adminapi.PrincipalRolesAccessApprover}) {
			continue
		}
		if !strings.HasPrefix(op.Path, "/access-requests") && !strings.HasPrefix(op.Path, "/temporary-grants") &&
			op.Path != "/me" && op.Path != "/auth/logout" {
			t.Errorf("Access Approver may call %s %s", op.Method, op.Path)
		}
	}

	// The user reader gives WS3 the self-decision data.
	r := h.s.UserReader()
	approver, err := r.PersonIdentity(context.Background(), adminUserID)
	if err != nil {
		t.Fatal(err)
	}
	requester, err := r.PersonIdentity(context.Background(), portal.Session.User.UserId)
	if err != nil {
		t.Fatal(err)
	}
	if approver.PersonKey != want || !approver.HasPersonKey() || approver.Email != "dana@example.org" || approver.IdpID != idpA {
		t.Errorf("approver identity = %+v", approver)
	}
	if !SamePerson(approver, requester) {
		t.Errorf("portal and admin records of one person are not the same person: %+v %+v", approver, requester)
	}
	if _, err := r.PersonIdentity(context.Background(), "0193a3e5-0000-7000-8000-00000000dead"); !errors.Is(err, contracts.ErrNotFound) {
		t.Errorf("unknown user = %v, want ErrNotFound", err)
	}
	if _, err := r.PersonIdentity(context.Background(), "not-a-uuid"); !errors.Is(err, contracts.ErrNotFound) {
		t.Errorf("malformed user ID = %v, want ErrNotFound", err)
	}
	all, err := r.PersonIdentities(context.Background(), []string{adminUserID, portal.Session.User.UserId, "x"})
	if err != nil || len(all) != 2 {
		t.Errorf("PersonIdentities = %v %v", all, err)
	}
}

// TestPersonKeyKeycloakPairwise covers FR-ADM-05 (ADR-0069 decision 5): a
// Keycloak provider with person_id_claim set, created through the Admin
// API, gives the portal and admin records of one person the same
// person_key although the clients issue pairwise subjects.
func TestPersonKeyKeycloakPairwise(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.BreakGlassToken = testBreakGlass; c.AdminURL = testAdminURL })
	f := newFakeIdP(t, "zeroray-kc", "test-client-secret-kp", h.clock.Now)
	f.addUser(&fakeUser{sub: "pw-portal", username: "erik", email: "erik@example.org", groups: []string{"/approvers"},
		extra: map[string]any{"zeroray_user_id": "8a6f3c1e-kc-user"}})
	srv := adminServer(t, h)
	bg := &apiClient{t: t, srv: srv, token: testBreakGlass}
	code, idp, _ := bg.do("POST", "/identity-providers", map[string]any{
		"display_name": "Realm", "type": "keycloak", "issuer": f.issuer(), "client_id": f.clientID, "client_secret": f.clientSecret,
		"admin_client":    map[string]any{"client_id": f.clientID, "client_secret": f.clientSecret},
		"person_id_claim": "zeroray_user_id",
	})
	if code != 201 || idp["person_id_claim"] != "zeroray_user_id" {
		t.Fatalf("create = %d %v", code, idp)
	}
	id := idp["id"].(string)
	if code, body, _ := bg.do("POST", "/admin-role-mappings", map[string]any{"idp_id": id, "group_id": "/approvers", "role": RoleAccessApprover}); code != 201 {
		t.Fatalf("mapping = %d %v", code, body)
	}
	h.login(f, id, "erik", "")
	f.setSubject("erik", "pw-admin")
	if code, body, _ := adminLogin(t, srv.URL, f, id, "erik", ""); code != 302 {
		t.Fatalf("admin login = %d %v", code, body)
	}
	for _, sub := range []string{"pw-portal", "pw-admin"} {
		if got, ok := h.personKeyOf(id, sub); !ok || got != "8a6f3c1e-kc-user" {
			t.Errorf("person_key of %s = %q (set %v)", sub, got, ok)
		}
	}
}

// TestPersonKeyMissingClaimThenRefresh covers FR-ADM-05 (ADR-0069 decision
// 5): a login without the person identifier claim succeeds with person_key
// NULL (also when its value holds U+0000), a later claim refresh that
// carries the claim fills it, a refreshed
// ID token without it clears it again (fail closed), and a userinfo answer
// without it keeps the stored key.
func TestPersonKeyMissingClaimThenRefresh(t *testing.T) {
	h := newHarness(t, nil)
	f := newFakeIdP(t, "zeroray-portal", "test-client-secret-mc", h.clock.Now)
	// A claim value that PostgreSQL text cannot hold counts as missing.
	f.addUser(&fakeUser{sub: "sub-fay", username: "fay", email: "fay@example.org",
		extra: map[string]any{"zeroray_user_id": "kc\x00fay"}})
	h.seedIdP(idpA, f, providerKeycloak)
	ctx := context.Background()
	if _, err := h.db.Exec(ctx, `UPDATE identity_providers SET person_id_claim = 'zeroray_user_id' WHERE id = $1`, idpA); err != nil {
		t.Fatal(err)
	}

	res := h.login(f, idpA, "fay", "")
	if res.SessionToken == "" {
		t.Fatal("login without the claim failed")
	}
	if got, ok := h.personKeyOf(idpA, "sub-fay"); ok {
		t.Fatalf("person_key after login without the claim = %q, want NULL", got)
	}
	id, err := h.s.UserReader().PersonIdentity(ctx, res.Session.User.UserId)
	if err != nil || id.HasPersonKey() {
		t.Errorf("reader after login without the claim = %+v %v", id, err)
	}

	f.setExtra("fay", map[string]any{"zeroray_user_id": "kc-fay"})
	if err := h.s.RefreshSession(ctx, res.Session.SessionId); err != nil {
		t.Fatal(err)
	}
	if got, ok := h.personKeyOf(idpA, "sub-fay"); !ok || got != "kc-fay" {
		t.Fatalf("person_key after refresh with the claim = %q (set %v), want kc-fay", got, ok)
	}

	// A userinfo answer without the claim keeps the key.
	f.setExtra("fay", nil)
	f.mu.Lock()
	f.noIDTok = true
	f.mu.Unlock()
	if err := h.s.RefreshSession(ctx, res.Session.SessionId); err != nil {
		t.Fatal(err)
	}
	if got, ok := h.personKeyOf(idpA, "sub-fay"); !ok || got != "kc-fay" {
		t.Errorf("person_key after userinfo refresh without the claim = %q (set %v), want kc-fay kept", got, ok)
	}

	// A refreshed ID token is authoritative: without the claim, NULL.
	f.mu.Lock()
	f.noIDTok = false
	f.mu.Unlock()
	if err := h.s.RefreshSession(ctx, res.Session.SessionId); err != nil {
		t.Fatal(err)
	}
	if got, ok := h.personKeyOf(idpA, "sub-fay"); ok {
		t.Errorf("person_key after ID token refresh without the claim = %q, want NULL", got)
	}
	var ended *time.Time
	if err := h.db.QueryRow(ctx, `SELECT ended_at FROM sessions WHERE id = $1`, res.Session.SessionId).Scan(&ended); err != nil || ended != nil {
		t.Errorf("session ended by a missing person identifier: %v %v", ended, err)
	}
}

// TestPersonKeyEntraUserinfoRefresh covers FR-ADM-05 (ADR-0069 decision 5,
// amendment): for Entra ID a refresh answered by userinfo never changes
// person_key, even when the answer carries another oid.
func TestPersonKeyEntraUserinfoRefresh(t *testing.T) {
	h := newHarness(t, nil)
	f := newFakeIdP(t, "zeroray-entra", "test-client-secret-eu", h.clock.Now)
	f.tid = testTenant
	f.addUser(&fakeUser{sub: "pairwise-sub", username: "ivy@example.org", email: "ivy@example.org",
		extra: map[string]any{"oid": testOID}})
	h.seedIdP(idpA, f, providerEntra)
	ctx := context.Background()
	res := h.login(f, idpA, "ivy@example.org", "")
	want := testTenant + "/" + testOID
	if got, ok := h.personKeyOf(idpA, "pairwise-sub"); !ok || got != want {
		t.Fatalf("person_key after login = %q (set %v)", got, ok)
	}
	f.setExtra("ivy@example.org", map[string]any{"oid": "0b9c7e55-1111-4222-8333-944455556666"})
	f.mu.Lock()
	f.noIDTok = true
	f.mu.Unlock()
	if err := h.s.RefreshSession(ctx, res.Session.SessionId); err != nil {
		t.Fatal(err)
	}
	if got, ok := h.personKeyOf(idpA, "pairwise-sub"); !ok || got != want {
		t.Errorf("person_key after userinfo refresh with another oid = %q (set %v), want %q kept", got, ok, want)
	}
	f.setExtra("ivy@example.org", nil)
	if err := h.s.RefreshSession(ctx, res.Session.SessionId); err != nil {
		t.Fatal(err)
	}
	if got, ok := h.personKeyOf(idpA, "pairwise-sub"); !ok || got != want {
		t.Errorf("person_key after userinfo refresh without oid = %q (set %v), want %q kept", got, ok, want)
	}
	var ended *time.Time
	if err := h.db.QueryRow(ctx, `SELECT ended_at FROM sessions WHERE id = $1`, res.Session.SessionId).Scan(&ended); err != nil || ended != nil {
		t.Errorf("session ended by userinfo refresh: %v %v", ended, err)
	}
}

// TestPersonIDClaimAdmin covers FR-ADM-05 (ADR-0069 decision 5) for the
// Admin API: person_id_claim is stored for Keycloak (1 to 100 characters,
// default sub) and rejected for Entra ID; an Entra ID provider whose scopes
// lack profile cannot be saved (422); changing the claim clears the stored
// keys of the provider's users until their next login or refresh.
func TestPersonIDClaimAdmin(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.BreakGlassToken = testBreakGlass })
	srv := adminServer(t, h)
	c := &apiClient{t: t, srv: srv, token: testBreakGlass}
	f := newFakeIdP(t, "zeroray-portal", "test-client-secret-pc", h.clock.Now)
	f.addUser(&fakeUser{sub: "sub-gus", username: "gus"})
	ctx := context.Background()

	entra := func(extra map[string]any) map[string]any {
		b := map[string]any{"display_name": "Entra", "type": "entra", "issuer": "https://login.example.net/" + testTenant + "/v2.0",
			"client_id": "c", "client_secret": "s", "entra": map[string]any{"tenant_id": testTenant}}
		for k, v := range extra {
			b[k] = v
		}
		return b
	}
	expect422 := func(name string, code int, body map[string]any, pointer string) {
		t.Helper()
		if code != 422 {
			t.Errorf("%s = %d %v, want 422", name, code, body)
			return
		}
		if !strings.Contains(mustJSON(body), pointer) {
			t.Errorf("%s: problem does not name %s: %v", name, pointer, body)
		}
	}
	code, body, _ := c.do("POST", "/identity-providers", entra(map[string]any{"scopes": []string{"openid", "email"}}))
	expect422("entra without profile", code, body, "/scopes")
	code, body, _ = c.do("POST", "/identity-providers", entra(map[string]any{"person_id_claim": "oid"}))
	expect422("entra with person_id_claim", code, body, "/person_id_claim")
	code, ent, _ := c.do("POST", "/identity-providers", entra(nil))
	if code != 201 || ent["person_id_claim"] != nil {
		t.Fatalf("entra with default scopes = %d %v", code, ent)
	}
	code, body, _ = c.do("PATCH", "/identity-providers/"+ent["id"].(string), map[string]any{"scopes": []string{"openid"}},
		"If-Match", ent["etag"].(string))
	expect422("entra update dropping profile", code, body, "/scopes")
	code, body, _ = c.do("PATCH", "/identity-providers/"+ent["id"].(string), map[string]any{"person_id_claim": "oid"},
		"If-Match", ent["etag"].(string))
	expect422("entra update with person_id_claim", code, body, "/person_id_claim")

	kc := map[string]any{"display_name": "Realm", "type": "keycloak", "issuer": f.issuer(), "client_id": f.clientID,
		"client_secret": f.clientSecret, "person_id_claim": strings.Repeat("c", 101)}
	if code, body, _ := c.do("POST", "/identity-providers", kc); code != 422 && code != 400 {
		t.Errorf("person_id_claim of 101 characters = %d %v", code, body)
	}
	delete(kc, "person_id_claim")
	code, idp, _ := c.do("POST", "/identity-providers", kc)
	if code != 201 || idp["person_id_claim"] != defaultPersonIDClaim {
		t.Fatalf("keycloak default = %d %v", code, idp)
	}
	id := idp["id"].(string)
	var stored *string
	_ = h.db.QueryRow(ctx, `SELECT person_id_claim FROM identity_providers WHERE id = $1`, id).Scan(&stored)
	if stored != nil {
		t.Errorf("default stored as %q, want NULL", *stored)
	}

	h.login(f, id, "gus", "")
	if got, ok := h.personKeyOf(id, "sub-gus"); !ok || got != "sub-gus" {
		t.Fatalf("person_key with default claim = %q (set %v)", got, ok)
	}
	// Saving the same effective claim keeps the keys.
	code, idp, _ = c.do("PATCH", "/identity-providers/"+id, map[string]any{"person_id_claim": "sub"}, "If-Match", idp["etag"].(string))
	if code != 200 || idp["person_id_claim"] != "sub" {
		t.Fatalf("set sub = %d %v", code, idp)
	}
	if _, ok := h.personKeyOf(id, "sub-gus"); !ok {
		t.Error("an unchanged claim cleared the keys")
	}
	code, idp, _ = c.do("PATCH", "/identity-providers/"+id, map[string]any{"person_id_claim": "zeroray_user_id"}, "If-Match", idp["etag"].(string))
	if code != 200 || idp["person_id_claim"] != "zeroray_user_id" {
		t.Fatalf("set claim = %d %v", code, idp)
	}
	if got, ok := h.personKeyOf(id, "sub-gus"); ok {
		t.Errorf("person_key after claim change = %q, want NULL", got)
	}
}

// TestAccessApproverAPIToken covers FR-ADM-05 (ADR-0069 decision 5): an API
// token can carry the Access Approver role and authenticates as an
// api_token principal with that role. Refusing approval to API tokens
// (403 approval_requires_user) is WS3's, keyed on the principal type.
func TestAccessApproverAPIToken(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.BreakGlassToken = testBreakGlass })
	srv := adminServer(t, h)
	c := &apiClient{t: t, srv: srv, token: testBreakGlass}
	code, tok, _ := c.do("POST", "/api-tokens", map[string]any{"name": "ticket-system", "role": RoleAccessApprover,
		"expires_at": h.clock.Now().Add(24 * time.Hour).Format(time.RFC3339)})
	if code != 201 || tok["role"] != RoleAccessApprover {
		t.Fatalf("create Access Approver token = %d %v", code, tok)
	}
	p, err := h.s.Authenticator().AuthenticateBearer(context.Background(), tok["token"].(string), contracts.RequestSource{ClientIP: "10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if string(p.Type) != PrincipalAPIToken || !slices.Equal(p.Roles, []adminapi.PrincipalRoles{adminapi.PrincipalRolesAccessApprover}) {
		t.Errorf("principal = %+v", p)
	}
	if code, list, _ := c.do("GET", "/api-tokens?role=Access%20Approver", nil); code != 200 || len(list["items"].([]any)) != 1 {
		t.Errorf("filter by role = %d %v", code, list)
	}
}

// TestPersonKeyBackfill covers FR-ADM-05 (ADR-0069 data model): migration
// 0031 copies sub into person_key for users of Keycloak providers without
// person_id_claim and leaves NULL for Entra ID users, whose sub is
// pairwise, and NULL for a subject over the 1024-character limit; the
// length check holds afterwards and the role checks accept Access Approver afterwards.
func TestPersonKeyBackfill(t *testing.T) {
	dsn := pgtest.Start(t)
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	migs, err := migrate.Load(os.DirFS(filepath.Join("..", "..", "..", "db", "migrations")))
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(migs, func(m migrate.Migration) bool { return m.Seq == 31 })
	if i < 0 || migs[i].Workstream != "ws2" {
		t.Fatal("migration 0031 of ws2 not found")
	}
	runner := &migrate.Runner{Pool: pool}
	if _, err := runner.Up(ctx, migs[:i]); err != nil {
		t.Fatal(err)
	}
	const kc, en = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a71", "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6b02"
	if _, err := pool.Exec(ctx, `INSERT INTO identity_providers (id, display_name, type, issuer, client_id, client_secret_sealed,
		scopes, claims, entra, enabled, created_at, updated_at) VALUES
		($1, 'KC', 'keycloak', 'https://sso.example.net', 'c', '\x01', '{openid}', '{}', NULL, true, now(), now()),
		($2, 'Entra', 'entra', 'https://login.example.net', 'c', '\x01', '{openid}', '{}', '{"tenant_id":"t"}', true, now(), now())`,
		kc, en); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, idp_id, subject, created_at, last_seen_at) VALUES
		('0193a3e5-0000-7000-8000-000000000001', $1, 'kc-sub', now(), now()),
		('0193a3e5-0000-7000-8000-000000000002', $2, 'entra-pairwise-sub', now(), now()),
		('0193a3e5-0000-7000-8000-000000000003', $1, repeat('s', 1025), now(), now())`, kc, en); err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx, migs); err != nil {
		t.Fatal(err)
	}
	keys := map[string]*string{}
	rows, err := pool.Query(ctx, `SELECT subject, person_key FROM users`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var sub string
		var key *string
		if err := rows.Scan(&sub, &key); err != nil {
			t.Fatal(err)
		}
		keys[sub] = key
	}
	if k := keys["kc-sub"]; k == nil || *k != "kc-sub" {
		t.Errorf("Keycloak backfill = %v, want kc-sub", k)
	}
	if k := keys["entra-pairwise-sub"]; k != nil {
		t.Errorf("Entra ID backfill = %q, want NULL", *k)
	}
	if k := keys[strings.Repeat("s", 1025)]; k != nil {
		t.Errorf("backfill of a subject over 1024 characters = %d characters, want NULL", len(*k))
	}
	if _, err := pool.Exec(ctx, `UPDATE users SET person_key = repeat('k', 1025) WHERE subject = 'kc-sub'`); err == nil {
		t.Error("the database accepted a person_key over 1024 characters")
	}
	if _, err := pool.Exec(ctx, `UPDATE users SET person_key = repeat('k', 1024) WHERE subject = 'kc-sub'`); err != nil {
		t.Errorf("the database refused a person_key of 1024 characters: %v", err)
	}
	for _, table := range []string{"admin_role_mappings", "api_tokens"} {
		var sql string
		if table == "api_tokens" {
			sql = `INSERT INTO api_tokens (id, name, role, token_sha256, expires_at, created_at, created_by)
				VALUES ('0193a3e5-0000-7000-8000-0000000000a1', 'n', 'Access Approver', decode(repeat('ab', 32), 'hex'), now(), now(), 'test')`
		} else {
			sql = `INSERT INTO admin_role_mappings (id, idp_id, group_id, role, created_at, updated_at)
				VALUES ('0193a3e5-0000-7000-8000-0000000000a2', '` + kc + `', 'g', 'Access Approver', now(), now())`
		}
		if _, err := pool.Exec(ctx, sql); err != nil {
			t.Errorf("%s refuses Access Approver: %v", table, err)
		}
	}
	if _, err := pool.Exec(ctx, `UPDATE identity_providers SET person_id_claim = 'x' WHERE id = $1`, en); err == nil {
		t.Error("the database accepted person_id_claim on an Entra ID provider")
	}
}
