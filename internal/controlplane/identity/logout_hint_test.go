package identity

import (
	"context"
	"net/url"
	"testing"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// TestEntraLogoutHint covers FR-IDN-06 (#192, ADR-0062) for Microsoft Entra
// ID: without the optional login_hint claim logout sends no logout_hint,
// a refresh whose ID token carries a new login_hint replaces it, and a
// userinfo refresh keeps it. No ID token ever appears in the URL
// (section 6.2).
func TestEntraLogoutHint(t *testing.T) {
	h := newHarness(t, nil)
	f := newFakeIdP(t, "zeroray-entra", "test-client-secret-lh", h.clock.Now)
	f.tid = testTenant
	u := &fakeUser{sub: "sub-frank", username: "frank", groups: []string{"g"}}
	f.addUser(u)
	h.seedIdP(idpB, f, providerEntra)
	ctx := context.Background()
	logout := func(token string) url.Values {
		t.Helper()
		out, err := h.client.Logout(ctx, &edgev1.LogoutRequest{SessionToken: token, Context: testContext})
		if err != nil {
			t.Fatal(err)
		}
		lu, err := url.Parse(out.EndSessionUrl)
		if err != nil {
			t.Fatal(err)
		}
		q := lu.Query()
		if q.Has("id_token_hint") || q.Get("post_logout_redirect_uri") != portalURL+"/logged-out" {
			t.Errorf("end session URL = %q", out.EndSessionUrl)
		}
		h.assertNoSecrets("Logout response", out.EndSessionUrl, f.secrets())
		return q
	}
	setHint := func(v string) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if v == "" {
			u.fixture = nil
			return
		}
		u.fixture = map[string]any{"sub": u.sub, "preferred_username": u.username, "groups": u.groups,
			"tid": testTenant, "login_hint": v}
	}

	t.Run("no login_hint claim", func(t *testing.T) {
		setHint("")
		res := h.login(f, idpB, "frank", "")
		if q := logout(res.SessionToken); q.Has("logout_hint") {
			t.Errorf("logout_hint without the claim: %v", q)
		}
	})

	t.Run("refresh replaces, userinfo keeps", func(t *testing.T) {
		setHint("hint-1")
		res := h.login(f, idpB, "frank", "")
		setHint("hint-2")
		h.clock.Add(DefaultRefreshInterval)
		if err := h.s.RefreshSession(ctx, res.Session.SessionId); err != nil {
			t.Fatal(err)
		}
		f.mu.Lock()
		f.noIDTok = true
		f.mu.Unlock()
		h.clock.Add(DefaultRefreshInterval)
		if err := h.s.RefreshSession(ctx, res.Session.SessionId); err != nil {
			t.Fatal(err)
		}
		if q := logout(res.SessionToken); q.Get("logout_hint") != "hint-2" {
			t.Errorf("logout_hint = %q, want hint-2", q.Get("logout_hint"))
		}
	})
}
