package identity

import (
	"context"
	"encoding/json"
	"net/url"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// TestPromptLoginReauthentication_FR_IDN_04 covers the forced
// re-authentication of StartLoginRequest.prompt and
// CompleteLoginRequest.previous_session_token (IF-2, #90, ADR-0065): the
// authorization URL carries prompt=login and max_age=0; an ID token without
// a new authentication (auth_time missing or older than the transaction
// start minus 30 seconds) fails with FAILED_PRECONDITION, creates no
// session, keeps the previous one and audits a login failure; a fresh
// authentication creates the new session and ends the previous one with
// logout semantics; without prompt=login the previous token is ignored.
func TestPromptLoginReauthentication_FR_IDN_04(t *testing.T) {
	h := newHarness(t, nil)
	f := newFakeIdP(t, "zeroray-portal", "test-client-secret-reauth", h.clock.Now)
	alice := &fakeUser{sub: "sub-alice", username: "alice", amr: []string{"pwd"}}
	f.addUser(alice)
	h.seedIdP(idpA, f, providerKeycloak)
	ctx := context.Background()
	setAuthTime := func(at time.Time) {
		f.mu.Lock()
		alice.authTime = at
		f.mu.Unlock()
	}
	sessionAlive := func(token string) bool {
		_, err := h.client.GetSession(ctx, &edgev1.GetSessionRequest{SessionToken: token, Context: testContext})
		if err != nil && status.Code(err) != codes.Unauthenticated {
			t.Fatalf("GetSession: %v", err)
		}
		return err == nil
	}
	forced := func(previous string) (*edgev1.CompleteLoginResponse, error) {
		t.Helper()
		start, err := h.client.StartLogin(ctx, &edgev1.StartLoginRequest{IdpId: idpA, Prompt: "login", Context: testContext})
		if err != nil {
			t.Fatalf("StartLogin: %v", err)
		}
		u, err := url.Parse(start.AuthorizationUrl)
		if err != nil {
			t.Fatal(err)
		}
		if q := u.Query(); q.Get("prompt") != "login" || q.Get("max_age") != "0" {
			t.Errorf("authorization URL %q lacks prompt=login and max_age=0", start.AuthorizationUrl)
		}
		code, state := f.authorize(start.AuthorizationUrl, "alice")
		return h.client.CompleteLogin(ctx, &edgev1.CompleteLoginRequest{
			Code: code, State: state, BrowserBinding: start.BrowserBinding, PreviousSessionToken: previous, Context: testContext,
		})
	}

	// An ordinary login has neither parameter.
	start, err := h.client.StartLogin(ctx, &edgev1.StartLoginRequest{IdpId: idpA, Context: testContext})
	if err != nil {
		t.Fatal(err)
	}
	if q, _ := url.Parse(start.AuthorizationUrl); q.Query().Has("prompt") || q.Query().Has("max_age") {
		t.Errorf("ordinary authorization URL %q carries prompt or max_age", start.AuthorizationUrl)
	}
	if _, err := h.client.StartLogin(ctx, &edgev1.StartLoginRequest{IdpId: idpA, Prompt: "consent", Context: testContext}); status.Code(err) != codes.InvalidArgument {
		t.Errorf("prompt consent: %v, want InvalidArgument", err)
	}

	setAuthTime(h.clock.Now())
	first := h.login(f, idpA, "alice", "")
	h.clock.Add(10 * time.Minute)

	// The provider reuses its SSO session: auth_time is from the first
	// login, older than the transaction start minus the skew.
	if _, err := forced(first.SessionToken); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("stale auth_time: %v, want FailedPrecondition", err)
	}
	// No auth_time at all.
	setAuthTime(time.Time{})
	if _, err := forced(first.SessionToken); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("missing auth_time: %v, want FailedPrecondition", err)
	}
	if !sessionAlive(first.SessionToken) {
		t.Fatal("a failed re-authentication ended the previous session")
	}
	var sessions int
	if err := h.db.QueryRow(ctx, `SELECT count(*) FROM sessions`).Scan(&sessions); err != nil || sessions != 1 {
		t.Fatalf("sessions after failed re-authentication: %d %v, want 1", sessions, err)
	}
	h.flush()
	failures := 0
	for _, ev := range h.audit.find("auth", "login") {
		if d, _ := ev["details"].(map[string]any); ev["outcome"] == "failure" && d["reason"] == "reauthentication_failed" {
			failures++
			// #394: the user signed in before, so the event names the stored user.
			if a, _ := ev["actor"].(map[string]any); a["id"] != first.Session.User.UserId || a["name"] != "alice" || d["subject"] != "sub-alice" {
				t.Errorf("reauthentication_failed actor %v details %v", a, d)
			}
		}
	}
	if failures != 2 {
		t.Errorf("reauthentication_failed audit events = %d, want 2: %v", failures, h.audit.find("auth", "login"))
	}
	if rv := h.revoker.list(); len(rv) != 0 {
		t.Errorf("revocations after failed re-authentication: %v", rv)
	}

	// Within the 30-second skew: auth_time 20 seconds before the start.
	setAuthTime(h.clock.Now().Add(-20 * time.Second))
	second, err := forced(first.SessionToken)
	if err != nil {
		t.Fatalf("fresh authentication: %v", err)
	}
	if !sessionAlive(second.SessionToken) {
		t.Error("new session is not valid")
	}
	if sessionAlive(first.SessionToken) {
		t.Error("previous session survived a prompt=login login")
	}
	h.flush()
	logouts := h.audit.find("auth", "logout")
	if len(logouts) != 1 || logouts[0]["session_id"] != first.Session.SessionId {
		t.Errorf("logout events = %v, want one for the previous session", logouts)
	}
	if rv := h.revoker.list(); len(rv) != 1 || rv[0] != (revocation{"session", first.Session.SessionId, revokeLogout}) {
		t.Errorf("revocations = %v, want logout of the previous session", rv)
	}

	// Without prompt=login previous_session_token is ignored.
	start, err = h.client.StartLogin(ctx, &edgev1.StartLoginRequest{IdpId: idpA, Context: testContext})
	if err != nil {
		t.Fatal(err)
	}
	code, state := f.authorize(start.AuthorizationUrl, "alice")
	if _, err := h.client.CompleteLogin(ctx, &edgev1.CompleteLoginRequest{
		Code: code, State: state, BrowserBinding: start.BrowserBinding, PreviousSessionToken: second.SessionToken, Context: testContext,
	}); err != nil {
		t.Fatal(err)
	}
	if !sessionAlive(second.SessionToken) {
		t.Error("an ordinary login ended the session of previous_session_token")
	}
	// An unknown previous token does not fail a forced login.
	setAuthTime(h.clock.Now())
	if _, err := forced("unknown-token-unknown-token-unknown-token-x"); err != nil {
		t.Errorf("forced login with an unknown previous token: %v", err)
	}
	h.assertNoSecrets("logs", h.logs.String(), append(f.secrets(), first.SessionToken, second.SessionToken))
}

// TestReauthenticated_FR_IDN_04 checks the auth_time rule of
// StartLoginRequest.prompt on its own.
func TestReauthenticated_FR_IDN_04(t *testing.T) {
	start := time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		raw  string
		want bool
	}{
		{"", false},
		{`"1700000000"`, false},
		{`null`, false},
		{`0`, false},
		{"1795427969", false}, // 31 s before the start
		{"1795427970", true},  // exactly 30 s before the start
		{"1795428000", true},
		{"1795428000.5", true},
		{"1795429000", true},
	} {
		raw := map[string]json.RawMessage{}
		if c.raw != "" {
			raw["auth_time"] = json.RawMessage(c.raw)
		}
		if got := reauthenticated(raw, start); got != c.want {
			t.Errorf("auth_time %s: got %v, want %v", c.raw, got, c.want)
		}
	}
}
