package identity

import (
	"context"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	platformmetrics "github.com/zerorayhq/zeroray/internal/platform/metrics"
)

const (
	idpA = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a71"
	idpB = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6b02"
)

// TestLoginRefreshLogout covers FR-IDN-01, FR-IDN-03, FR-IDN-05
// and FR-AUD-01: the OIDC code flow with PKCE creates a session with the
// user's groups and amr, GetSession resolves it, a refresh keeps it, and
// logout ends it with an audit event and a grant revocation. No IdP secret
// or token appears in a response or in the logs.
func TestLoginRefreshLogout(t *testing.T) {
	h := newHarness(t, nil)
	f := newFakeIdP(t, "zeroray-portal", "test-client-secret-1", h.clock.Now)
	f.addUser(&fakeUser{sub: "sub-alice", username: "alice", email: "alice@example.org", name: "Alice Example", groups: []string{"engineering", "zeroray-admins"}})
	h.seedIdP(idpA, f, providerKeycloak, "example.org")
	ctx := context.Background()

	res := h.login(f, idpA, "alice", "https://crm.example.org/reports?x=1")
	if res.ReturnUrl != "https://crm.example.org/reports?x=1" {
		t.Errorf("return URL = %q", res.ReturnUrl)
	}
	if len(res.SessionToken) != 43 {
		t.Errorf("session token has %d characters, want 43 (256 bits base64url)", len(res.SessionToken))
	}
	sess := res.Session
	if sess.User.Subject != "sub-alice" || sess.User.Email != "alice@example.org" || sess.User.DisplayName != "Alice Example" || sess.User.IdpId != idpA {
		t.Errorf("user = %v", sess.User)
	}
	if got := groupNames(sess.Groups); !slices.Equal(got, []string{"engineering", "zeroray-admins"}) {
		t.Errorf("groups = %v", got)
	}
	if !slices.Equal(sess.Amr, []string{"pwd", "otp"}) || sess.Acr != "1" {
		t.Errorf("amr = %v, acr = %q", sess.Amr, sess.Acr)
	}
	if got := sess.ExpiresAt.AsTime().Sub(sess.CreatedAt.AsTime()); got != DefaultAbsoluteLifetime {
		t.Errorf("absolute lifetime = %v", got)
	}
	if got := sess.IdleExpiresAt.AsTime().Sub(sess.CreatedAt.AsTime()); got != DefaultIdleTimeout {
		t.Errorf("idle timeout = %v", got)
	}

	// The stored session holds only the hash of the token.
	var n int
	if err := h.db.QueryRow(ctx, `SELECT count(*) FROM sessions WHERE token_sha256 = $1`, hashSecret(res.SessionToken)).Scan(&n); err != nil || n != 1 {
		t.Fatalf("stored session by hash: %d %v", n, err)
	}

	h.clock.Add(time.Minute)
	got, err := h.client.GetSession(ctx, &edgev1.GetSessionRequest{SessionToken: res.SessionToken, Context: testContext, Touch: true})
	if err != nil {
		t.Fatal(err)
	}
	if got.ContextChanged || got.Session.SessionId != sess.SessionId {
		t.Errorf("GetSession = %v", got)
	}
	if want := h.clock.Now().Add(DefaultIdleTimeout); !got.Session.IdleExpiresAt.AsTime().Equal(want) {
		t.Errorf("touch did not extend the idle timeout: %v, want %v", got.Session.IdleExpiresAt.AsTime(), want)
	}

	// A changed client address is reported once (section 7.5).
	moved := &edgev1.RequestContext{ClientIp: "203.0.113.9", UserAgent: testContext.UserAgent}
	got, err = h.client.GetSession(ctx, &edgev1.GetSessionRequest{SessionToken: res.SessionToken, Context: moved, Touch: true})
	if err != nil || !got.ContextChanged {
		t.Fatalf("context change not reported: %v %v", got, err)
	}

	// Claim refresh keeps the session and audits it.
	h.clock.Add(DefaultRefreshInterval)
	if err := h.s.RefreshSession(ctx, sess.SessionId); err != nil {
		t.Fatal(err)
	}
	if _, err := h.client.GetSession(ctx, &edgev1.GetSessionRequest{SessionToken: res.SessionToken, Context: moved}); err != nil {
		t.Fatalf("session after refresh: %v", err)
	}

	out, err := h.client.Logout(ctx, &edgev1.LogoutRequest{SessionToken: res.SessionToken, Reason: edgev1.LogoutReason_LOGOUT_REASON_USER, Context: testContext})
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(out.EndSessionUrl)
	if err != nil || !strings.HasPrefix(out.EndSessionUrl, f.issuer()+"/logout?") || u.Query().Get("client_id") != "zeroray-portal" ||
		u.Query().Get("post_logout_redirect_uri") != portalURL+"/logged-out" || u.Query().Has("id_token_hint") || u.Query().Has("logout_hint") {
		t.Errorf("end session URL = %q", out.EndSessionUrl)
	}
	if _, err := h.client.GetSession(ctx, &edgev1.GetSessionRequest{SessionToken: res.SessionToken}); status.Code(err) != codes.Unauthenticated {
		t.Errorf("GetSession after logout: %v, want Unauthenticated", err)
	}
	// Idempotent.
	if _, err := h.client.Logout(ctx, &edgev1.LogoutRequest{SessionToken: res.SessionToken}); err != nil {
		t.Errorf("second logout: %v", err)
	}

	h.flush()
	if len(h.audit.find("auth", "login")) != 1 || len(h.audit.find("auth", "refresh")) != 1 || len(h.audit.find("auth", "logout")) != 1 {
		t.Errorf("audit events: %v", h.audit.all())
	}
	login := h.audit.find("auth", "login")[0]
	if login["session_id"] != sess.SessionId || login["outcome"] != "success" {
		t.Errorf("login event = %v", login)
	}
	if rv := h.revoker.list(); len(rv) != 1 || rv[0] != (revocation{"session", sess.SessionId, revokeLogout}) {
		t.Errorf("revocations = %v", rv)
	}

	// No secret in any Edge API response or log line.
	secrets := append(f.secrets(), res.SessionToken)
	h.assertNoSecrets("logs", h.logs.String(), secrets)
	resp, _ := protojson.Marshal(got)
	h.assertNoSecrets("GetSession response", string(resp), f.secrets())
	resp, _ = protojson.Marshal(res.Session)
	h.assertNoSecrets("CompleteLogin session", string(resp), f.secrets())
	h.assertNoSecrets("Logout response", out.EndSessionUrl, secrets)
}

// TestGroupRemovalOnRefresh covers FR-IDN-03 and the WS2 criterion that a
// user removed from a group loses the membership within one refresh
// interval; the session's grants are revoked because they were issued for
// the old groups.
func TestGroupRemovalOnRefresh(t *testing.T) {
	h := newHarness(t, nil)
	f := newFakeIdP(t, "zeroray-portal", "test-client-secret-2", h.clock.Now)
	f.addUser(&fakeUser{sub: "sub-bob", username: "bob", groups: []string{"engineering", "contractors"}})
	h.seedIdP(idpA, f, providerKeycloak)
	ctx := context.Background()
	res := h.login(f, idpA, "bob", "")
	userID := res.Session.User.UserId
	if res.ReturnUrl != portalURL+"/" {
		t.Errorf("default return URL = %q", res.ReturnUrl)
	}

	f.setGroups("bob", "engineering")
	go func() { _ = h.s.Run(t.Context()) }()
	h.clock.Add(DefaultRefreshInterval + time.Second)
	deadline := time.Now().Add(15 * time.Second)
	for {
		got, err := h.client.GetSession(ctx, &edgev1.GetSessionRequest{SessionToken: res.SessionToken})
		if err != nil {
			t.Fatal(err)
		}
		if slices.Equal(groupNames(got.Session.Groups), []string{"engineering"}) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("groups after one refresh interval = %v", groupNames(got.Session.Groups))
		}
		time.Sleep(100 * time.Millisecond)
	}

	// Removed from every group: Keycloak omits the claim.
	f.mu.Lock()
	f.noIDTok = true // also exercise the userinfo path
	f.mu.Unlock()
	f.setGroups("bob")
	if err := h.s.RefreshSession(ctx, res.Session.SessionId); err != nil {
		t.Fatal(err)
	}
	got, err := h.client.GetSession(ctx, &edgev1.GetSessionRequest{SessionToken: res.SessionToken})
	if err != nil || len(got.Session.Groups) != 0 {
		t.Fatalf("groups after removal from all = %v %v", got, err)
	}
	// Run's dispatcher may hold the entry under its lease, so wait for the
	// delivery instead of relying on one flush.
	n := 0
	for deadline := time.Now().Add(10 * time.Second); ; {
		h.flush()
		n = 0
		for _, r := range h.revoker.list() {
			if r == (revocation{"user", userID, revokeUserChanged}) {
				n++
			}
		}
		if n >= 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if n < 2 {
		t.Errorf("group changes revoked grants %d times, want 2: %v", n, h.revoker.list())
	}
}

// TestRefreshFailureEndsSession covers section 5.2 and the WS2 criterion
// that a failed refresh ends the session and emits a revocation, while an
// unreachable identity provider is retried first.
func TestRefreshFailureEndsSession(t *testing.T) {
	h := newHarness(t, nil)
	f := newFakeIdP(t, "zeroray-portal", "test-client-secret-3", h.clock.Now)
	f.addUser(&fakeUser{sub: "sub-carol", username: "carol", groups: []string{"contractors"}})
	h.seedIdP(idpA, f, providerKeycloak)
	ctx := context.Background()
	res := h.login(f, idpA, "carol", "")

	f.mu.Lock()
	f.down = true
	f.mu.Unlock()
	if err := h.s.RefreshSession(ctx, res.Session.SessionId); err != nil {
		t.Fatal(err)
	}
	if _, err := h.client.GetSession(ctx, &edgev1.GetSessionRequest{SessionToken: res.SessionToken}); err != nil {
		t.Fatalf("an unreachable IdP ended the session at once: %v", err)
	}

	f.mu.Lock()
	f.down = false
	f.mu.Unlock()
	f.setDisabled("carol")
	if err := h.s.RefreshSession(ctx, res.Session.SessionId); err != nil {
		t.Fatal(err)
	}
	if _, err := h.client.GetSession(ctx, &edgev1.GetSessionRequest{SessionToken: res.SessionToken}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("session after rejected refresh: %v", err)
	}
	h.flush()
	ev := h.audit.find("auth", "refresh")
	if len(ev) != 1 || ev[0]["outcome"] != "failure" || ev[0]["details"].(map[string]any)["reason"] != endRefreshFailed {
		t.Errorf("refresh failure event = %v", ev)
	}
	if rv := h.revoker.list(); len(rv) != 1 || rv[0] != (revocation{"session", res.Session.SessionId, revokeSessionExpired}) {
		t.Errorf("revocations = %v", rv)
	}
}

// TestTimeouts covers FR-IDN-06 and the WS2 criterion that idle and
// absolute timeouts end sessions within 30 seconds of the limit, with an
// audit event and a revocation (FR-AUD-01).
func TestTimeouts(t *testing.T) {
	h := newHarness(t, nil)
	h.settings.idleSecs, h.settings.absoluteSec = 600, 1800
	f := newFakeIdP(t, "zeroray-portal", "test-client-secret-4", h.clock.Now)
	f.addUser(&fakeUser{sub: "sub-alice", username: "alice"})
	h.seedIdP(idpA, f, providerKeycloak)
	ctx := context.Background()

	idle := h.login(f, idpA, "alice", "")
	busy := h.login(f, idpA, "alice", "")
	if got := idle.Session.IdleExpiresAt.AsTime().Sub(idle.Session.CreatedAt.AsTime()); got != 10*time.Minute {
		t.Fatalf("idle timeout from settings = %v", got)
	}

	// The busy session is used every 5 minutes; the idle one is not.
	for range 3 {
		h.clock.Add(5 * time.Minute)
		if _, err := h.client.GetSession(ctx, &edgev1.GetSessionRequest{SessionToken: busy.SessionToken, Touch: true}); err != nil {
			t.Fatal(err)
		}
		if _, err := h.s.SweepExpired(ctx); err != nil {
			t.Fatal(err)
		}
	}
	// 15 minutes passed: the idle session ended at the 10-minute sweep.
	if _, err := h.client.GetSession(ctx, &edgev1.GetSessionRequest{SessionToken: idle.SessionToken}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("idle session still valid: %v", err)
	}
	var endedAt time.Time
	var reason string
	if err := h.db.QueryRow(ctx, `SELECT ended_at, ended_reason FROM sessions WHERE id = $1`, idle.Session.SessionId).Scan(&endedAt, &reason); err != nil {
		t.Fatal(err)
	}
	if reason != endIdleTimeout || endedAt.Sub(idle.Session.IdleExpiresAt.AsTime()) > 30*time.Second {
		t.Errorf("idle session ended %v after its limit with %q", endedAt.Sub(idle.Session.IdleExpiresAt.AsTime()), reason)
	}

	// The absolute lifetime ends the busy session even though it is used.
	h.clock.Add(15*time.Minute + DefaultSweepInterval)
	if _, err := h.client.GetSession(ctx, &edgev1.GetSessionRequest{SessionToken: busy.SessionToken, Touch: true}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("session past its absolute lifetime still valid: %v", err)
	}

	// A sweep finds a session nobody asks for: run the real loop briefly.
	third := h.login(f, idpA, "alice", "")
	h.clock.Add(10*time.Minute + time.Second)
	runCtx, cancel := context.WithCancel(ctx)
	h.s.cfg.SweepInterval = 50 * time.Millisecond
	done := make(chan struct{})
	go func() { _ = h.s.Run(runCtx); close(done) }()
	// Wait for the observable outcome, not for ended_at alone: the session
	// end, its audit event and its revocation are committed together, but
	// they reach the sinks only when Run's outbox delivery has run. Cancelling
	// Run while a delivery is in flight would push the entries into backoff
	// (issue #83).
	deadline := time.Now().Add(10 * time.Second)
	for {
		var ended bool
		_ = h.db.QueryRow(ctx, `SELECT ended_at IS NOT NULL FROM sessions WHERE id = $1`, third.Session.SessionId).Scan(&ended)
		if ended && len(h.audit.find("auth", "expire")) >= 3 && len(h.revoker.list()) >= 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Run did not end the expired session and deliver its event (ended %v)", ended)
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	<-done

	h.flush()
	expire := h.audit.find("auth", "expire")
	if len(expire) != 3 {
		t.Fatalf("expire events = %d, want 3: %v", len(expire), expire)
	}
	reasons := map[string]bool{}
	for _, e := range expire {
		reasons[e["details"].(map[string]any)["reason"].(string)] = true
	}
	if !reasons[endIdleTimeout] || !reasons[endLifetime] {
		t.Errorf("expire reasons = %v", reasons)
	}
	if rv := h.revoker.list(); len(rv) != 3 {
		t.Errorf("revocations = %v", rv)
	}
}

// TestTwoIdentityProviders covers FR-IDN-02 and the WS2 criterion that
// identical subjects at different identity providers are different users;
// home realm discovery routes by email domain.
func TestTwoIdentityProviders(t *testing.T) {
	h := newHarness(t, nil)
	fa := newFakeIdP(t, "portal-a", "test-client-secret-a", h.clock.Now)
	fb := newFakeIdP(t, "portal-b", "test-client-secret-b", h.clock.Now)
	fa.addUser(&fakeUser{sub: "same-subject", username: "dana", groups: []string{"ops"}})
	fb.addUser(&fakeUser{sub: "same-subject", username: "dana", groups: []string{"ops"}})
	fb.tid = testTenant
	h.seedIdP(idpA, fa, providerKeycloak, "a.example.org")
	h.seedIdP(idpB, fb, providerEntra, "b.example.org")
	ctx := context.Background()

	ra := h.login(fa, idpA, "dana", "")
	rb := h.login(fb, idpB, "dana", "")
	if ra.Session.User.UserId == rb.Session.User.UserId {
		t.Fatal("identical subjects at two identity providers map to one user")
	}
	if ra.Session.Groups[0].GroupId == rb.Session.Groups[0].GroupId {
		t.Fatal("identical group IDs at two identity providers map to one group")
	}

	start, err := h.client.StartLogin(ctx, &edgev1.StartLoginRequest{LoginHint: "dana@B.example.org", Context: testContext})
	if err != nil {
		t.Fatal(err)
	}
	if start.IdpId != idpB || !strings.HasPrefix(start.AuthorizationUrl, fb.issuer()) {
		t.Errorf("home realm discovery chose %s", start.IdpId)
	}
	u, _ := url.Parse(start.AuthorizationUrl)
	if u.Query().Get("login_hint") != "dana@B.example.org" {
		t.Errorf("login_hint not forwarded: %s", start.AuthorizationUrl)
	}
	if _, err := h.client.StartLogin(ctx, &edgev1.StartLoginRequest{LoginHint: "x@unknown.example", Context: testContext}); status.Code(err) != codes.InvalidArgument {
		t.Errorf("unknown domain: %v", err)
	}
}

// TestLoginRejections covers FR-IDN-01, FR-AUD-01 and section 8.3: state, browser binding, PKCE,
// nonce, replay, expiry, return URL and provider checks.
func TestLoginRejections(t *testing.T) {
	h := newHarness(t, nil)
	f := newFakeIdP(t, "zeroray-portal", "test-client-secret-5", h.clock.Now)
	f.addUser(&fakeUser{sub: "sub-alice", username: "alice"})
	h.seedIdP(idpA, f, providerKeycloak)
	ctx := context.Background()
	start := func() (*edgev1.StartLoginResponse, string, string) {
		s, err := h.client.StartLogin(ctx, &edgev1.StartLoginRequest{IdpId: idpA, Context: testContext})
		if err != nil {
			t.Fatal(err)
		}
		code, state := f.authorize(s.AuthorizationUrl, "alice")
		return s, code, state
	}
	complete := func(code, state, binding string) error {
		_, err := h.client.CompleteLogin(ctx, &edgev1.CompleteLoginRequest{Code: code, State: state, BrowserBinding: binding, Context: testContext})
		return err
	}

	s, code, state := start()
	if err := complete(code, state, "other-browser"); status.Code(err) != codes.Unauthenticated {
		t.Errorf("wrong browser binding: %v", err)
	}
	if err := complete(code, state, s.BrowserBinding); status.Code(err) != codes.Unauthenticated {
		t.Errorf("replayed state after a failed attempt: %v", err)
	}

	s, code, state = start()
	if err := complete(code, state, s.BrowserBinding); err != nil {
		t.Fatal(err)
	}
	if err := complete(code, state, s.BrowserBinding); status.Code(err) != codes.Unauthenticated {
		t.Errorf("replayed state: %v", err)
	}

	s, code, state = start()
	h.clock.Add(DefaultLoginTTL + time.Second)
	if err := complete(code, state, s.BrowserBinding); status.Code(err) != codes.Unauthenticated {
		t.Errorf("expired login transaction: %v", err)
	}

	s, _, state = start()
	if err := complete("forged-code", state, s.BrowserBinding); status.Code(err) != codes.Unauthenticated {
		t.Errorf("forged code: %v", err)
	}

	// The provider returned an error.
	s, _, state = start()
	_, err := h.client.CompleteLogin(ctx, &edgev1.CompleteLoginRequest{State: state, BrowserBinding: s.BrowserBinding,
		Error: "access_denied", ErrorDescription: "User cancelled login", Context: testContext})
	if status.Code(err) != codes.Unauthenticated {
		t.Errorf("IdP error: %v", err)
	}

	for _, bad := range []string{"https://evil.example.net/", "https://old.example.org/", "http://crm.example.org/",
		"https://user@crm.example.org/", "https://crm.example.org:8443/", "//crm.example.org/", "javascript:alert(1)"} {
		if _, err := h.client.StartLogin(ctx, &edgev1.StartLoginRequest{IdpId: idpA, ReturnUrl: bad, Context: testContext}); status.Code(err) != codes.InvalidArgument {
			t.Errorf("return URL %q accepted: %v", bad, err)
		}
	}
	if _, err := h.client.StartLogin(ctx, &edgev1.StartLoginRequest{IdpId: idpB, Context: testContext}); status.Code(err) != codes.InvalidArgument {
		t.Errorf("unknown provider: %v", err)
	}
	if _, err := h.client.StartLogin(ctx, &edgev1.StartLoginRequest{IdpId: "not-a-uuid", Context: testContext}); status.Code(err) != codes.InvalidArgument {
		t.Errorf("malformed provider ID: %v", err)
	}
	if _, err := h.db.Exec(ctx, `UPDATE identity_providers SET enabled = false`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.client.StartLogin(ctx, &edgev1.StartLoginRequest{IdpId: idpA, Context: testContext}); status.Code(err) != codes.InvalidArgument {
		t.Errorf("disabled provider: %v", err)
	}

	h.flush()
	failures := h.audit.find("auth", "login")
	reasons := map[string]bool{}
	for _, e := range failures {
		if e["outcome"] == "failure" {
			reasons[e["details"].(map[string]any)["reason"].(string)] = true
		}
	}
	for _, want := range []string{"browser_binding_mismatch", "invalid_state", "expired", "code_exchange_failed", "idp_error:access_denied"} {
		if !reasons[want] {
			t.Errorf("no audited login failure %q (got %v)", want, reasons)
		}
	}
	// FR-MON-05: every sign-in is counted by outcome and every failure by
	// its reason; the identity provider's error code is not a label value
	// (observability.md section 3.4, ADR-0077).
	if got := testutil.ToFloat64(h.metrics.Logins.WithLabelValues("success")); got != 1 {
		t.Errorf("logins_total{outcome=success} = %v, want 1", got)
	}
	if got := testutil.ToFloat64(h.metrics.Logins.WithLabelValues("failure")); got != 6 {
		t.Errorf("logins_total{outcome=failure} = %v, want 6", got)
	}
	for reason, want := range map[string]float64{"browser_binding_mismatch": 1, "invalid_state": 2, "expired": 1, "code_exchange_failed": 1, "idp_error": 1} {
		if got := testutil.ToFloat64(h.metrics.LoginFailures.WithLabelValues(reason)); got != want {
			t.Errorf("login_failures_total{reason=%s} = %v, want %v", reason, got, want)
		}
	}
	if n := testutil.CollectAndCount(h.metrics.LoginFailures); n != len(platformmetrics.LoginFailureReasons) {
		t.Errorf("%d login failure series, want only the %d documented reasons", n, len(platformmetrics.LoginFailureReasons))
	}
	h.assertNoSecrets("logs", h.logs.String(), f.secrets())
}

// TestLoginRateLimit covers FR-IDN-01 and section 8.3: login start is rate limited per
// client IP.
func TestLoginRateLimit(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.LoginRatePerMinute = 3 })
	f := newFakeIdP(t, "zeroray-portal", "test-client-secret-6", h.clock.Now)
	h.seedIdP(idpA, f, providerKeycloak)
	ctx := context.Background()
	var last error
	for range 4 {
		_, last = h.client.StartLogin(ctx, &edgev1.StartLoginRequest{IdpId: idpA, Context: testContext})
	}
	if status.Code(last) != codes.ResourceExhausted {
		t.Errorf("fourth StartLogin within a minute: %v, want ResourceExhausted", last)
	}
	h.clock.Add(time.Minute)
	if _, err := h.client.StartLogin(ctx, &edgev1.StartLoginRequest{IdpId: idpA, Context: testContext}); err != nil {
		t.Errorf("after the window: %v", err)
	}
}

// TestOutboxRetries covers FR-AUD-01: audit events and revocations survive
// a failing sink and are delivered when it recovers.
func TestOutboxRetries(t *testing.T) {
	h := newHarness(t, nil)
	f := newFakeIdP(t, "zeroray-portal", "test-client-secret-7", h.clock.Now)
	f.addUser(&fakeUser{sub: "sub-alice", username: "alice"})
	h.seedIdP(idpA, f, providerKeycloak)
	ctx := context.Background()
	res := h.login(f, idpA, "alice", "")
	h.audit.mu.Lock()
	h.audit.fail = true
	h.audit.mu.Unlock()
	h.revoker.mu.Lock()
	h.revoker.fail = true
	h.revoker.mu.Unlock()
	if _, err := h.client.Logout(ctx, &edgev1.LogoutRequest{SessionToken: res.SessionToken}); err != nil {
		t.Fatal(err)
	}
	h.flush()
	if len(h.revoker.list()) != 0 || len(h.audit.all()) != 0 {
		t.Fatal("delivered while failing")
	}
	h.audit.mu.Lock()
	h.audit.fail = false
	h.audit.mu.Unlock()
	h.revoker.mu.Lock()
	h.revoker.fail = false
	h.revoker.mu.Unlock()
	h.clock.Add(time.Minute)
	h.flush()
	if len(h.audit.find("auth", "logout")) != 1 || len(h.revoker.list()) != 1 {
		t.Errorf("after recovery: audit %v, revocations %v", h.audit.all(), h.revoker.list())
	}
	var n int
	_ = h.db.QueryRow(ctx, `SELECT count(*) FROM identity_outbox`).Scan(&n)
	if n != 0 {
		t.Errorf("%d outbox entries left", n)
	}
}

// TestHangingAuditSink covers FR-IDN-07 and NFR-SEC-03 (ADR-0018 decision
// 1): an audit store that stops answering neither delays revocations nor
// multiplies its timeout per queued event.
func TestHangingAuditSink(t *testing.T) {
	old := deliveryTimeout
	deliveryTimeout = 200 * time.Millisecond
	t.Cleanup(func() { deliveryTimeout = old })
	h := newHarness(t, nil)
	f := newFakeIdP(t, "zeroray-portal", "test-client-secret-8", h.clock.Now)
	f.addUser(&fakeUser{sub: "sub-alice", username: "alice"})
	h.seedIdP(idpA, f, providerKeycloak)
	ctx := context.Background()
	var tokens []string
	for range 5 {
		tokens = append(tokens, h.login(f, idpA, "alice", "").SessionToken)
	}
	h.flush()
	h.audit.mu.Lock()
	h.audit.hang, h.audit.calls = true, 0
	h.audit.mu.Unlock()
	for _, tok := range tokens {
		if _, err := h.client.Logout(ctx, &edgev1.LogoutRequest{SessionToken: tok}); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	h.flush()
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("one round with a hanging audit store took %v", d)
	}
	if n := len(h.revoker.list()); n != 5 {
		t.Errorf("revocations = %d, want 5", n)
	}
	h.audit.mu.Lock()
	calls := h.audit.calls
	h.audit.hang = false
	h.audit.mu.Unlock()
	if calls != 1 {
		t.Errorf("audit calls with a hanging store = %d, want 1 (no per-event retry after a timeout)", calls)
	}
	h.clock.Add(time.Minute)
	h.flush()
	if n := len(h.audit.find("auth", "logout")); n != 5 {
		t.Errorf("logout events after recovery = %d, want 5", n)
	}
}
