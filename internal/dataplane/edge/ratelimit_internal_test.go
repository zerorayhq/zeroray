package edge

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// userLockoutCall is one call of the PEP's UserLockout hook.
type userLockoutCall struct {
	rc *edgev1.RequestContext
	s  *edgev1.Session
}

// TestPEPUserDecisionLimitSharedAcrossSessions covers section 8.3 ("rate
// limits on ... authorization per client IP and per user; lockout events
// are audited"), FR-POL-01 and FR-AUD-01: two sessions of one user share
// one per-user allowance of policy decisions, so the user is refused
// although neither session reached its own limit; a refused decision never
// reaches AccessService.Authorize; the lockout is reported once, with the
// session and client address of the refused request; and the allowance
// recovers with the clock.
func TestPEPUserDecisionLimitSharedAcrossSessions(t *testing.T) {
	f := newDegradedFixture(t)
	f.pep.users.perSecond, f.pep.users.burst = 1, 4
	var (
		mu    sync.Mutex
		calls []userLockoutCall
	)
	f.pep.UserLockout = func(_ context.Context, rc *edgev1.RequestContext, s *edgev1.Session) {
		mu.Lock()
		calls = append(calls, userLockoutCall{rc, s})
		mu.Unlock()
	}
	tokens := []string{"alice-session-1", "alice-session-2"}
	seq := 0
	// Each request carries a new user agent, so the cached grant is dropped
	// and a decision is needed (section 7.5).
	try := func(token, ip string) error {
		seq++
		_, err := f.authorize(token, &edgev1.RequestContext{ClientIp: ip, UserAgent: fmt.Sprintf("agent-%d", seq)})
		return err
	}
	for i := range 4 {
		if err := try(tokens[i%2], "198.51.100.7"); err != nil {
			t.Fatalf("decision %d within the per-user burst: %v", i, err)
		}
	}
	before := f.calls.Load()
	err := try(tokens[0], "203.0.113.9")
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("fifth decision of the user across two sessions: %v, want ResourceExhausted", err)
	}
	// Only GetSession, which names the user, ran; Authorize did not.
	if n := f.calls.Load() - before; n != 1 {
		t.Fatalf("%d control plane calls for a refused decision, want GetSession only", n)
	}
	if err := try(tokens[1], "203.0.113.10"); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("the user's other session: %v, want ResourceExhausted", err)
	}

	mu.Lock()
	if len(calls) != 1 {
		mu.Unlock()
		t.Fatalf("UserLockout called %d times, want once per lockout", len(calls))
	}
	c := calls[0]
	mu.Unlock()
	if c.s.GetUser().GetUserId() != f.sess.GetUser().GetUserId() || c.s.GetSessionId() != f.sess.GetSessionId() {
		t.Errorf("UserLockout got user %q session %q, want the session of the refused request", c.s.GetUser().GetUserId(), c.s.GetSessionId())
	}
	if c.rc.GetClientIp() != "203.0.113.9" {
		t.Errorf("UserLockout got client IP %q, want the address of the refused request", c.rc.GetClientIp())
	}

	// Recovery: one token per second.
	f.at(time.Second)
	if err := try(tokens[1], "198.51.100.7"); err != nil {
		t.Fatalf("after one second: %v, want the refilled token to allow a decision", err)
	}
	if err := try(tokens[0], "198.51.100.7"); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("second decision after one second: %v, want ResourceExhausted", err)
	}
	f.at(10 * time.Second)
	for i := range 4 {
		if err := try(tokens[i%2], "198.51.100.7"); err != nil {
			t.Fatalf("decision %d after a full refill: %v", i, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(calls) != 1 {
		t.Fatalf("UserLockout called %d times within one lockout window, want once", len(calls))
	}
}

// TestPEPUserLimitKeyedByUser covers section 8.3: the per-user decision
// limiter is keyed by the user ID, not by session or address, and a session
// without a user ID is left to the per-session limiter.
func TestPEPUserLimitKeyedByUser(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	p := &PEP{now: func() time.Time { return now }}
	p.users.perSecond, p.users.burst = 1, 2
	alice1 := &edgev1.Session{SessionId: "s1", User: &edgev1.User{UserId: "alice"}}
	alice2 := &edgev1.Session{SessionId: "s2", User: &edgev1.User{UserId: "alice"}}
	bob := &edgev1.Session{SessionId: "s3", User: &edgev1.User{UserId: "bob"}}
	rcA := &edgev1.RequestContext{ClientIp: "198.51.100.1"}
	rcB := &edgev1.RequestContext{ClientIp: "198.51.100.2"}
	ctx := context.Background()
	if !p.allowUser(ctx, rcA, alice1) || !p.allowUser(ctx, rcB, alice2) {
		t.Fatal("alice refused within her burst")
	}
	if p.allowUser(ctx, rcB, alice1) {
		t.Fatal("alice allowed past her burst from another address")
	}
	for range 2 {
		if !p.allowUser(ctx, rcA, bob) {
			t.Fatal("bob refused because of alice's lockout")
		}
	}
	for range 10 {
		if !p.allowUser(ctx, rcA, &edgev1.Session{SessionId: "anon"}) {
			t.Fatal("a session without a user ID was refused by the per-user limiter")
		}
	}
	// Defaults apply when nothing is set.
	var q PEP
	if l := q.userLimiter(); l.perSecond != userRateLimitPerSecond || l.burst != userRateLimitBurst {
		t.Fatalf("default per-user limits %v/%v, want %v/%v", l.perSecond, l.burst, userRateLimitPerSecond, userRateLimitBurst)
	}
}

// TestUserLockoutEventAttribution covers section 8.3, FR-AUD-01 and IF-8:
// the per-user lockout event names the user as actor, the session record
// ID, the client address of the refused request, scope user, the
// operation and the per-user limits; per-IP lockouts of two addresses are
// attributed to each address.
func TestUserLockoutEventAttribution(t *testing.T) {
	e := lockoutEdge()
	sess := &edgev1.Session{SessionId: "01936f4e-7c3a-7b2d-8e4f-0123456789ab", User: &edgev1.User{UserId: "alice@example.test"}}
	e.userLockout(context.Background(), &edgev1.RequestContext{ClientIp: "203.0.113.9", RequestId: "req-u"}, sess)
	for _, addr := range []string{"192.0.2.1:1000", "192.0.2.2:1000"} {
		r := httptest.NewRequest(http.MethodGet, "https://portal.example.test/api/portal/v1/auth/start", nil)
		r.RemoteAddr = addr
		e.ipLockout(r)
	}
	evs := queuedEvents(t, e)
	if len(evs) != 3 {
		t.Fatalf("%d events, want 3", len(evs))
	}
	u := evs[0]
	if a := u["actor"].(map[string]any); a["type"] != "user" || a["id"] != "alice@example.test" {
		t.Errorf("actor %v, want the user", a)
	}
	if u["session_id"] != sess.GetSessionId() || u["request_id"] != "req-u" {
		t.Errorf("session_id %v request_id %v", u["session_id"], u["request_id"])
	}
	if src := u["source"].(map[string]any); src["ip"] != "203.0.113.9" {
		t.Errorf("source %v, want the refused request's address", src)
	}
	d := u["details"].(map[string]any)
	if d["scope"] != "user" || d["operation"] != "authorize" ||
		d["limit_per_second"] != float64(userRateLimitPerSecond) || d["burst"] != float64(userRateLimitBurst) {
		t.Errorf("details %v, want scope user, operation authorize and the per-user limits", d)
	}
	for i, want := range []string{"192.0.2.1", "192.0.2.2"} {
		ev := evs[i+1]
		if src := ev["source"].(map[string]any); src["ip"] != want {
			t.Errorf("per-IP event %d source %v, want %s", i, src, want)
		}
		if d := ev["details"].(map[string]any); d["scope"] != "client_ip" || d["limit_per_second"] != float64(rateLimitPerSecond) {
			t.Errorf("per-IP event %d details %v", i, d)
		}
	}
}

// TestEnrollmentLockoutAuditedOncePerWindow covers section 8.3, FR-CON-02,
// FR-AUD-01 and IF-8 (audit-cef-mapping.md section 3, system.lockout): a
// client that exhausts the per-IP limit of /enroll or /renew is refused
// with 429 and Retry-After, and exactly one system.lockout is written per
// lockout window, per endpoint and client address, with the client address
// as source and external actor; after the window a new lockout writes a
// new event, and the allowance recovers with the clock.
func TestEnrollmentLockoutAuditedOncePerWindow(t *testing.T) {
	e := lockoutEdge()
	now := time.Unix(1_800_000_000, 0)
	e.now = func() time.Time { return now }
	send := func(endpoint, addr string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "https://tunnel.example.test/enroll/v1/"+endpoint, strings.NewReader("{"))
		r.RemoteAddr = addr
		if endpoint == "renew" {
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{}}}
		}
		w := httptest.NewRecorder()
		e.serveTunnelHTTP(w, r)
		return w
	}
	lockOut := func(endpoint, addr string) int {
		t.Helper()
		refused := 0
		for range rateLimitBurst + 20 {
			w := send(endpoint, addr)
			switch w.Code {
			case http.StatusTooManyRequests:
				refused++
				if w.Header().Get("Retry-After") == "" {
					t.Fatal("429 without Retry-After")
				}
			case http.StatusBadRequest: // allowed, then refused as malformed
			default:
				t.Fatalf("status %d", w.Code)
			}
		}
		if refused < 20 {
			t.Fatalf("%d refusals, want the client locked out", refused)
		}
		return refused
	}
	lockOut("enroll", "192.0.2.77:5000")
	lockOut("renew", "192.0.2.77:5001")
	lockOut("enroll", "192.0.2.78:5000")
	now = now.Add(30 * time.Second) // refilled, still inside the window
	lockOut("enroll", "192.0.2.77:5000")

	evs := queuedEvents(t, e)
	if len(evs) != 3 {
		t.Fatalf("%d lockout events for four lockouts of three keys in one window, want 3", len(evs))
	}
	type key struct{ endpoint, ip string }
	seen := map[key]bool{}
	for _, ev := range evs {
		if ev["class"] != "system" || ev["action"] != "lockout" || ev["outcome"] != "failure" || ev["component"] != "dataplane" {
			t.Fatalf("event %v, want system.lockout from the data plane", ev)
		}
		src := ev["source"].(map[string]any)
		a := ev["actor"].(map[string]any)
		if a["type"] != "external" || a["id"] != src["ip"] {
			t.Errorf("actor %v, want the client address as external actor", a)
		}
		d := ev["details"].(map[string]any)
		if d["retry_after_s"] != float64(1) || d["attempts"] != float64(rateLimitBurst+1) {
			t.Errorf("details %v, want retry_after_s 1 and the %d failed attempts of the window (%d malformed, one refused)", d, rateLimitBurst+1, rateLimitBurst)
		}
		seen[key{d["endpoint"].(string), src["ip"].(string)}] = true
	}
	for _, k := range []key{{"enroll", "192.0.2.77"}, {"renew", "192.0.2.77"}, {"enroll", "192.0.2.78"}} {
		if !seen[k] {
			t.Errorf("no lockout event for %v", k)
		}
	}

	// A new window: the next lockout of the same client is audited again.
	now = now.Add(lockoutAuditWindow)
	lockOut("enroll", "192.0.2.77:5000")
	if n := len(queuedEvents(t, e)); n != 4 {
		t.Fatalf("%d events after a lockout in a new window, want 4", n)
	}
	// Recovery: after a full refill the client is served again.
	now = now.Add(time.Duration(rateLimitBurst/rateLimitPerSecond) * time.Second)
	if w := send("enroll", "192.0.2.77:5000"); w.Code != http.StatusBadRequest {
		t.Fatalf("after the refill: status %d, want the request to pass the limiter", w.Code)
	}
}

// TestEnrollmentLockoutAttemptsCountFailures covers FR-CON-02, FR-AUD-01
// and IF-8 (audit-cef-mapping.md section 3: attempts are the failures
// counted in the window): granted requests that succeed do not count,
// failed ones and refusals do, and a new window starts from zero.
func TestEnrollmentLockoutAttemptsCountFailures(t *testing.T) {
	var l rateLimiter
	now := time.Unix(1_800_000_000, 0)
	const key = "enroll:192.0.2.80"
	for i := range rateLimitBurst {
		if ok, _, _, _ := l.takeCounted(key, now, true); !ok {
			t.Fatalf("request %d refused inside the burst", i)
		}
		if i < 2 {
			l.fail(key, now)
		}
	}
	ok, _, lockStart, failures := l.takeCounted(key, now, true)
	if ok || !lockStart || failures != 3 {
		t.Fatalf("ok %v, lockStart %v, failures %d; want a lockout with 2 failures and the refusal", ok, lockStart, failures)
	}
	if _, _, lockStart, failures = l.takeCounted(key, now, true); lockStart || failures != 4 {
		t.Fatalf("second refusal: lockStart %v, failures %d; want no new lockout and 4", lockStart, failures)
	}
	now = now.Add(lockoutAuditWindow)
	l.fail(key, now)
	if _, _, _, failures = l.takeCounted(key, now, true); failures != 1 {
		t.Fatalf("failures %d in a new window after one failure, want 1", failures)
	}
}

// TestRemoteAuthorizeSharesUserDecisionLimit covers section 8.3 and
// FR-POL-01 for the remote channel's Access client (remote.go): the
// remote channel's Authorize takes from the same per-user allowance as the
// PEP's decisions for proxied applications, a refused Authorize answers
// ResourceExhausted after GetSession only (no AccessService.Authorize),
// and UserLockout is told once.
func TestRemoteAuthorizeSharesUserDecisionLimit(t *testing.T) {
	f := newDegradedFixture(t)
	f.pep.users.perSecond, f.pep.users.burst = 1, 2
	lockouts := 0
	f.pep.UserLockout = func(context.Context, *edgev1.RequestContext, *edgev1.Session) { lockouts++ }
	e := &Edge{auth: f.pep.Auth, pep: f.pep, logger: f.pep.Logger}
	va := verifiedAccess{AccessServiceClient: f.pep.Access, e: e}
	remoteAuthorize := func(ua string) error {
		_, err := va.Authorize(context.Background(), &edgev1.AuthorizeRequest{SessionToken: "alice-session-1",
			ApplicationId: degradedApp.GetApplicationId(), Context: &edgev1.RequestContext{ClientIp: "198.51.100.7", UserAgent: ua}})
		return err
	}

	// One proxied decision and one remote decision use the burst of 2.
	if _, err := f.authorize("alice-session-2", &edgev1.RequestContext{ClientIp: "198.51.100.7", UserAgent: "agent-proxy"}); err != nil {
		t.Fatalf("proxied decision within the burst: %v", err)
	}
	if err := remoteAuthorize("agent-remote-1"); err != nil {
		t.Fatalf("remote decision within the burst: %v", err)
	}
	before := f.calls.Load()
	if err := remoteAuthorize("agent-remote-2"); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("remote decision past the user's burst: %v, want ResourceExhausted", err)
	}
	if n := f.calls.Load() - before; n != 1 {
		t.Fatalf("%d control plane calls for a refused remote decision, want GetSession only", n)
	}
	if lockouts != 1 {
		t.Fatalf("UserLockout called %d times, want once", lockouts)
	}
	f.at(time.Second)
	if err := remoteAuthorize("agent-remote-3"); err != nil {
		t.Fatalf("remote decision after the refill: %v", err)
	}
}
