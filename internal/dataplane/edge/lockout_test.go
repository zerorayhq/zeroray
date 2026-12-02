package edge_test

import (
	"encoding/json"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zerorayhq/zeroray/internal/dataplane/edge"
)

// TestLoginRateLimitLockoutAudited covers section 8.3 ("lockout events are
// audited") and FR-AUD-01: a client that exhausts the per-IP login rate
// limit produces one auth.lockout audit event with its address, however
// many requests it keeps sending within the audit window, and a new event
// once it is locked out again after the window.
func TestLoginRateLimitLockoutAudited(t *testing.T) {
	sink := &auditSink{}
	h := newHarness(t, withTrustedLoopback(), func(h *harness, _ *edge.Options) { sink.install(h.api) })
	var clock atomic.Int64
	clock.Store(time.Now().UnixNano())
	h.edge.SetClock(func() time.Time { return time.Unix(0, clock.Load()) })
	c := h.proxyClient("203.0.113.9")
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	lockOut := func() {
		t.Helper()
		refused := 0
		for range 60 {
			if resp, _ := get(t, c, "https://"+portalHost+"/api/portal/v1/auth/start"); resp.StatusCode == http.StatusTooManyRequests {
				refused++
			}
		}
		if refused < 20 {
			t.Fatalf("%d of 60 requests refused, want the rate limit to lock the client out", refused)
		}
	}
	lockOut()
	waitFor(t, 5*time.Second, func() bool { return sink.has(`"action":"lockout"`) })

	clock.Add(int64(30 * time.Second)) // refilled, but inside the window
	lockOut()
	clock.Add(int64(30 * time.Second)) // the window has passed
	lockOut()
	waitFor(t, 5*time.Second, func() bool { return sink.count(`"action":"lockout"`) >= 2 })
	time.Sleep(200 * time.Millisecond)
	if n := sink.count(`"action":"lockout"`); n != 2 {
		t.Fatalf("%d lockout events for three lockouts in two windows, want 2", n)
	}

	sink.mu.Lock()
	var ev struct {
		Class, Outcome, Component string
		Actor                     struct{ Type, ID string }
		Source                    struct{ IP string }
		Details                   struct {
			Scope, Path string
		}
	}
	for _, r := range sink.records {
		if err := json.Unmarshal(r.GetEventJson(), &ev); err == nil && ev.Class == "auth" {
			break
		}
	}
	sink.mu.Unlock()
	if ev.Class != "auth" || ev.Outcome != "failure" || ev.Component != "dataplane" || ev.Actor.Type != "system" || ev.Actor.ID == "" {
		t.Fatalf("lockout event %+v", ev)
	}
	if ev.Source.IP != "203.0.113.9" || ev.Details.Scope != "client_ip" || ev.Details.Path != "/api/portal/v1/auth/start" {
		t.Fatalf("lockout event %+v, want the PROXY client address, scope client_ip and the login start path", ev)
	}
}

// TestRemoteLaunchRateLimitLockoutAudited covers section 8.3 and
// FR-AUD-01 for the remote launch limiter: hammering the IF-7 endpoint is
// refused per client IP and audited once, with the endpoint path.
func TestRemoteLaunchRateLimitLockoutAudited(t *testing.T) {
	sink := &auditSink{}
	h := newHarness(t, func(h *harness, _ *edge.Options) { sink.install(h.api) })
	frozen := time.Now()
	h.edge.SetClock(func() time.Time { return frozen })
	refused := 0
	for range 40 {
		if _, code, _ := h.dialRemote(telnetID, "https://"+portalHost, ""); code == http.StatusTooManyRequests {
			refused++
		}
	}
	if refused == 0 {
		t.Fatal("remote launch never rate limited")
	}
	waitFor(t, 5*time.Second, func() bool { return sink.has(`"path":"/remote/v1/connect"`) })
	time.Sleep(200 * time.Millisecond)
	if n := sink.count(`"action":"lockout"`); n != 1 {
		t.Fatalf("%d lockout events for %d refused launches, want 1", n, refused)
	}
}
