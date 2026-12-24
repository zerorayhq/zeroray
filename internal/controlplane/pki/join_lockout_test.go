package pki

import (
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

// TestJoinLockoutAuditedOncePerWindow covers section 8.3, FR-CON-02,
// FR-AUD-01 and IF-8 (audit-cef-mapping.md section 3, system.lockout): a
// client that exhausts the per-IP limit of /join is refused with 429, and
// exactly one system.lockout is written per lockout window and client IP,
// with the client IP as source and external actor, retry_after_s and the
// failed attempts of the window; after the window a new lockout writes a
// new event that counts only the new window's failures.
func TestJoinLockoutAuditedOncePerWindow(t *testing.T) {
	e := newEnv(t, func(c *Config, _ *Deps) { c.EnrollRate, c.EnrollBurst = 10*time.Second, 3 })
	join := func(ip string) error {
		_, err := e.s.Join(e.ctx, joinRequest("oset_invalid", "dataplane-0", newRayKeys(t)), ip)
		return err
	}
	lockOut := func(ip string) {
		t.Helper()
		refused := 0
		for range 10 {
			switch err := join(ip); problem.KindOf(err) {
			case problem.KindTooManyRequests:
				refused++
			case problem.KindUnauthenticated: // allowed, then refused as an invalid token
			default:
				t.Fatalf("join: %v", err)
			}
		}
		if refused != 7 {
			t.Fatalf("%d refusals, want 7 after a burst of 3", refused)
		}
	}
	lockouts := func() []map[string]any { return e.audit.find("lockout", "failure") }
	check := func(ev map[string]any, ip string, attempts float64) {
		t.Helper()
		if ev["class"] != "system" || ev["component"] != "controlplane" {
			t.Fatalf("event %v, want system.lockout from the control plane", ev)
		}
		a := ev["actor"].(map[string]any)
		if src := ev["source"].(map[string]any); src["ip"] != ip || a["type"] != "external" || a["id"] != ip {
			t.Errorf("actor %v, source %v, want %s as external actor and source", a, src, ip)
		}
		d := ev["details"].(map[string]any)
		if d["endpoint"] != "join" || d["retry_after_s"] != float64(10) || d["attempts"] != attempts {
			t.Errorf("details %v, want endpoint join, retry_after_s 10 and attempts %v", d, attempts)
		}
	}

	lockOut("198.51.100.9")
	if evs := lockouts(); len(evs) != 1 {
		t.Fatalf("%d lockout events for one lockout, want 1", len(evs))
	} else {
		check(evs[0], "198.51.100.9", 4) // three invalid tokens and the refusal
	}
	if !e.audit.hasReason("dataplane_join", "rate_limited") {
		t.Error("a refused join is not audited as a failed dataplane_join")
	}

	// Refilled but inside the window: no second event for the same client;
	// another client has its own lockout (an IPv4-mapped address is
	// audited in its IPv4 form).
	e.clock.Add(30 * time.Second)
	lockOut("198.51.100.9")
	lockOut("::ffff:198.51.100.10")
	evs := lockouts()
	if len(evs) != 2 {
		t.Fatalf("%d lockout events after three lockouts of two clients in one window, want 2", len(evs))
	}
	check(evs[1], "198.51.100.10", 4)

	// A new window: a new event, counting only its own failures.
	e.clock.Add(lockoutWindow)
	lockOut("198.51.100.9")
	if evs = lockouts(); len(evs) != 3 {
		t.Fatalf("%d lockout events after a lockout in a new window, want 3", len(evs))
	}
	check(evs[2], "198.51.100.9", 4)
}

// TestEnrollLockoutAuditedOncePerWindow covers section 8.3, FR-CON-02,
// FR-AUD-01 and IF-8 (audit-cef-mapping.md section 3, system.lockout) for
// the control plane's own per-IP limit of /enroll (ADR-0014 decision 8):
// with the default limit (one per 10 s, burst 5), a client sending one
// enrollment per second is refused by the control plane long before the
// data plane's looser limit, and exactly one system.lockout is written per
// 60 s window, from the control plane, with endpoint enroll, the request
// ID, and the failed attempts of the window.
func TestEnrollLockoutAuditedOncePerWindow(t *testing.T) {
	// The test environment raises the burst; restore the defaults.
	e := newEnv(t, func(c *Config, _ *Deps) { c.EnrollRate, c.EnrollBurst = 0, 0 })
	srv := e.s.EnrollmentServer()
	req := &edgev1.EnrollRequest{Token: "oset_invalid", ClientIp: "203.0.113.20", RequestId: "req-lockout-1"}
	lockouts := func() []map[string]any { return e.audit.find("lockout", "failure") }
	refused := 0
	for window := 1; window <= 3; window++ {
		for range 60 {
			switch _, err := srv.Enroll(e.ctx, req); status.Code(err) {
			case codes.ResourceExhausted:
				refused++
			case codes.Unauthenticated: // allowed, then refused as an invalid token
			default:
				t.Fatalf("enroll: %v", err)
			}
			e.clock.Add(time.Second)
		}
		if evs := lockouts(); len(evs) != window {
			t.Fatalf("%d lockout events after %d windows at 1 request per second, want %d", len(evs), window, window)
		}
	}
	if refused < 100 {
		t.Fatalf("%d refusals in 180 s at 1 request per second, want most of them refused", refused)
	}
	for i, ev := range lockouts() {
		if ev["class"] != "system" || ev["component"] != "controlplane" {
			t.Fatalf("event %v, want system.lockout from the control plane", ev)
		}
		a := ev["actor"].(map[string]any)
		if src := ev["source"].(map[string]any); src["ip"] != "203.0.113.20" || a["type"] != "external" || a["id"] != "203.0.113.20" {
			t.Errorf("actor %v, source %v, want the client IP as external actor and source", a, src)
		}
		if ev["request_id"] != "req-lockout-1" {
			t.Errorf("request_id %v, want the relayed request ID", ev["request_id"])
		}
		d := ev["details"].(map[string]any)
		// Five invalid tokens from the burst or the refill, then the refusal.
		if d["endpoint"] != "enroll" || d["attempts"] != float64(6) || d["retry_after_s"].(float64) < 1 {
			t.Errorf("event %d: details %v, want endpoint enroll, attempts 6 and retry_after_s >= 1", i, d)
		}
	}
}
