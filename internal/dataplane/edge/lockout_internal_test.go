package edge

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/zerorayhq/zeroray/api"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// TestRateLimiterLockoutAuditWindow covers section 8.3 ("lockout events
// are audited") and FR-AUD-01: the limiter reports the first refusal for a
// key, then at most one per lockoutAuditWindow, per key.
func TestRateLimiterLockoutAuditWindow(t *testing.T) {
	var l rateLimiter
	now := time.Unix(1_800_000_000, 0)
	drain := func() {
		t.Helper()
		for i := 0; ; i++ {
			ok, _, start := l.take("ip", now, true)
			if !ok {
				if start {
					t.Fatal("drain hit an audited refusal")
				}
				return
			}
			if i > rateLimitBurst {
				t.Fatal("bucket never empties")
			}
		}
	}
	for i := range rateLimitBurst {
		if ok, _, start := l.take("ip", now, true); !ok || start {
			t.Fatalf("request %d: ok=%v lockStart=%v, want granted", i, ok, start)
		}
	}
	if ok, _, start := l.take("ip", now, true); ok || !start {
		t.Fatalf("first refusal: ok=%v lockStart=%v, want refused and audited", ok, start)
	}
	for range 10 {
		if ok, _, start := l.take("ip", now, true); ok || start {
			t.Fatalf("later refusal: ok=%v lockStart=%v, want refused without an audit", ok, start)
		}
	}
	if ok, _, start := l.take("other", now, true); !ok || start {
		t.Fatal("another key shares the locked bucket")
	}
	// Refilled and drained again inside the window: no new audit.
	now = now.Add(lockoutAuditWindow - time.Second)
	drain()
	// Once the window has passed, the next refusal is audited again.
	now = now.Add(time.Second)
	for {
		ok, _, start := l.take("ip", now, true)
		if !ok {
			if !start {
				t.Fatal("refusal after the window is not audited")
			}
			break
		}
	}
}

// TestRateLimiterLockoutSteadyRate covers section 8.3 and FR-AUD-01: a
// client that paces itself just above the limit gets a token after every
// refill, and still produces at most one lockout per window, not one per
// refusal (merge request review of #110).
func TestRateLimiterLockoutSteadyRate(t *testing.T) {
	for _, rate := range []int{6, 10, 100} {
		t.Run(fmt.Sprintf("%d req/s", rate), func(t *testing.T) {
			var l rateLimiter
			start := time.Unix(1_800_000_000, 0)
			const span = 10 * time.Minute
			refused, audited := 0, 0
			step := time.Second / time.Duration(rate)
			for now := start; now.Before(start.Add(span)); now = now.Add(step) {
				ok, _, lock := l.take("ip", now, true)
				if !ok {
					refused++
				}
				if lock {
					audited++
				}
			}
			if refused == 0 {
				t.Fatal("never refused")
			}
			if max := int(span/lockoutAuditWindow) + 1; audited < 1 || audited > max {
				t.Fatalf("%d lockout events for %d refusals in %v, want 1 to %d", audited, refused, span, max)
			}
		})
	}
}

// TestRateLimiterUnauditedRefusals covers section 8.3: refusals taken
// without audit (enrollment, whose lockout class is still open on #110)
// never report a lockout and do not start the audit window.
func TestRateLimiterUnauditedRefusals(t *testing.T) {
	var l rateLimiter
	now := time.Unix(1_800_000_000, 0)
	for range rateLimitBurst + 10 {
		if _, _, start := l.take("ip", now, false); start {
			t.Fatal("unaudited refusal reported a lockout")
		}
	}
	if ok, _, start := l.take("ip", now, true); ok || !start {
		t.Fatalf("first audited refusal: ok=%v lockStart=%v, want refused and audited", ok, start)
	}
}

// TestIsResourceID covers FR-AUD-01: session_id in an audit event must be
// the session record ID (a canonical UUIDv7), never anything else.
func TestIsResourceID(t *testing.T) {
	for id, want := range map[string]bool{
		"01936f4e-7c3a-7b2d-8e4f-0123456789ab": true,
		"01936F4E-7C3A-7B2D-8E4F-0123456789AB": false,
		"6ba7b810-9dad-11d1-80b4-00c04fd430c8": false, // version 1
		"sess-1":                               false,
	} {
		if got := isResourceID(id); got != want {
			t.Errorf("isResourceID(%q) = %v, want %v", id, got, want)
		}
	}
}

// auditSchema compiles the IF-8 audit event schema the audit store
// validates against.
func auditSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	data, err := api.Schemas.ReadFile("schema/audit-event.json")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	c.AssertFormat()
	const url = "https://zeroray.dev/schema/audit-event.json"
	if err := c.AddResource(url, doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile(url)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// queuedEvents returns the audit events the reporter holds, each checked
// against the IF-8 schema.
func queuedEvents(t *testing.T, e *Edge) []map[string]any {
	t.Helper()
	schema := auditSchema(t)
	e.events.mu.Lock()
	defer e.events.mu.Unlock()
	var out []map[string]any
	for _, ev := range e.events.queue {
		raw := ev.GetAudit().GetEventJson()
		inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		if err := schema.Validate(inst); err != nil {
			t.Fatalf("lockout event violates IF-8: %v\n%s", err, raw)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

func lockoutEdge() *Edge {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	return &Edge{logger: log, replica: "dp-a", events: newEventReporter(nil, nil, log)}
}

// TestLockoutEventsConformToIF8 covers section 8.3, FR-AUD-01 and IF-8:
// per-IP and per-session lockout events validate against the audit event
// schema, with the replica as the system actor when no user is known and
// the user and session record ID otherwise.
func TestLockoutEventsConformToIF8(t *testing.T) {
	e := lockoutEdge()
	r := httptest.NewRequest("GET", "https://portal.example.test/api/portal/v1/auth/start", nil)
	r.RemoteAddr = "203.0.113.9:4711"
	r.Header.Set("User-Agent", strings.Repeat("a", 2000))
	e.ipLockout(r)
	sess := &edgev1.Session{SessionId: "01936f4e-7c3a-7b2d-8e4f-0123456789ab", User: &edgev1.User{UserId: "alice@example.test"}}
	e.sessionLockout(context.Background(), &edgev1.RequestContext{ClientIp: "2001:db8::1", RequestId: "req-1"}, sess)
	e.sessionLockout(context.Background(), &edgev1.RequestContext{ClientIp: "2001:db8::2"}, nil)

	evs := queuedEvents(t, e)
	if len(evs) != 3 {
		t.Fatalf("%d events queued, want 3", len(evs))
	}
	ip, s, anon := evs[0], evs[1], evs[2]
	if a := ip["actor"].(map[string]any); a["type"] != "system" || a["id"] != "dp-a" {
		t.Errorf("per-IP actor %v, want the replica as system actor", a)
	}
	if d := ip["details"].(map[string]any); d["scope"] != "client_ip" || d["path"] != "/api/portal/v1/auth/start" {
		t.Errorf("per-IP details %v", d)
	}
	if src := ip["source"].(map[string]any); src["ip"] != "203.0.113.9" || len(src["user_agent"].(string)) != 1024 {
		t.Errorf("per-IP source %v, want the client IP and a capped user agent", src)
	}
	if a := s["actor"].(map[string]any); a["type"] != "user" || a["id"] != "alice@example.test" {
		t.Errorf("session actor %v, want the user", a)
	}
	if s["session_id"] != sess.GetSessionId() || s["request_id"] != "req-1" {
		t.Errorf("session event session_id %v request_id %v", s["session_id"], s["request_id"])
	}
	if d := s["details"].(map[string]any); d["scope"] != "session" || d["operation"] != "authorize" || d["path"] != nil {
		t.Errorf("session details %v", d)
	}
	if a := anon["actor"].(map[string]any); a["type"] != "system" {
		t.Errorf("session lockout without a session: actor %v, want system", a)
	}
}

// TestPEPSessionLockoutHook covers section 8.3 and FR-AUD-01: the PEP
// calls its Lockout hook once when the per-session decision limiter starts
// refusing a session, with the session of the cached grant, and the
// refused requests fail with ResourceExhausted.
func TestPEPSessionLockoutHook(t *testing.T) {
	f := newDegradedFixture(t)
	var (
		mu    sync.Mutex
		calls []*edgev1.Session
	)
	f.pep.Lockout = func(_ context.Context, _ *edgev1.RequestContext, s *edgev1.Session) {
		mu.Lock()
		calls = append(calls, s)
		mu.Unlock()
	}
	exhausted := 0
	for i := range rateLimitBurst + 10 {
		// A new user agent every time is a new client context, so each
		// request needs a decision (section 7.5).
		rc := &edgev1.RequestContext{ClientIp: "198.51.100.7", UserAgent: fmt.Sprintf("agent-%d", i)}
		if _, err := f.authorize("alice-token", rc); status.Code(err) == codes.ResourceExhausted {
			exhausted++
		}
	}
	if exhausted == 0 {
		t.Fatal("the decision limiter never refused")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(calls) != 1 {
		t.Fatalf("Lockout called %d times for %d refusals, want once", len(calls), exhausted)
	}
	if calls[0].GetSessionId() != f.sess.GetSessionId() {
		t.Fatalf("Lockout got session %q, want %q", calls[0].GetSessionId(), f.sess.GetSessionId())
	}
}
