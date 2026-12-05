package edge

import (
	"context"
	"fmt"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// TestPEPGrantsPerClientContext covers section 7.5, section 8.4 and
// FR-CON-03 (#197, ADR-0077): a request from a new client context is
// re-authorized under its own grant, while the grant and the open streams
// of the session's other context stay usable. Alternating between the
// contexts afterwards costs no further decisions, so it never reaches the
// per-session decision limit.
func TestPEPGrantsPerClientContext(t *testing.T) {
	f := newDegradedFixture(t)
	rcA := &edgev1.RequestContext{ClientIp: "198.51.100.1", UserAgent: "test"}
	rcB := &edgev1.RequestContext{ClientIp: "198.51.100.2", UserAgent: "test"}
	gA, err := f.authorize("alice-token", rcA)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := gA.e.dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stream.Close() }()

	before := f.calls.Load()
	gB, err := f.authorize("alice-token", rcB)
	if err != nil {
		t.Fatal(err)
	}
	if n := f.calls.Load() - before; n == 0 {
		t.Fatal("a new client context was served without a decision")
	}
	if gB.e == gA.e || gB.e.grant.GetJti() == gA.e.grant.GetJti() {
		t.Fatal("the new client context shares the other context's grant")
	}
	if gA.e.streamCount() != 1 {
		t.Fatal("the other context's stream was closed")
	}
	if err := f.dial(gA); err != nil {
		t.Fatalf("the other context's grant no longer dials: %v", err)
	}

	before = f.calls.Load()
	for i := range 3 * rateLimitBurst {
		rc := rcA
		if i%2 == 1 {
			rc = rcB
		}
		g, err := f.authorize("alice-token", rc)
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		if err := f.dial(g); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	if n := f.calls.Load() - before; n != 0 {
		t.Fatalf("%d decision calls while alternating between authorized contexts, want 0", n)
	}
}

// TestPEPClientContextLimit covers ADR-0077: a session keeps grants for
// at most maxContextsPerApp client contexts per application; the next one
// drops the least recently used context with its streams.
func TestPEPClientContextLimit(t *testing.T) {
	f := newDegradedFixture(t)
	rc := func(i int) *edgev1.RequestContext {
		return &edgev1.RequestContext{ClientIp: fmt.Sprintf("198.51.100.%d", i+1), UserAgent: "test"}
	}
	grants := make([]*Grant, maxContextsPerApp+1)
	step := 0
	tick := func() { step++; f.at(time.Duration(step) * time.Second) }
	for i := range grants {
		if i == maxContextsPerApp {
			// Context 0 was used last, so context 1 is the oldest.
			tick()
			if _, err := f.authorize("alice-token", rc(0)); err != nil {
				t.Fatal(err)
			}
		}
		tick()
		g, err := f.authorize("alice-token", rc(i))
		if err != nil {
			t.Fatal(err)
		}
		grants[i] = g
	}
	for i, g := range grants {
		err := f.dial(g)
		if i == 1 {
			if err == nil {
				t.Fatal("the least recently used context was kept beyond the limit")
			}
			continue
		}
		if err != nil {
			t.Fatalf("context %d: %v", i, err)
		}
	}
	f.pep.mu.Lock()
	n := 0
	for _, ctxs := range f.pep.entries {
		n += len(ctxs)
	}
	f.pep.mu.Unlock()
	if n != maxContextsPerApp {
		t.Fatalf("%d grant entries, want %d", n, maxContextsPerApp)
	}
}

// TestPEPRevocationCoversAllClientContexts covers section 7.5 and
// FR-POL-07: a session revocation and a logout close the grants and
// streams of every client context of the session.
func TestPEPRevocationCoversAllClientContexts(t *testing.T) {
	for name, revoke := range map[string]func(*PEP){
		"revocation": func(p *PEP) {
			k := SessionKey("alice-token")
			p.ApplyRevocations([]*edgev1.Revocation{{Sequence: 1, Target: &edgev1.Revocation_SessionTokenSha256{SessionTokenSha256: k[:]}}})
		},
		"logout": func(p *PEP) { p.DropSession("alice-token") },
	} {
		t.Run(name, func(t *testing.T) {
			f := newDegradedFixture(t)
			var grants []*Grant
			for i := range 3 {
				g, err := f.authorize("alice-token", &edgev1.RequestContext{ClientIp: fmt.Sprintf("198.51.100.%d", i+1), UserAgent: "test"})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := g.e.dial(context.Background()); err != nil {
					t.Fatal(err)
				}
				grants = append(grants, g)
			}
			revoke(f.pep)
			for i, g := range grants {
				if g.e.streamCount() != 0 {
					t.Fatalf("context %d kept its streams", i)
				}
				if err := f.dial(g); err == nil {
					t.Fatalf("context %d still dials", i)
				}
			}
		})
	}
}

// TestPEPNewContextLockoutNamesSession covers section 8.3 and FR-AUD-01:
// when the decision limiter refuses a new client context of a session
// that holds grants from other contexts, the lockout names that session.
func TestPEPNewContextLockoutNamesSession(t *testing.T) {
	f := newDegradedFixture(t)
	var got []*edgev1.Session
	f.pep.Lockout = func(_ context.Context, _ *edgev1.RequestContext, s *edgev1.Session) { got = append(got, s) }
	if _, err := f.authorize("alice-token", &edgev1.RequestContext{ClientIp: "198.51.100.7", UserAgent: "agent-0"}); err != nil {
		t.Fatal(err)
	}
	for i := 1; len(got) == 0 && i < 10*rateLimitBurst; i++ {
		rc := &edgev1.RequestContext{ClientIp: "198.51.100.7", UserAgent: fmt.Sprintf("agent-%d", i)}
		if _, err := f.authorize("alice-token", rc); err != nil && status.Code(err) != codes.ResourceExhausted {
			t.Fatal(err)
		}
	}
	if len(got) != 1 || got[0].GetSessionId() != f.sess.GetSessionId() {
		t.Fatalf("lockout sessions %v, want the session %q once", got, f.sess.GetSessionId())
	}
}
