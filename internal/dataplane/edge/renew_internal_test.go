package edge

import (
	"context"
	"testing"
	"time"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// settleRenewal runs one renewal tick at the fixture clock and waits until
// a renewal it started has finished.
func settleRenewal(t *testing.T, f *degradedFixture, e *grantEntry) {
	t.Helper()
	f.pep.renewDue(context.Background())
	deadline := time.Now().Add(5 * time.Second)
	for {
		e.mu.Lock()
		busy := e.renewing
		e.mu.Unlock()
		if !busy {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("renewal did not finish")
		}
		time.Sleep(time.Millisecond)
	}
}

// TestCappedGrantRenewedOnceAtRenewAfter covers FR-POL-10 (ADR-0069
// decision 6, access-grant.md sections 2.3 and 4): the data plane never
// calls RenewGrant before a grant's renew_after. A capped grant, whose
// renew_after equals its expiry 30 seconds after issue, is renewed exactly
// once, at renew_after, although the session keeps using it; the renewal
// denies (the temporary grant ended) and the entry is closed, so there is
// no renewal loop in the grant's last minute.
func TestCappedGrantRenewedOnceAtRenewAfter(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(f *degradedFixture)
	}{
		{"renewal denied", func(f *degradedFixture) { f.renewDeny.Store(true) }},
		{"renewal fails with an answer", func(f *degradedFixture) { f.throttle.Store(true) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDegradedFixture(t)
			f.capped = 30 * time.Second
			rc := &edgev1.RequestContext{ClientIp: "198.51.100.7", UserAgent: "test"}
			g, err := f.authorize("alice-token", rc)
			if err != nil {
				t.Fatal(err)
			}
			if !g.e.grant.GetRenewAfter().AsTime().Equal(g.e.grant.GetExpiresAt().AsTime()) {
				t.Fatal("fixture grant is not capped")
			}
			tc.setup(f)
			for s := 1; s < 30; s++ {
				f.at(time.Duration(s) * time.Second)
				// The session keeps using the grant (a cache hit).
				if _, err := f.authorize("alice-token", rc); err != nil {
					t.Fatalf("at %d s: %v", s, err)
				}
				settleRenewal(t, f, g.e)
				if n := f.renews.Load(); n != 0 {
					t.Fatalf("at %d s: %d RenewGrant calls before renew_after, want 0", s, n)
				}
			}
			for s := 30; s <= 45; s++ {
				f.at(time.Duration(s) * time.Second)
				settleRenewal(t, f, g.e)
			}
			if n := f.renews.Load(); n != 1 {
				t.Fatalf("%d RenewGrant calls, want exactly 1 at renew_after", n)
			}
			g.e.mu.Lock()
			closed := g.e.closed
			g.e.mu.Unlock()
			if !closed {
				t.Fatal("entry kept after its capped grant expired and could not be renewed")
			}
		})
	}
}

// TestGrantNotRenewedBeforeRenewAfter covers FR-POL-10 for an uncapped
// grant (access-grant.md section 4): renewal starts at renew_after, never
// earlier, and the renewed grant replaces the old one.
func TestGrantNotRenewedBeforeRenewAfter(t *testing.T) {
	f := newDegradedFixture(t)
	rc := &edgev1.RequestContext{ClientIp: "198.51.100.7", UserAgent: "test"}
	g, err := f.authorize("alice-token", rc)
	if err != nil {
		t.Fatal(err)
	}
	old := g.e.grant.GetJti()
	f.at(time.Second)
	if _, err := f.authorize("alice-token", rc); err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Duration{2 * time.Minute, 3*time.Minute + 59*time.Second} {
		f.at(at)
		settleRenewal(t, f, g.e)
		if n := f.renews.Load(); n != 0 {
			t.Fatalf("at %v: %d RenewGrant calls before renew_after (4 min), want 0", at, n)
		}
	}
	f.at(4 * time.Minute)
	settleRenewal(t, f, g.e)
	if n := f.renews.Load(); n != 1 {
		t.Fatalf("%d RenewGrant calls at renew_after, want 1", n)
	}
	g.e.mu.Lock()
	renewed := g.e.grant.GetJti() != old
	g.e.mu.Unlock()
	if !renewed {
		t.Fatal("renewed grant did not replace the old one")
	}
}
