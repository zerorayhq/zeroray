package edge

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"sync/atomic"
	"testing"
	"time"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/policy/grant"
)

// TestDialReusesGrantVerification covers NFR-PERF-02 and IF-5
// access-grant.md section 3 (follow-up (c) of the !138 review): a dial with
// a live grant reuses the verification of that grant instead of running
// the shared verifier under the entry lock every time, and verifies again
// after the keys or the revocations changed, so a key rotated away still
// stops new streams at once.
func TestDialReusesGrantVerification(t *testing.T) {
	f := newDegradedFixture(t)
	keys := f.pep.Keys
	var calls atomic.Int32
	f.pep.Keys = func() []grant.Key { calls.Add(1); return keys() }
	rc := &edgev1.RequestContext{ClientIp: "198.51.100.7", UserAgent: "test"}
	g, err := f.authorize("alice-token", rc)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.dial(g); err != nil {
		t.Fatal(err)
	}
	base := calls.Load()
	for range 5 {
		if err := f.dial(g); err != nil {
			t.Fatal(err)
		}
	}
	if n := calls.Load() - base; n != 0 {
		t.Fatalf("verifier ran %d times for 5 dials with a verified live grant, want 0", n)
	}

	// A revocation batch, even an unrelated one, makes the entry verify again.
	f.pep.ApplyRevocations([]*edgev1.Revocation{{Target: &edgev1.Revocation_UserId{UserId: "someone-else"}}})
	if err := f.dial(g); err != nil {
		t.Fatal(err)
	}
	if calls.Load() == base {
		t.Fatal("no verification after a revocation batch")
	}

	// Keys rotated away by a configuration change stop new streams at once.
	f.pep.Keys = func() []grant.Key { calls.Add(1); return nil }
	f.pep.InvalidateVerifications()
	if err := f.dial(g); err == nil {
		t.Fatal("dial succeeded with a grant whose key is no longer configured")
	}
}

// TestRenewedGrantCtxMismatch covers IF-5 access-grant.md section 2.1 and
// section 7.5 (review note on !205): a renewed grant bound to another
// client context than the entry's is refused, and the entry is dropped
// with its streams.
func TestRenewedGrantCtxMismatch(t *testing.T) {
	f := newDegradedFixture(t)
	rc := &edgev1.RequestContext{ClientIp: "198.51.100.7", UserAgent: "test"}
	g, err := f.authorize("alice-token", rc)
	if err != nil {
		t.Fatal(err)
	}
	f.renewRC.Store(&edgev1.RequestContext{ClientIp: "198.51.100.99", UserAgent: "test"})
	f.pep.renew(context.Background(), g.e)
	g.e.mu.Lock()
	closed := g.e.closed
	g.e.mu.Unlock()
	if !closed {
		t.Fatal("entry kept a renewed grant bound to another client context")
	}
	if err := f.dial(g); err == nil {
		t.Fatal("dial succeeded after the renewed grant was refused")
	}
}

// TestVerifiedGrantKeyExpiry covers IF-5 access-grant.md section 3 (steps
// 3 and 4) and NFR-PERF-02 (review of !231): a cached verification ends
// when the grant's signing key stops being valid, even before the grant
// expires; another configured key that has expired does not switch the
// cache off.
func TestVerifiedGrantKeyExpiry(t *testing.T) {
	t.Run("signing key expires before the grant", func(t *testing.T) {
		f := newDegradedFixture(t)
		keys := f.pep.Keys
		f.pep.Keys = func() []grant.Key {
			ks := keys()
			ks[0].NotAfter = f.start.Add(time.Minute)
			return ks
		}
		rc := &edgev1.RequestContext{ClientIp: "198.51.100.7", UserAgent: "test"}
		g, err := f.authorize("alice-token", rc)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.dial(g); err != nil {
			t.Fatal(err)
		}
		// Past the key's validity and the verifier's skew, before the
		// grant's expiry.
		f.at(time.Minute + grant.Skew + time.Second)
		if err := f.dial(g); err == nil {
			t.Fatal("dial succeeded from a cached verification after the signing key expired")
		}
	})
	t.Run("unrelated expired key", func(t *testing.T) {
		f := newDegradedFixture(t)
		_, old, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		oldPub := old.Public().(ed25519.PublicKey)
		keys := f.pep.Keys
		var calls atomic.Int32
		f.pep.Keys = func() []grant.Key {
			calls.Add(1)
			return append(keys(), grant.Key{KID: grant.KeyID(oldPub), Public: oldPub,
				NotBefore: f.start.Add(-48 * time.Hour), NotAfter: f.start.Add(-time.Hour)})
		}
		rc := &edgev1.RequestContext{ClientIp: "198.51.100.7", UserAgent: "test"}
		g, err := f.authorize("alice-token", rc)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.dial(g); err != nil {
			t.Fatal(err)
		}
		base := calls.Load()
		if err := f.dial(g); err != nil {
			t.Fatal(err)
		}
		if n := calls.Load() - base; n != 0 {
			t.Fatalf("verifier ran %d times with an expired retired key configured, want 0", n)
		}
	})
}
