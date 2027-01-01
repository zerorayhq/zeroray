package main

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// TestPlanRenewalMinEarlyInterval_FR_CRT_05: early renewals of one process
// are at least minEarlyRenewalInterval apart, against a stream of forged
// switches (ADR-0094 decision 3.10, ADR-0095).
func TestPlanRenewalMinEarlyInterval_FR_CRT_05(t *testing.T) {
	now := time.Now()
	in := planInput{now: now, renewAfter: now.Add(20 * 24 * time.Hour), notAfter: now.Add(30 * 24 * time.Hour), switchDue: &now}
	if p := planRenewal(in); !p.early || p.wait != 0 {
		t.Fatalf("first early renewal: %+v, want due now", p)
	}
	in.lastEarly = now.Add(-time.Minute)
	if p := planRenewal(in); !p.early || p.wait != minEarlyRenewalInterval-time.Minute {
		t.Fatalf("second early renewal: %+v, want %s", p, minEarlyRenewalInterval-time.Minute)
	}
	in.lastEarly = now.Add(-minEarlyRenewalInterval - time.Minute)
	if p := planRenewal(in); !p.early || p.wait != 0 {
		t.Fatalf("after the interval: %+v, want due now", p)
	}
}

// TestPlanRenewalPendingBounded_FR_CRT_05: a pending renewal adds retries
// but never moves the regular or the early renewal later (ADR-0095).
func TestPlanRenewalPendingBounded_FR_CRT_05(t *testing.T) {
	now := time.Now()
	base := planInput{now: now, notAfter: now.Add(30 * 24 * time.Hour), pending: true, pendingRetry: 15 * time.Minute}
	for _, c := range []struct {
		name             string
		in               func(planInput) planInput
		wait             time.Duration
		retry, wantEarly bool
	}{
		{"renew_after sooner than the retry", func(i planInput) planInput { i.renewAfter = now.Add(5 * time.Minute); return i }, 5 * time.Minute, false, false},
		{"retry sooner than renew_after", func(i planInput) planInput { i.renewAfter = now.Add(time.Hour); return i }, 15 * time.Minute, true, false},
		{"switch due sooner than the retry", func(i planInput) planInput {
			i.renewAfter, i.switchDue = now.Add(time.Hour), ptr(now.Add(2*time.Minute))
			return i
		}, 2 * time.Minute, false, true},
		{"renew_after passed: a quarter of the time left", func(i planInput) planInput {
			i.renewAfter, i.notAfter, i.pendingRetry = now.Add(-time.Hour), now.Add(8*time.Hour), 6*time.Hour
			return i
		}, 2 * time.Hour, true, false},
		{"near expiry: the floor", func(i planInput) planInput {
			i.renewAfter, i.notAfter = now.Add(-time.Hour), now.Add(time.Minute)
			return i
		}, pendingRetryFloor, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := planRenewal(c.in(base))
			if p.wait != c.wait || p.retrying != c.retry || p.early != c.wantEarly || p.forever || p.stop {
				t.Fatalf("plan %+v, want wait %s retrying %v early %v", p, c.wait, c.retry, c.wantEarly)
			}
		})
	}
}

// TestPlanRenewalBlockedPendingExpiry_FR_CRT_05: blocked with a pending
// renewal, the loop wakes at the pending certificate's expiry so that the
// expired key is dropped; blocked without one, it stops (ADR-0095).
func TestPlanRenewalBlockedPendingExpiry_FR_CRT_05(t *testing.T) {
	now := time.Now()
	in := planInput{now: now, renewAfter: now.Add(-time.Hour), notAfter: now.Add(time.Hour), blocked: true,
		pending: true, pendingNotAfter: now.Add(3 * time.Hour), pendingRetry: pendingRetryMin}
	if p := planRenewal(in); !p.expiry || p.wait != 3*time.Hour || p.forever {
		t.Fatalf("blocked and pending: %+v, want a wait until the pending expiry", p)
	}
	in.pending = false
	if p := planRenewal(in); !p.stop {
		t.Fatalf("blocked: %+v, want stop", p)
	}
}

// TestWaitTrustSyncedFallback_FR_CRT_05: without a tunnel that delivered
// the trust state, a renewal waits at most trustSyncWait (one minute) and
// then goes ahead with a warning (ADR-0095 decision 4).
func TestWaitTrustSyncedFallback_FR_CRT_05(t *testing.T) {
	if trustSyncWait != time.Minute {
		t.Fatalf("trustSyncWait %s, want 1m", trustSyncWait)
	}
	var logs bytes.Buffer
	c := &ray{log: slog.New(slog.NewTextHandler(&logs, nil))}
	start := time.Now()
	c.waitTrustSynced(t.Context(), 300*time.Millisecond)
	if d := time.Since(start); d < 300*time.Millisecond || d > 5*time.Second {
		t.Fatalf("waited %s, want about 300ms", d)
	}
	if !strings.Contains(logs.String(), "renewing without a tunnel that delivered the data plane's trust state") {
		t.Fatalf("no warning: %s", logs.String())
	}
}

func ptr[T any](v T) *T { return &v }
