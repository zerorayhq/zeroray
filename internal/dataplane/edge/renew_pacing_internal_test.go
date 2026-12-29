package edge

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/timestamppb"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// recordingRenewals is an Access client that records when each RenewGrant
// call arrives and denies it, so a renewed entry is closed and no tick
// picks it again.
type recordingRenewals struct {
	edgev1.AccessServiceClient
	mu   sync.Mutex
	at   []time.Time
	jtis map[string]int
}

func (r *recordingRenewals) RenewGrant(_ context.Context, req *edgev1.RenewGrantRequest, _ ...grpc.CallOption) (*edgev1.RenewGrantResponse, error) {
	r.mu.Lock()
	r.at = append(r.at, time.Now())
	if r.jtis == nil {
		r.jtis = map[string]int{}
	}
	r.jtis[req.GetPreviousJti()]++
	r.mu.Unlock()
	return &edgev1.RenewGrantResponse{Decision: &edgev1.Decision{Outcome: &edgev1.Decision_Denial{Denial: &edgev1.Denial{
		Reason: edgev1.DenyReason_DENY_REASON_POLICY_DENIED, DecisionId: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a7d"}}}}, nil
}

func (r *recordingRenewals) calls() []time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]time.Time(nil), r.at...)
}

// pacingPEP is a PEP with n active entries whose grants were issued at
// iat with the given lifetime and renew_after offset.
func pacingPEP(t *testing.T, rec *recordingRenewals, now time.Time, groups ...struct {
	n          int
	iat        time.Time
	life, renw time.Duration
}) *PEP {
	t.Helper()
	p := &PEP{Access: rec, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), now: func() time.Time { return now },
		renewEvery: 200 * time.Millisecond}
	k := 0
	for _, g := range groups {
		for range g.n {
			k++
			key := entryKey{session: SessionKey(fmt.Sprintf("token-%d", k)), app: degradedApp.GetApplicationId()}
			e := p.entry(key, fmt.Sprintf("token-%d", k), degradedApp, &edgev1.Session{SessionId: fmt.Sprintf("s-%d", k)})
			e.ready = true
			e.grant = &edgev1.AccessGrant{
				Jti: fmt.Sprintf("jti-%d", k), IssuedAt: timestamppb.New(g.iat),
				ExpiresAt: timestamppb.New(g.iat.Add(g.life)), RenewAfter: timestamppb.New(g.iat.Add(g.renw)),
			}
			e.lastUsed = g.iat.Add(time.Second)
		}
	}
	return p
}

// waitIdle waits until no entry of p is renewing.
func waitIdle(t *testing.T, p *PEP) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		// Entries first, then each entry's lock: renew takes p.mu under
		// e.mu when it drops an entry.
		p.mu.Lock()
		all := make([]*grantEntry, 0, len(p.entries))
		for _, e := range p.entries {
			all = append(all, e)
		}
		p.mu.Unlock()
		busy := false
		for _, e := range all {
			e.mu.Lock()
			busy = busy || e.renewing
			e.mu.Unlock()
		}
		if !busy {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("renewals did not finish")
		}
		time.Sleep(time.Millisecond)
	}
}

// TestRenewalsPacedOverTick_NFR_PERF_03 covers ADR-0090 decision 2: 300
// grants due in the same tick no longer start 300 RenewGrant calls at once
// (the bursts of issue #409). One tick starts at most
// maxRenewalStartsPerTick of them, spread evenly over the tick, and the
// rest start in the following ticks, so every grant is renewed.
func TestRenewalsPacedOverTick_NFR_PERF_03(t *testing.T) {
	iat := time.Date(2026, 12, 29, 20, 1, 28, 0, time.UTC)
	now := iat.Add(4 * time.Minute) // renew_after reached, 60 s left
	rec := &recordingRenewals{}
	p := pacingPEP(t, rec, now, struct {
		n          int
		iat        time.Time
		life, renw time.Duration
	}{300, iat, 5 * time.Minute, 4 * time.Minute})

	p.renewDue(context.Background())
	waitIdle(t, p)
	first := rec.calls()
	if len(first) != maxRenewalStartsPerTick {
		t.Fatalf("one tick started %d renewals, want %d", len(first), maxRenewalStartsPerTick)
	}
	// Starts are spread over the tick: the first and the last are about a
	// tick apart, and no 10 ms slot holds more than a few.
	tick := p.renewTick()
	spread := first[len(first)-1].Sub(first[0])
	perSlot := map[int64]int{}
	peak := 0
	for _, at := range first {
		s := at.Sub(first[0]).Milliseconds() / 10
		perSlot[s]++
		peak = max(peak, perSlot[s])
	}
	t.Logf("tick %v: %d of 300 due renewals started over %v, peak %d per 10 ms slot (before: all 300 in the same instant)",
		tick, len(first), spread, peak)
	if spread < tick/2 {
		t.Errorf("starts spread over %v, want at least %v", spread, tick/2)
	}
	if peak > 10 {
		t.Errorf("peak %d starts per 10 ms, want at most 10", peak)
	}

	// The others stay due and start in later ticks; all are renewed once.
	for range 300/maxRenewalStartsPerTick - 1 {
		p.renewDue(context.Background())
		waitIdle(t, p)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.jtis) != 300 {
		t.Fatalf("%d grants renewed after 6 ticks, want 300", len(rec.jtis))
	}
	for jti, n := range rec.jtis {
		if n != 1 {
			t.Errorf("%s renewed %d times, want once", jti, n)
		}
	}
}

// TestUrgentRenewalsNotCapped_NFR_HA_02 covers ADR-0090 decision 2 and
// FR-POL-10: grants that expire within urgentRenewal (capped grants at
// their end, grants used in degraded mode past expiry) start their renewal
// in every tick regardless of maxRenewalStartsPerTick, so the degraded-mode
// limit and expiry still end them on time; the cap only delays grants with
// time left, earliest expiry first.
func TestUrgentRenewalsNotCapped_NFR_HA_02(t *testing.T) {
	iat := time.Date(2026, 12, 29, 20, 1, 28, 0, time.UTC)
	now := iat.Add(4 * time.Minute)
	type group = struct {
		n          int
		iat        time.Time
		life, renw time.Duration
	}
	rec := &recordingRenewals{}
	p := pacingPEP(t, rec, now,
		group{100, iat, 5 * time.Minute, 4 * time.Minute},                         // 60 s left
		group{70, now.Add(-30 * time.Second), 30 * time.Second, 30 * time.Second}, // capped, at its end
		group{10, iat.Add(-2 * time.Minute), 5 * time.Minute, 4 * time.Minute},    // expired 60 s ago (degraded)
	)
	p.renewDue(context.Background())
	waitIdle(t, p)
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if want := 70 + 10; len(rec.jtis) != want {
		t.Fatalf("%d renewals started, want %d (all urgent ones, which already exceed the cap)", len(rec.jtis), want)
	}
	for k := 1; k <= 100; k++ {
		if rec.jtis[fmt.Sprintf("jti-%d", k)] != 0 {
			t.Fatalf("jti-%d with 60 s left started although the urgent ones fill the tick", k)
		}
	}
}
