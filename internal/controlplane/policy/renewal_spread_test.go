package policy

import (
	"testing"
	"time"
)

// TestRenewAfterWindow_NFR_PERF_03 covers ADR-0090 decision 1 and
// access-grant.md sections 2.3 and 4: an uncapped grant's renew_after lies
// in (exp - 90 s, exp - 60 s], so the data plane still renews it at the
// latest 60 seconds before expiry; a capped grant's renew_after is its
// expiry (renewed at most once, at its end, FR-POL-10); renew_after is
// never before iat.
func TestRenewAfterWindow_NFR_PERF_03(t *testing.T) {
	iat := time.Date(2026, 12, 29, 20, 5, 28, 0, time.UTC)
	exp := iat.Add(5 * time.Minute)
	for _, tc := range []struct {
		name   string
		jitter time.Duration
		iat    time.Time
		exp    time.Time
		capped bool
		want   time.Time
	}{
		{"no jitter", 0, iat, exp, false, exp.Add(-60 * time.Second)},
		{"largest jitter", renewJitter - time.Nanosecond, iat, exp, false, exp.Add(-90*time.Second + time.Nanosecond)},
		{"jitter out of range is ignored", renewJitter, iat, exp, false, exp.Add(-60 * time.Second)},
		{"negative jitter is ignored", -time.Second, iat, exp, false, exp.Add(-60 * time.Second)},
		{"capped grant renews at its end", 10 * time.Second, iat, iat.Add(30 * time.Second), true, iat.Add(30 * time.Second)},
		{"never before iat", 10 * time.Second, iat, iat.Add(65 * time.Second), false, iat},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &PDP{jitter: func(n time.Duration) time.Duration {
				if n != renewJitter {
					t.Errorf("jitter window %v, want %v", n, renewJitter)
				}
				return tc.jitter
			}}
			if got := p.renewAfter(tc.iat, tc.exp, tc.capped); !got.Equal(tc.want) {
				t.Errorf("renew_after %v, want %v", got, tc.want)
			}
		})
	}
	// The default source stays inside the window.
	p := &PDP{}
	for range 10000 {
		ra := p.renewAfter(iat, exp, false)
		if ra.After(exp.Add(-renewBefore)) || !ra.After(exp.Add(-renewBefore-renewJitter)) {
			t.Fatalf("renew_after %v outside (exp-90s, exp-60s]", ra)
		}
	}
}

// TestRenewAfterSpreadsBursts_NFR_PERF_03 simulates the renewal waves of
// the three-node load test of issue #409: 1,330 grants issued in the same
// second come back for renewal. The data plane starts a renewal at the
// first one-second tick at or after renew_after, and the renewed grant's
// iat is that second (the PDP truncates iat to seconds). Without jitter
// every generation renews in one second; with ADR-0090's jitter the peak
// second of the first wave falls below a tenth of that, and later waves
// spread further instead of re-forming.
func TestRenewAfterSpreadsBursts_NFR_PERF_03(t *testing.T) {
	const grants, generations = 1330, 3
	start := time.Date(2026, 12, 29, 20, 1, 27, 0, time.UTC)
	simulate := func(p *PDP) []int {
		iats := make([]time.Time, grants)
		for i := range iats {
			iats[i] = start
		}
		var peaks []int
		for range generations {
			perSecond := map[int64]int{}
			for i, iat := range iats {
				ra := p.renewAfter(iat, iat.Add(5*time.Minute), false)
				tick := ra.Truncate(time.Second)
				if tick.Before(ra) {
					tick = tick.Add(time.Second)
				}
				perSecond[tick.Unix()]++
				iats[i] = tick
			}
			peak := 0
			for _, n := range perSecond {
				peak = max(peak, n)
			}
			peaks = append(peaks, peak)
		}
		return peaks
	}
	before := simulate(&PDP{jitter: func(time.Duration) time.Duration { return 0 }})
	after := simulate(&PDP{})
	t.Logf("peak renewals per second by generation: without jitter %v, with jitter %v", before, after)
	for g := range generations {
		if before[g] != grants {
			t.Errorf("generation %d without jitter: peak %d, want %d (the burst of #409)", g+1, before[g], grants)
		}
		// 1,330 over 30 one-second slots is about 44 per second; 133
		// leaves a wide margin for randomness.
		if after[g] > grants/10 {
			t.Errorf("generation %d with jitter: peak %d per second, want at most %d", g+1, after[g], grants/10)
		}
	}
}
