package policy

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// TestDecisionLatencyPDP is the evidence for NFR-PERF-03 at the decision
// point, not only the library: the p95 of complete Authorize calls stays
// under 10 ms for a 50-node policy. Each call resolves the session, reads
// the application and the policy from the store, evaluates, signs and
// records the grant and appends the audit record; webhook rules are
// excluded by the requirement. It runs on both stores, PostgreSQL as the
// runtime role, so the store round trips are part of the measurement
// (internal/policy TestDecisionLatency covers evaluation alone). With the
// race detector the times are only logged.
func TestDecisionLatencyPDP(t *testing.T) {
	forEachStore(t, func(t *testing.T, s Store) {
		h := newHarness(t, s)
		h.sessions.put(exToken, exampleSession(t))
		// any(24 user rules, 24 group rules, all(group grp-ops)) = 50
		// nodes; the matching rule comes last, so every rule is evaluated.
		var rules []string
		for i := range 24 {
			rules = append(rules, fmt.Sprintf(`{"rule":"user","idp":"%s","in":["nobody-%d"]}`, exIDP, i))
			rules = append(rules, groupRule(fmt.Sprintf("grp-none-%d", i)))
		}
		rules = append(rules, `{"all":[`+groupRule("grp-ops")+`]}`)
		pid := h.createPolicy(t, "Fifty nodes", KindPolicy, `{"any":[`+strings.Join(rules, ",")+`]}`)
		h.apps.put(app(exApp, "crm", pid))
		c := edgev1.NewAccessServiceClient(serve(t, h))
		ctx := context.Background()
		authorize := func() time.Duration {
			start := time.Now()
			r, err := c.Authorize(ctx, &edgev1.AuthorizeRequest{SessionToken: exToken, ApplicationId: exApp, Context: reqCtx()})
			took := time.Since(start)
			if err != nil || r.Decision.GetGrant() == nil {
				t.Fatalf("decision: %v %v", r, err)
			}
			return took
		}
		for range 20 { // warm up connections and the document cache
			authorize()
		}
		const runs = 300
		durations := make([]time.Duration, runs)
		for i := range durations {
			durations[i] = authorize()
		}
		slices.Sort(durations)
		p50, p95 := durations[runs/2], durations[runs*95/100]
		t.Logf("Authorize with a 50-node policy: p50 %v, p95 %v over %d decisions (limit p95 10 ms, NFR-PERF-03)", p50, p95, runs)
		if raceEnabled {
			t.Log("race detector on: the limit is checked only in builds without it")
			return
		}
		if p95 > 10*time.Millisecond {
			t.Fatalf("p95 decision time %v exceeds 10 ms (NFR-PERF-03)", p95)
		}
	})
}
