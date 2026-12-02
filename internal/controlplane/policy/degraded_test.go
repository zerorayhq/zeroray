package policy

import (
	"context"
	"testing"
	"time"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/policy/grant"
)

// TestGrantDegradedGrace_NFR_HA_02: every issued grant carries the dgr claim from
// the grant_degraded_grace setting, read per grant (default 300 s, 0
// allowed, invalid values issue 0); a verifier accepts the grant in its
// grace period only when it may use grace (ADR-0042, access-grant.md
// section 2.3; NFR-HA-02).
func TestGrantDegradedGrace_NFR_HA_02(t *testing.T) {
	h := newHarness(t, nil)
	h.seedExamples(t)
	c := edgev1.NewAccessServiceClient(serve(t, h))
	v := &grant.Verifier{Keys: h.signer.keys(), ExpectedGroup: func(app string) (string, bool) { return exGroup, app == exApp }}
	setting := time.Duration(-1) // -1: keep the default reader
	issue := func() (*edgev1.AccessGrant, *grant.Claims) {
		t.Helper()
		g := authorize(t, c, exToken, exApp).GetGrant()
		if g == nil {
			t.Fatal("denied")
		}
		cl, err := v.Verify(g.Token, h.clock.Now())
		if err != nil || cl.DGR == nil {
			t.Fatalf("claims %+v, %v", cl, err)
		}
		return g, cl
	}
	for _, tc := range []struct {
		name    string
		setting time.Duration
		want    time.Duration
	}{
		{"default", -1, 300 * time.Second},
		{"changed without restart", 120 * time.Second, 120 * time.Second},
		{"zero", 0, 0},
		{"too long", 301 * time.Second, 0},
		{"negative", -2 * time.Second, 0},
		{"fraction", 1500 * time.Millisecond, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setting = tc.setting
			if tc.setting != -1 {
				h.svc.pdp.degradedGrace = func() time.Duration { return setting }
			}
			g, cl := issue()
			if *cl.DGR != tc.want {
				t.Fatalf("dgr %v, want %v", *cl.DGR, tc.want)
			}
			inGrace := g.ExpiresAt.AsTime().Add(grant.Skew + time.Second)
			v.AllowGrace = nil
			if _, err := v.Verify(g.Token, inGrace); err == nil {
				t.Fatal("grace used by a verifier that may not")
			}
			v.AllowGrace = func(*grant.Claims) bool { return true }
			cl, err := v.Verify(g.Token, inGrace)
			if tc.want == 0 {
				if err == nil {
					t.Fatal("grace with dgr 0")
				}
				return
			}
			if err != nil || !cl.Grace {
				t.Fatalf("in grace period: %+v %v", cl, err)
			}
		})
	}
}

// TestRevocationRetentionCoversGrace_FR_POL_07: a jti revocation is kept until exp +
// 330 s and a scope revocation until revoked_at + 630 s, so revocations
// still apply to grants in their grace period (ADR-0042 point 3).
func TestRevocationRetentionCoversGrace_FR_POL_07(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	exp := h.clock.Now().Add(5 * time.Minute)
	if err := h.svc.Revoker().RevokeGrant(ctx, newAppID(), exp, edgev1.RevocationReason_REVOCATION_REASON_WEBHOOK_DENY); err != nil {
		t.Fatal(err)
	}
	if err := h.svc.Revoker().RevokeUser(ctx, "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a70", "user_changed"); err != nil {
		t.Fatal(err)
	}
	act, _ := h.store.ActiveRevocations(ctx, h.clock.Now())
	if len(act) != 2 {
		t.Fatalf("revocations %+v", act)
	}
	for _, r := range act {
		var want time.Time
		switch r.Kind {
		case TargetGrant:
			want = exp.Add(330 * time.Second)
		default:
			want = r.RevokedAt.Add(630 * time.Second)
		}
		if r.KeepUntil == nil || !r.KeepUntil.Equal(want) {
			t.Errorf("%s keep_until %v, want %v", r.Kind, r.KeepUntil, want)
		}
	}
}
