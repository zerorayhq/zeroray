package policy

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/zerorayhq/zeroray/internal/contracts"
)

const (
	whE1   = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e1b01"
	whE2   = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e1b02"
	whDec  = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e1b03"
	whSubj = "subject-1"
	whDel  = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e1b04"
	whG1   = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e1c01"
	whG2   = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e1c02"
	whG3   = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e1c03"
	whG4   = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e1c04"
	// Inputs digests of two request contexts.
	whIn1 = "1111111111111111111111111111111111111111111111111111111111111111"
	whIn2 = "2222222222222222222222222222222222222222222222222222222222222222"
)

// TestWebhookStore is the conformance test of the webhook tables both
// stores pass (FR-POL-05 verdict cache and push correlation, FR-POL-07
// grants of a user, ADR-0036).
func TestWebhookStore(t *testing.T) {
	forEachStore(t, func(t *testing.T, s Store) {
		ctx := context.Background()
		now := time.Now().UTC().Truncate(time.Millisecond)
		e := EndpointRecord{ID: whE1, Name: "Risk", URL: "https://risk.example.test/v", HMACSecret: []byte("sealed"),
			TimeoutMS: 3000, DefaultTTLSeconds: 300, InboundAuth: "hmac", Revision: 1, CreatedAt: now, UpdatedAt: now, UpdatedBy: "x"}
		if err := s.CreateEndpoint(ctx, e); err != nil {
			t.Fatal(err)
		}
		dup := e
		dup.ID, dup.Name = whE2, "risk"
		if err := s.CreateEndpoint(ctx, dup); !errors.Is(err, ErrNameTaken) {
			t.Fatalf("case-insensitive name conflict: %v", err)
		}
		dup.Name = "Other"
		if err := s.CreateEndpoint(ctx, dup); err != nil {
			t.Fatal(err)
		}
		if l, _ := s.ListEndpoints(ctx, whE1, 10); len(l) != 1 || l[0].ID != whE2 {
			t.Fatalf("list after: %v", l)
		}
		if err := s.SetEndpointHealth(ctx, whE1, now, "boom"); err != nil {
			t.Fatal(err)
		}
		up := e
		up.Revision, up.TimeoutMS = 2, 5000
		if err := s.UpdateEndpoint(ctx, up); err != nil {
			t.Fatal(err)
		}
		if err := s.UpdateEndpoint(ctx, up); !errors.Is(err, ErrRevisionMismatch) {
			t.Fatalf("stale update: %v", err)
		}
		got, err := s.GetEndpoint(ctx, whE1)
		if err != nil || got.TimeoutMS != 5000 || got.LastError != "boom" || got.LastErrorAt == nil || string(got.HMACSecret) != "sealed" {
			t.Fatalf("get: %+v %v", got, err)
		}

		// Verdict cache: one claim per user, endpoint and inputs, a push
		// wins over the call that finishes later.
		pending := VerdictRecord{EndpointID: whE1, IDPID: exIDP, Subject: whSubj, InputsDigest: whIn1, State: StatePending, ExpiresAt: now.Add(10 * time.Second), UpdatedAt: now}
		if ok, err := s.ClaimCall(ctx, pending, now); !ok || err != nil {
			t.Fatalf("first claim: %v %v", ok, err)
		}
		if ok, _ := s.ClaimCall(ctx, pending, now); ok {
			t.Fatal("second claim while pending")
		}
		// Other inputs of the same user have a claim of their own (#273).
		other := pending
		other.InputsDigest = whIn2
		if ok, err := s.ClaimCall(ctx, other, now); !ok || err != nil {
			t.Fatalf("claim for other inputs: %v %v", ok, err)
		}
		if err := s.PutVerdict(ctx, VerdictRecord{EndpointID: whE1, IDPID: exIDP, Subject: whSubj, InputsDigest: whIn1, State: StateDeny, Reason: "pushed", ExpiresAt: now.Add(time.Minute), UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
		if ok, _ := s.FinishCall(ctx, VerdictRecord{EndpointID: whE1, IDPID: exIDP, Subject: whSubj, InputsDigest: whIn1, State: StateAllow, ExpiresAt: now.Add(time.Minute), UpdatedAt: now}, now); ok {
			t.Fatal("call finished over a pushed verdict")
		}
		vs, err := s.Verdicts(ctx, exIDP, whSubj, whIn1, []string{whE1, whE2}, now)
		if err != nil || len(vs) != 1 || vs[0].State != StateDeny || vs[0].Reason != "pushed" || vs[0].InputsDigest != whIn1 {
			t.Fatalf("verdicts: %v %v", vs, err)
		}
		if vs, _ := s.Verdicts(ctx, exIDP, whSubj, whIn2, []string{whE1}, now); len(vs) != 1 || vs[0].State != StatePending {
			t.Fatalf("verdicts of other inputs: %v", vs)
		}
		if vs, _ := s.Verdicts(ctx, exIDP, whSubj, strings.Repeat("3", 64), []string{whE1}, now); len(vs) != 0 {
			t.Fatalf("verdict of other inputs returned: %v", vs)
		}
		if vs, _ := s.Verdicts(ctx, exIDP, whSubj, whIn1, []string{whE1}, now.Add(2*time.Minute)); len(vs) != 0 {
			t.Fatalf("expired verdict returned: %v", vs)
		}
		// A newer claim after the old one expired: the old call's late
		// outcome must not replace it, the newer call's outcome does.
		later := now.Add(2 * time.Minute)
		newer := pending
		newer.ExpiresAt, newer.UpdatedAt = later.Add(10*time.Second), later
		if ok, _ := s.ClaimCall(ctx, newer, later); !ok {
			t.Fatal("claim over an expired verdict")
		}
		late := VerdictRecord{EndpointID: whE1, IDPID: exIDP, Subject: whSubj, InputsDigest: whIn1, State: StateError, Reason: "late", ExpiresAt: later.Add(30 * time.Second), UpdatedAt: later}
		if ok, _ := s.FinishCall(ctx, late, now); ok {
			t.Fatal("an expired call finished over a newer claim")
		}
		if ok, err := s.FinishCall(ctx, late, later); !ok || err != nil {
			t.Fatalf("finish of the current claim: %v %v", ok, err)
		}
		if err := s.PutVerdict(ctx, VerdictRecord{EndpointID: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e1bff", IDPID: exIDP, Subject: whSubj, InputsDigest: whIn1, State: StateAllow, ExpiresAt: now.Add(time.Minute), UpdatedAt: now}); err == nil {
			t.Fatal("verdict for unknown endpoint")
		}

		// Decisions and delivery IDs.
		if err := s.InsertWebhookDecision(ctx, WebhookDecision{DecisionID: whDec, EndpointID: whE1, IDPID: exIDP, Subject: whSubj, InputsDigest: whIn1, ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		if d, err := s.GetWebhookDecision(ctx, whDec, now); err != nil || d.Subject != whSubj || d.EndpointID != whE1 || d.InputsDigest != whIn1 {
			t.Fatalf("decision: %+v %v", d, err)
		}
		if _, err := s.GetWebhookDecision(ctx, whDec, now.Add(2*time.Hour)); !errors.Is(err, contracts.ErrNotFound) {
			t.Fatalf("expired decision: %v", err)
		}
		if ok, _ := s.RecordDelivery(ctx, whE1, whDel, now); !ok {
			t.Fatal("first delivery")
		}
		if ok, _ := s.RecordDelivery(ctx, whE1, whDel, now); ok {
			t.Fatal("replayed delivery accepted")
		}
		if ok, _ := s.RecordDelivery(ctx, whE2, whDel, now); !ok {
			t.Fatal("delivery IDs are per endpoint")
		}

		// Grants of a user.
		sec := now.Truncate(time.Second)
		for _, g := range []GrantRecord{
			{JTI: whG1, SessionID: pA, UserID: pB, ApplicationID: exApp, RayGroupID: exGroup, Ctx: "c", IssuedAt: sec, ExpiresAt: sec.Add(5 * time.Minute), IDPID: exIDP, Subject: whSubj},
			{JTI: whG2, SessionID: pA, UserID: pB, ApplicationID: exApp, RayGroupID: exGroup, Ctx: "c", IssuedAt: sec, ExpiresAt: sec.Add(-time.Minute), IDPID: exIDP, Subject: whSubj},
			{JTI: whG3, SessionID: pA, UserID: pB, ApplicationID: exApp, RayGroupID: exGroup, Ctx: "c", IssuedAt: sec, ExpiresAt: sec.Add(5 * time.Minute), IDPID: exIDP, Subject: "other"},
			{JTI: whG4, SessionID: pA, UserID: pB, ApplicationID: exApp, RayGroupID: exGroup, Ctx: "c", IssuedAt: sec, ExpiresAt: sec.Add(5 * time.Minute)},
		} {
			if err := s.InsertGrant(ctx, g); err != nil {
				t.Fatal(err)
			}
		}
		gs, err := s.UnexpiredGrants(ctx, exIDP, whSubj, []string{exApp}, now)
		if err != nil || len(gs) != 1 || gs[0].JTI != whG1 {
			t.Fatalf("unexpired grants: %v %v", gs, err)
		}
		if g, _ := s.GetGrant(ctx, whG4); g.IDPID != "" || g.Subject != "" {
			t.Fatalf("grant without identity: %+v", g)
		}

		// Pruning and cascading delete.
		if err := s.PruneWebhooks(ctx, now.Add(2*time.Hour)); err != nil {
			t.Fatal(err)
		}
		if ok, _ := s.RecordDelivery(ctx, whE1, whDel, now.Add(2*time.Hour)); !ok {
			t.Fatal("delivery ID kept past the replay window")
		}
		if err := s.DeleteEndpoint(ctx, whE1, 1); !errors.Is(err, ErrRevisionMismatch) {
			t.Fatalf("stale delete: %v", err)
		}
		if err := s.DeleteEndpoint(ctx, whE1, 2); err != nil {
			t.Fatal(err)
		}
		if _, err := s.GetEndpoint(ctx, whE1); !errors.Is(err, contracts.ErrNotFound) {
			t.Fatalf("deleted endpoint: %v", err)
		}
		if vs, _ := s.Verdicts(ctx, exIDP, whSubj, whIn1, []string{whE1}, now); len(vs) != 0 {
			t.Fatalf("verdicts of deleted endpoint: %v", vs)
		}
	})
}

// TestWebhookStoreUserVerdictsAndSingleUse covers verdicts pushed by user
// across request inputs and the single-use verdicts of ttl 0 on both
// stores (FR-POL-05, issues #273 and #274, ADR-0036 amendment of
// 2026-12-10).
func TestWebhookStoreUserVerdictsAndSingleUse(t *testing.T) {
	forEachStore(t, func(t *testing.T, s Store) {
		ctx := context.Background()
		now := time.Now().UTC().Truncate(time.Millisecond)
		if err := s.CreateEndpoint(ctx, EndpointRecord{ID: whE1, Name: "Risk", URL: "https://risk.example.test/v", HMACSecret: []byte("sealed"),
			TimeoutMS: 3000, DefaultTTLSeconds: 300, InboundAuth: "hmac", Revision: 1, CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
		row := func(in, state string, at time.Time) VerdictRecord {
			return VerdictRecord{EndpointID: whE1, IDPID: exIDP, Subject: whSubj, InputsDigest: in, State: state, ExpiresAt: at.Add(time.Minute), UpdatedAt: at}
		}
		get := func(in string, at time.Time) []VerdictRecord {
			t.Helper()
			vs, err := s.Verdicts(ctx, exIDP, whSubj, in, []string{whE1}, at)
			if err != nil {
				t.Fatal(err)
			}
			return vs
		}
		if err := s.PutVerdict(ctx, row(whIn1, StateAllow, now)); err != nil {
			t.Fatal(err)
		}
		if err := s.PutVerdict(ctx, row(whIn2, StateAllow, now)); err != nil {
			t.Fatal(err)
		}

		// A deny pushed by user replaces every cached verdict of the user and
		// also holds for inputs not seen before.
		t1 := now.Add(time.Second)
		if err := s.PutUserVerdict(ctx, row("", StateDeny, t1), t1); err != nil {
			t.Fatal(err)
		}
		for _, in := range []string{whIn1, whIn2} {
			vs := get(in, t1)
			if len(vs) != 2 || vs[0].State != StateDeny || vs[1].State != StateDeny {
				t.Fatalf("inputs %s after a user deny: %+v", in[:4], vs)
			}
		}
		if vs := get(strings.Repeat("3", 64), t1); len(vs) != 1 || vs[0].InputsDigest != "" || vs[0].State != StateDeny {
			t.Fatalf("new inputs after a user deny: %+v", vs)
		}

		// An allow pushed by user lifts the user-wide deny and replaces the
		// cached verdicts, but creates no user-wide allow.
		t2 := now.Add(2 * time.Second)
		if err := s.PutUserVerdict(ctx, row("", StateAllow, t2), t2); err != nil {
			t.Fatal(err)
		}
		if vs := get(whIn1, t2); len(vs) != 1 || vs[0].State != StateAllow || vs[0].InputsDigest != whIn1 {
			t.Fatalf("cached inputs after a user allow: %+v", vs)
		}
		if vs := get(strings.Repeat("3", 64), t2); len(vs) != 0 {
			t.Fatalf("new inputs after a user allow: %+v", vs)
		}

		// A single-use verdict is consumed once.
		t3 := now.Add(3 * time.Second)
		once := row(whIn1, StateAllow, t3)
		once.SingleUse = true
		if err := s.PutVerdict(ctx, once); err != nil {
			t.Fatal(err)
		}
		vs := get(whIn1, t3)
		if len(vs) != 1 || !vs[0].SingleUse {
			t.Fatalf("single-use verdict: %+v", vs)
		}
		stale := vs[0]
		stale.UpdatedAt = t2
		if ok, err := s.ConsumeVerdict(ctx, stale); ok || err != nil {
			t.Fatalf("consumed with another updated_at: %v %v", ok, err)
		}
		if ok, err := s.ConsumeVerdict(ctx, vs[0]); !ok || err != nil {
			t.Fatalf("first consume: %v %v", ok, err)
		}
		if ok, _ := s.ConsumeVerdict(ctx, vs[0]); ok {
			t.Fatal("single-use verdict consumed twice")
		}
		if vs := get(whIn1, t3); len(vs) != 0 {
			t.Fatalf("single-use verdict after consume: %+v", vs)
		}
		if ok, _ := s.ConsumeVerdict(ctx, row(whIn2, StateAllow, t2)); ok {
			t.Fatal("cached verdict consumed")
		}
		// An allow pushed by user leaves inputs the external system has not
		// judged yet (a call in flight, a failed call) as they are, and the
		// call in flight still finishes (review of #285, B1).
		whIn3, whIn4 := strings.Repeat("4", 64), strings.Repeat("5", 64)
		tp := now.Add(3500 * time.Millisecond)
		inFlight := row(whIn3, StatePending, tp)
		if ok, err := s.ClaimCall(ctx, inFlight, tp); !ok || err != nil {
			t.Fatalf("claim: %v %v", ok, err)
		}
		if err := s.PutVerdict(ctx, row(whIn4, StateError, tp)); err != nil {
			t.Fatal(err)
		}
		ta := tp.Add(100 * time.Millisecond)
		if err := s.PutUserVerdict(ctx, row("", StateAllow, ta), ta); err != nil {
			t.Fatal(err)
		}
		if vs := get(whIn3, ta); len(vs) != 1 || vs[0].State != StatePending {
			t.Fatalf("call in flight after a user allow: %+v", vs)
		}
		if vs := get(whIn4, ta); len(vs) != 1 || vs[0].State != StateError {
			t.Fatalf("failed call after a user allow: %+v", vs)
		}
		if ok, err := s.FinishCall(ctx, row(whIn3, StateDeny, ta), tp); !ok || err != nil {
			t.Fatalf("finish after a user allow: %v %v", ok, err)
		}
		if vs := get(whIn3, ta); len(vs) != 1 || vs[0].State != StateDeny {
			t.Fatalf("own answer after a user allow: %+v", vs)
		}
		// A deny pushed by user replaces calls in flight too (fail closed).
		tq := ta.Add(100 * time.Millisecond)
		if err := s.PutVerdict(ctx, row(whIn3, StatePending, tq)); err != nil {
			t.Fatal(err)
		}
		if err := s.PutUserVerdict(ctx, row("", StateDeny, tq.Add(time.Millisecond)), tq); err != nil {
			t.Fatal(err)
		}
		if vs := get(whIn3, tq); len(vs) != 2 || vs[0].State != StateDeny || vs[1].State != StateDeny {
			t.Fatalf("call in flight after a user deny: %+v", vs)
		}
		if err := s.PutUserVerdict(ctx, row("", StateAllow, tq.Add(2*time.Millisecond)), tq); err != nil {
			t.Fatal(err)
		}

		// A deny with ttl 0 pushed by user stores no user-wide deny.
		t4 := now.Add(4 * time.Second)
		zero := row("", StateDeny, t4)
		zero.SingleUse = true
		if err := s.PutUserVerdict(ctx, zero, t4); err != nil {
			t.Fatal(err)
		}
		if vs := get(whIn2, t4); len(vs) != 1 || !vs[0].SingleUse || vs[0].State != StateDeny {
			t.Fatalf("cached inputs after a ttl 0 user deny: %+v", vs)
		}
		if vs := get(strings.Repeat("3", 64), t4); len(vs) != 0 {
			t.Fatalf("new inputs after a ttl 0 user deny: %+v", vs)
		}
	})
}
