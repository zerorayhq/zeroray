package policy

import (
	"context"
	"errors"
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

		// Verdict cache: one claim per user and endpoint, a push wins over
		// the call that finishes later.
		pending := VerdictRecord{EndpointID: whE1, IDPID: exIDP, Subject: whSubj, State: StatePending, ExpiresAt: now.Add(10 * time.Second), UpdatedAt: now}
		if ok, err := s.ClaimCall(ctx, pending, now); !ok || err != nil {
			t.Fatalf("first claim: %v %v", ok, err)
		}
		if ok, _ := s.ClaimCall(ctx, pending, now); ok {
			t.Fatal("second claim while pending")
		}
		if err := s.PutVerdict(ctx, VerdictRecord{EndpointID: whE1, IDPID: exIDP, Subject: whSubj, State: StateDeny, Reason: "pushed", ExpiresAt: now.Add(time.Minute), UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
		if ok, _ := s.FinishCall(ctx, VerdictRecord{EndpointID: whE1, IDPID: exIDP, Subject: whSubj, State: StateAllow, ExpiresAt: now.Add(time.Minute), UpdatedAt: now}, now); ok {
			t.Fatal("call finished over a pushed verdict")
		}
		vs, err := s.Verdicts(ctx, exIDP, whSubj, []string{whE1, whE2}, now)
		if err != nil || len(vs) != 1 || vs[whE1].State != StateDeny || vs[whE1].Reason != "pushed" {
			t.Fatalf("verdicts: %v %v", vs, err)
		}
		if vs, _ := s.Verdicts(ctx, exIDP, whSubj, []string{whE1}, now.Add(2*time.Minute)); len(vs) != 0 {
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
		late := VerdictRecord{EndpointID: whE1, IDPID: exIDP, Subject: whSubj, State: StateError, Reason: "late", ExpiresAt: later.Add(30 * time.Second), UpdatedAt: later}
		if ok, _ := s.FinishCall(ctx, late, now); ok {
			t.Fatal("an expired call finished over a newer claim")
		}
		if ok, err := s.FinishCall(ctx, late, later); !ok || err != nil {
			t.Fatalf("finish of the current claim: %v %v", ok, err)
		}
		if err := s.PutVerdict(ctx, VerdictRecord{EndpointID: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e1bff", IDPID: exIDP, Subject: whSubj, State: StateAllow, ExpiresAt: now.Add(time.Minute), UpdatedAt: now}); err == nil {
			t.Fatal("verdict for unknown endpoint")
		}

		// Decisions and delivery IDs.
		if err := s.InsertWebhookDecision(ctx, WebhookDecision{DecisionID: whDec, EndpointID: whE1, IDPID: exIDP, Subject: whSubj, ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		if d, err := s.GetWebhookDecision(ctx, whDec, now); err != nil || d.Subject != whSubj || d.EndpointID != whE1 {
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
		if vs, _ := s.Verdicts(ctx, exIDP, whSubj, []string{whE1}, now); len(vs) != 0 {
			t.Fatalf("verdicts of deleted endpoint: %v", vs)
		}
	})
}
