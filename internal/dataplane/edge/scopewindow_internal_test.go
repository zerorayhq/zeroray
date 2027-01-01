package edge

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// scopeWindowPauses makes the PEP of f advance the fixture clock instead of
// sleeping and returns the pauses it took.
func scopeWindowPauses(f *degradedFixture) func() []time.Duration {
	var mu sync.Mutex
	var pauses []time.Duration
	f.pep.sleep = func(_ context.Context, d time.Duration) error {
		mu.Lock()
		pauses = append(pauses, d)
		mu.Unlock()
		f.mu.Lock()
		f.now = f.now.Add(d)
		f.mu.Unlock()
		return nil
	}
	return func() []time.Duration {
		mu.Lock()
		defer mu.Unlock()
		return append([]time.Duration(nil), pauses...)
	}
}

// revokeScope applies one revocation with revoked_at at the given offset
// from the fixture start.
func (f *degradedFixture) revokeScope(r *edgev1.Revocation, revokedAt time.Duration) {
	r.RevokedAt = timestamppb.New(f.start.Add(revokedAt))
	r.KeepUntil = timestamppb.New(f.start.Add(revokedAt + 630*time.Second))
	f.pep.ApplyRevocations([]*edgev1.Revocation{r})
}

// TestAuthorizeAgainAfterScopeRevocationWindow_FR_POL_07 covers FR-POL-04,
// FR-POL-07 and NFR-SEC-03 with access-grant.md section 3 and ADR-0010
// (issue #439): a
// grant the control plane issues inside the window of a user or
// application scope revocation (iat <= revoked_at, revoked_at being the
// commit rounded up plus 2 seconds) is refused, and the PEP authorizes
// again once grants with a later iat are issued, instead of answering
// DENY_REASON_ERROR, which ends on a terminal error page. The refused
// grant never reaches the tunnel.
func TestAuthorizeAgainAfterScopeRevocationWindow_FR_POL_07(t *testing.T) {
	rc := &edgev1.RequestContext{ClientIp: "198.51.100.7", UserAgent: "test"}
	for _, tc := range []struct {
		name string
		rev  func(f *degradedFixture) *edgev1.Revocation
	}{
		{"application scope", func(*degradedFixture) *edgev1.Revocation {
			return &edgev1.Revocation{Target: &edgev1.Revocation_ApplicationId{ApplicationId: degradedApp.GetApplicationId()},
				Reason: edgev1.RevocationReason_REVOCATION_REASON_POLICY_CHANGED}
		}},
		{"user scope", func(f *degradedFixture) *edgev1.Revocation {
			return &edgev1.Revocation{Target: &edgev1.Revocation_UserId{UserId: f.sess.GetUser().GetUserId()},
				Reason: edgev1.RevocationReason_REVOCATION_REASON_USER_CHANGED}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDegradedFixture(t)
			pauses := scopeWindowPauses(f)
			// A change commits at start+0.4 s: revoked_at = start+1 s + 2 s.
			f.revokeScope(tc.rev(f), 3*time.Second)
			f.at(400 * time.Millisecond)
			before := f.calls.Load()
			g, err := f.authorize("alice-token", rc)
			if err != nil {
				t.Fatalf("grant issued inside the revocation window ended in %v, want a grant after the window", err)
			}
			if iat := g.e.grant.GetIssuedAt().AsTime(); !iat.After(f.start.Add(3 * time.Second)) {
				t.Fatalf("cached grant iat %v is inside the window", iat)
			}
			// Two decisions of GetSession and Authorize each: the refused one
			// and the one after the window.
			if n := f.calls.Load() - before; n != 4 {
				t.Fatalf("%d control plane calls, want 4", n)
			}
			got := pauses()
			want := 3600*time.Millisecond + scopeWindowMargin // until start+4 s, then the margin
			if len(got) != 1 || got[0] != want {
				t.Fatalf("pauses %v, want [%v]", got, want)
			}
			if f.tunnels.count() != 0 {
				t.Fatal("a stream was opened during authorization")
			}
			if err := f.dial(g); err != nil {
				t.Fatalf("grant after the window does not dial: %v", err)
			}
		})
	}
}

// TestAuthorizeAgainControlPlaneClockBehind_FR_POL_07 covers FR-POL-04
// and FR-POL-07 (issue #439): with a control plane clock behind the data
// plane's, the first grant after the computed end of the window is still
// covered; the PEP asks again within scopeWindowBudget and gets a grant
// the scope does not cover.
func TestAuthorizeAgainControlPlaneClockBehind_FR_POL_07(t *testing.T) {
	rc := &edgev1.RequestContext{ClientIp: "198.51.100.7", UserAgent: "test"}
	f := newDegradedFixture(t)
	pauses := scopeWindowPauses(f)
	f.iatOffset.Store(int64(-1500 * time.Millisecond))
	f.revokeScope(&edgev1.Revocation{Target: &edgev1.Revocation_ApplicationId{ApplicationId: degradedApp.GetApplicationId()}}, 3*time.Second)
	f.at(400 * time.Millisecond)
	g, err := f.authorize("alice-token", rc)
	if err != nil {
		t.Fatalf("authorize: %v (pauses %v)", err, pauses())
	}
	if iat := g.e.grant.GetIssuedAt().AsTime(); !iat.After(f.start.Add(3 * time.Second)) {
		t.Fatalf("cached grant iat %v is inside the window", iat)
	}
	var total time.Duration
	for _, d := range pauses() {
		total += d
	}
	if total > scopeWindowBudget {
		t.Fatalf("waited %v in total, more than the budget %v", total, scopeWindowBudget)
	}
}

// TestScopeWindowRefusalsThatStayTerminal_NFR_SEC_03 covers NFR-SEC-03
// and FR-POL-07 (issue #439): a session scope or a jti revocation of the
// issued grant covers every later grant too, also next to a user or
// application scope entry and in either order, and a scope whose
// revoked_at lies beyond the wait budget is no revocation window after a
// change; all still answer DENY_REASON_ERROR at once, without waiting and
// without a second decision.
func TestScopeWindowRefusalsThatStayTerminal_NFR_SEC_03(t *testing.T) {
	rc := &edgev1.RequestContext{ClientIp: "198.51.100.7", UserAgent: "test"}
	key := SessionKey("alice-token")
	appScope := func(*degradedFixture) *edgev1.Revocation {
		return &edgev1.Revocation{Target: &edgev1.Revocation_ApplicationId{ApplicationId: degradedApp.GetApplicationId()}}
	}
	userScope := func(f *degradedFixture) *edgev1.Revocation {
		return &edgev1.Revocation{Target: &edgev1.Revocation_UserId{UserId: f.sess.GetUser().GetUserId()}}
	}
	sessionScope := func(f *degradedFixture) *edgev1.Revocation {
		return &edgev1.Revocation{Target: &edgev1.Revocation_SessionTokenSha256{SessionTokenSha256: key[:]}, SessionId: f.sess.GetSessionId()}
	}
	// nextGrant revokes the jti of the next grant the fixture issues.
	nextGrant := func(*degradedFixture) *edgev1.Revocation {
		return &edgev1.Revocation{Target: &edgev1.Revocation_GrantJti{GrantJti: fmt.Sprintf("0193a3e5-6c1e-7a40-9b6e-%012x", grantSeq.Load()+1)}}
	}
	for _, tc := range []struct {
		name      string
		revs      []func(f *degradedFixture) *edgev1.Revocation
		revokedAt time.Duration
	}{
		{"session scope", []func(*degradedFixture) *edgev1.Revocation{sessionScope}, 3 * time.Second},
		{"application scope before a session scope", []func(*degradedFixture) *edgev1.Revocation{appScope, sessionScope}, 3 * time.Second},
		{"user scope before a session scope", []func(*degradedFixture) *edgev1.Revocation{userScope, sessionScope}, 3 * time.Second},
		{"session scope before a user scope", []func(*degradedFixture) *edgev1.Revocation{sessionScope, userScope}, 3 * time.Second},
		{"jti of the issued grant", []func(*degradedFixture) *edgev1.Revocation{nextGrant}, 3 * time.Second},
		{"application scope before a jti of the issued grant", []func(*degradedFixture) *edgev1.Revocation{appScope, nextGrant}, 3 * time.Second},
		{"application scope beyond the budget", []func(*degradedFixture) *edgev1.Revocation{appScope}, 30 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDegradedFixture(t)
			pauses := scopeWindowPauses(f)
			for _, rev := range tc.revs {
				f.revokeScope(rev(f), tc.revokedAt)
			}
			f.at(400 * time.Millisecond)
			before := f.calls.Load()
			g, den, err := f.pep.Authorize(context.Background(), "alice-token", degradedApp, rc)
			if err != nil || g != nil || den.GetReason() != edgev1.DenyReason_DENY_REASON_ERROR {
				t.Fatalf("got grant %v, denial %v, error %v; want DENY_REASON_ERROR", g != nil, den, err)
			}
			if p := pauses(); len(p) != 0 {
				t.Fatalf("waited %v for a refusal that no wait ends", p)
			}
			if n := f.calls.Load() - before; n != 2 {
				t.Fatalf("%d control plane calls, want 2 (one decision)", n)
			}
		})
	}
}

// TestScopeWindowWaitEndsWithRequest_NFR_SEC_03 covers NFR-SEC-03 and
// FR-POL-04 (issue #439): a
// request that ends while the PEP waits for the end of a revocation window
// gets its context error, not a grant.
func TestScopeWindowWaitEndsWithRequest_NFR_SEC_03(t *testing.T) {
	rc := &edgev1.RequestContext{ClientIp: "198.51.100.7", UserAgent: "test"}
	f := newDegradedFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	f.pep.sleep = func(ctx context.Context, _ time.Duration) error {
		cancel()
		<-ctx.Done()
		return ctx.Err()
	}
	f.revokeScope(&edgev1.Revocation{Target: &edgev1.Revocation_ApplicationId{ApplicationId: degradedApp.GetApplicationId()}}, 3*time.Second)
	f.at(400 * time.Millisecond)
	g, den, err := f.pep.Authorize(ctx, "alice-token", degradedApp, rc)
	if g != nil || den != nil || status.Code(err) != codes.Canceled {
		t.Fatalf("got grant %v, denial %v, error %v; want Canceled", g != nil, den, err)
	}
}

// TestRemoteAuthorizeAgainAfterScopeRevocationWindow_FR_POL_07 covers
// FR-POL-04, FR-POL-07 and NFR-SEC-03 for the remote channel's Access
// client (remote.go, issue
// #439): a grant issued inside an application scope revocation window is
// asked for again once the window ends instead of becoming a
// DENY_REASON_ERROR denial (close code 4403); a grant that no wait
// rescues still becomes that denial at once.
func TestRemoteAuthorizeAgainAfterScopeRevocationWindow_FR_POL_07(t *testing.T) {
	in := &edgev1.AuthorizeRequest{SessionToken: "alice-session-1", ApplicationId: degradedApp.GetApplicationId(),
		Context: &edgev1.RequestContext{ClientIp: "198.51.100.7", UserAgent: "agent-remote"}}
	for _, tc := range []struct {
		name      string
		revokedAt time.Duration
		grant     bool
		pauses    int
	}{
		{"inside the budget", 3 * time.Second, true, 1},
		{"beyond the budget", 30 * time.Second, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDegradedFixture(t)
			pauses := scopeWindowPauses(f)
			va := verifiedAccess{AccessServiceClient: f.pep.Access, e: &Edge{auth: f.pep.Auth, pep: f.pep, logger: f.pep.Logger}}
			f.revokeScope(&edgev1.Revocation{Target: &edgev1.Revocation_ApplicationId{ApplicationId: degradedApp.GetApplicationId()}}, tc.revokedAt)
			f.at(400 * time.Millisecond)
			res, err := va.Authorize(context.Background(), in)
			if err != nil {
				t.Fatal(err)
			}
			if got := res.GetDecision().GetGrant() != nil; got != tc.grant {
				t.Fatalf("grant %v, want %v (denial %v)", got, tc.grant, res.GetDecision().GetDenial())
			}
			if !tc.grant && res.GetDecision().GetDenial().GetReason() != edgev1.DenyReason_DENY_REASON_ERROR {
				t.Fatalf("denial %v, want DENY_REASON_ERROR", res.GetDecision().GetDenial())
			}
			if n := len(pauses()); n != tc.pauses {
				t.Fatalf("%d pauses, want %d", n, tc.pauses)
			}
		})
	}
}

// TestScopeWindowRetryAnswersLaterDenial_FR_POL_07 covers FR-POL-07 and
// FR-POL-04 (issue #439): when the decision asked for again after a
// revocation window denies, the user gets that denial, not an error.
func TestScopeWindowRetryAnswersLaterDenial_FR_POL_07(t *testing.T) {
	rc := &edgev1.RequestContext{ClientIp: "198.51.100.7", UserAgent: "test"}
	f := newDegradedFixture(t)
	pauses := scopeWindowPauses(f)
	advance := f.pep.sleep
	f.pep.sleep = func(ctx context.Context, d time.Duration) error {
		f.authorizeDeny.Store(true) // the changed policy now denies
		return advance(ctx, d)
	}
	f.revokeScope(&edgev1.Revocation{Target: &edgev1.Revocation_ApplicationId{ApplicationId: degradedApp.GetApplicationId()}}, 3*time.Second)
	f.at(400 * time.Millisecond)
	g, den, err := f.pep.Authorize(context.Background(), "alice-token", degradedApp, rc)
	if err != nil || g != nil || den.GetReason() != edgev1.DenyReason_DENY_REASON_POLICY_DENIED {
		t.Fatalf("got grant %v, denial %v, error %v; want DENY_REASON_POLICY_DENIED", g != nil, den, err)
	}
	if n := len(pauses()); n != 1 {
		t.Fatalf("%d pauses, want 1", n)
	}
	if f.tunnels.count() != 0 {
		t.Fatal("a stream was opened for a denied request")
	}
}

// TestScopeWindowBudgetStartsAtFirstRefusal_FR_POL_07 covers FR-POL-07
// (issue #439): the wait budget counts from the first refusal, not from
// the start of Authorize, so a slow first decision does not use it up.
func TestScopeWindowBudgetStartsAtFirstRefusal_FR_POL_07(t *testing.T) {
	rc := &edgev1.RequestContext{ClientIp: "198.51.100.7", UserAgent: "test"}
	f := newDegradedFixture(t)
	pauses := scopeWindowPauses(f)
	f.revokeScope(&edgev1.Revocation{Target: &edgev1.Revocation_ApplicationId{ApplicationId: degradedApp.GetApplicationId()}}, 7*time.Second)
	// Authorize starts at start+0 s; the first decision takes until
	// start+4.4 s (iat start+4 s, inside the window up to start+7 s). The
	// window ends at start+8 s, 4.1 s after the refusal with the margin:
	// inside a budget from the refusal, outside one from the start.
	slowFirst := true
	f.pep.Access = slowAccess{AccessServiceClient: f.pep.Access, before: func() {
		if slowFirst {
			slowFirst = false
			f.at(4400 * time.Millisecond)
		}
	}}
	g, err := f.authorize("alice-token", rc)
	if err != nil {
		t.Fatalf("authorize: %v (pauses %v)", err, pauses())
	}
	if iat := g.e.grant.GetIssuedAt().AsTime(); !iat.After(f.start.Add(7 * time.Second)) {
		t.Fatalf("cached grant iat %v is inside the window", iat)
	}
}

// slowAccess calls before ahead of every Authorize, to move the fixture
// clock as a slow decision does.
type slowAccess struct {
	edgev1.AccessServiceClient
	before func()
}

func (s slowAccess) Authorize(ctx context.Context, in *edgev1.AuthorizeRequest, opts ...grpc.CallOption) (*edgev1.AuthorizeResponse, error) {
	s.before()
	return s.AccessServiceClient.Authorize(ctx, in, opts...)
}
