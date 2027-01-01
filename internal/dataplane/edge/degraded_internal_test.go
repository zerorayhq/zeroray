package edge

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	"github.com/zerorayhq/zeroray/internal/contracts/protocheck"
	"github.com/zerorayhq/zeroray/internal/policy/grant"
)

// degradedFixture is a PEP against the Edge API fake with a settable clock
// and a control plane that can be switched off.
type degradedFixture struct {
	pep     *PEP
	tunnels *recordingTunnels
	// answerUnavailable makes every call answer Unavailable over a healthy
	// connection, as a control plane that cannot decide does.
	answerUnavailable atomic.Bool
	// hang makes every call wait for its deadline without an answer.
	hang      atomic.Bool
	throttle  atomic.Bool  // the control plane answers ResourceExhausted
	storeDown atomic.Bool  // Authorize and RenewGrant answer Unavailable, GetSession works
	calls     atomic.Int32 // GetSession, Authorize and RenewGrant calls
	mu        sync.Mutex
	now       time.Time
	start     time.Time
	// key signs the grants; dgr is their degraded grace claim (nil: absent).
	key  ed25519.PrivateKey
	dgr  *time.Duration
	sess *edgev1.Session
	// renewRC, when set, is the client context RenewGrant binds its
	// grants to instead of the one in the request.
	renewRC atomic.Pointer[edgev1.RequestContext]
	// capped, when set, is the lifetime of the grants instead of five
	// minutes, with renew_after equal to the expiry (a capped grant,
	// access-grant.md section 2.3, ADR-0069).
	capped time.Duration
	// renews counts RenewGrant calls; renewDeny makes them deny.
	renews    atomic.Int32
	renewDeny atomic.Bool
	// contextChanged makes GetSession report context_changed.
	contextChanged atomic.Bool
	// authorizeDeny makes Authorize answer a policy denial.
	authorizeDeny atomic.Bool
	// iatOffset (nanoseconds) moves the iat of issued grants away from the
	// fixture clock, as a control plane clock that differs does.
	iatOffset atomic.Int64
}

func newDegradedFixture(t *testing.T) *degradedFixture {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	full := grant.MaxDegradedGrace
	f := &degradedFixture{start: time.Now().Truncate(time.Second), key: key, dgr: &full}
	f.now = f.start
	api := fakes.StartEdgeAPI(t)
	ex, err := protocheck.FirstExample("zeroray.edge.v1.GetSessionResponse")
	if err != nil {
		t.Fatal(err)
	}
	sess := ex.(*edgev1.GetSessionResponse)
	f.sess = sess.GetSession()
	api.Handle(edgev1.AuthService_GetSession_FullMethodName, fakes.Unary(
		func(ctx context.Context, _ *edgev1.GetSessionRequest) (*edgev1.GetSessionResponse, error) {
			f.calls.Add(1)
			if err := f.wait(ctx); err != nil {
				return nil, err
			}
			if f.answerUnavailable.Load() {
				return nil, status.Error(codes.Unavailable, "control plane unavailable")
			}
			if f.contextChanged.Load() {
				return &edgev1.GetSessionResponse{Session: sess.GetSession(), ContextChanged: true}, nil
			}
			return sess, nil
		}))
	api.Handle(edgev1.AccessService_Authorize_FullMethodName, fakes.Unary(
		func(_ context.Context, r *edgev1.AuthorizeRequest) (*edgev1.AuthorizeResponse, error) {
			f.calls.Add(1)
			if err := f.failure(); err != nil {
				return nil, err
			}
			if f.authorizeDeny.Load() {
				return &edgev1.AuthorizeResponse{Decision: &edgev1.Decision{Outcome: &edgev1.Decision_Denial{Denial: &edgev1.Denial{
					Reason: edgev1.DenyReason_DENY_REASON_POLICY_DENIED, DecisionId: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a7e"}}}}, nil
			}
			return &edgev1.AuthorizeResponse{Decision: f.decision(r.GetApplicationId(), r.GetContext())}, nil
		}))
	api.Handle(edgev1.AccessService_RenewGrant_FullMethodName, fakes.Unary(
		func(_ context.Context, r *edgev1.RenewGrantRequest) (*edgev1.RenewGrantResponse, error) {
			f.calls.Add(1)
			f.renews.Add(1)
			if err := f.failure(); err != nil {
				return nil, err
			}
			if f.renewDeny.Load() {
				return &edgev1.RenewGrantResponse{Decision: &edgev1.Decision{Outcome: &edgev1.Decision_Denial{Denial: &edgev1.Denial{
					Reason: edgev1.DenyReason_DENY_REASON_POLICY_DENIED, DecisionId: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a7d"}}}}, nil
			}
			rc := r.GetContext()
			if o := f.renewRC.Load(); o != nil {
				rc = o
			}
			return &edgev1.RenewGrantResponse{Decision: f.decision(r.GetApplicationId(), rc)}, nil
		}))
	f.tunnels = &recordingTunnels{}
	f.pep = &PEP{
		Access: edgev1.NewAccessServiceClient(api.Conn()), Auth: edgev1.NewAuthServiceClient(api.Conn()), Tunnels: f.tunnels,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), DegradedMax: func() time.Duration { return 5 * time.Minute },
		now: f.clock,
		Keys: func() []grant.Key {
			return []grant.Key{{KID: grant.KeyID(key.Public().(ed25519.PublicKey)), Public: key.Public().(ed25519.PublicKey),
				NotBefore: f.start.Add(-time.Hour), NotAfter: f.start.Add(48 * time.Hour)}}
		},
		ExpectedGroup: func(app string) (string, bool) {
			return degradedApp.GetRayGroupId(), app == degradedApp.GetApplicationId()
		},
	}
	t.Cleanup(f.tunnels.close)
	return f
}

// failure is the error the control plane fake answers with, if any.
func (f *degradedFixture) failure() error {
	switch {
	case f.answerUnavailable.Load():
		return status.Error(codes.Unavailable, "control plane unavailable")
	case f.storeDown.Load():
		return status.Error(codes.Unavailable, "policy store unavailable")
	case f.throttle.Load():
		return status.Error(codes.ResourceExhausted, "control plane throttling")
	}
	return nil
}

// wait blocks until ctx ends while hang is set.
func (f *degradedFixture) wait(ctx context.Context) error {
	if !f.hang.Load() {
		return nil
	}
	<-ctx.Done()
	return status.FromContextError(ctx.Err()).Err()
}

// grantSeq makes every issued grant distinct.
var grantSeq atomic.Int32

// decision is a five-minute signed grant issued at the fixture clock
// (truncated to the second), or a capped one when f.capped is set.
func (f *degradedFixture) decision(app string, rc *edgev1.RequestContext) *edgev1.Decision {
	// The issuer truncates iat to the second (access-grant.md section 2),
	// and exp and renew_after follow iat, so at a fixture clock between
	// whole seconds they come up to 1 s earlier than the clock plus the
	// lifetime.
	iat := f.clock().Add(time.Duration(f.iatOffset.Load())).Truncate(time.Second)
	jti := fmt.Sprintf("0193a3e5-6c1e-7a40-9b6e-%012x", grantSeq.Add(1))
	f.mu.Lock()
	dgr := f.dgr
	f.mu.Unlock()
	life, renewAfter := 5*time.Minute, 4*time.Minute
	if f.capped > 0 {
		life, renewAfter, dgr = f.capped, f.capped, nil
	}
	ctx, err := grant.ContextHash(rc.GetClientIp(), rc.GetUserAgent())
	if err != nil {
		panic(err)
	}
	tok, err := grant.Issue(context.Background(), grant.Ed25519Signer{Key: f.key}, grant.Claims{
		JTI: jti, SID: f.sess.GetSessionId(), Sub: f.sess.GetUser().GetUserId(), App: app, CG: degradedApp.GetRayGroupId(),
		IAT: iat, EXP: iat.Add(life), Ctx: ctx, DGR: dgr,
	})
	if err != nil {
		panic(err)
	}
	return &edgev1.Decision{Outcome: &edgev1.Decision_Grant{Grant: &edgev1.AccessGrant{
		Token: tok, Jti: jti, ApplicationId: app,
		RayGroupId: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a74", IssuedAt: timestamppb.New(iat),
		ExpiresAt: timestamppb.New(iat.Add(life)), RenewAfter: timestamppb.New(iat.Add(renewAfter)),
		Flags: &commonv1.GrantFlags{},
	}}}
}

// recordingTunnels accepts every stream and records the grant it carried
// together with the fixture time it was sent at.
type recordingTunnels struct {
	NoTunnels
	mu    sync.Mutex
	opens []*tunnelv1.StreamOpen
	conns []net.Conn
}

func (r *recordingTunnels) OpenStream(_ context.Context, _ string, open *tunnelv1.StreamOpen) (net.Conn, *tunnelv1.StreamOpenResult, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.opens = append(r.opens, open)
	client, server := net.Pipe()
	r.conns = append(r.conns, client, server)
	return client, &tunnelv1.StreamOpenResult{Result: &tunnelv1.StreamOpenResult_Accept{Accept: &tunnelv1.StreamAccept{RayId: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a75"}}}, nil
}

func (r *recordingTunnels) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.opens)
}

func (r *recordingTunnels) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.conns {
		_ = c.Close()
	}
}

func (f *degradedFixture) clock() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}

func (f *degradedFixture) at(d time.Duration) {
	f.mu.Lock()
	f.now = f.start.Add(d)
	f.mu.Unlock()
}

var degradedApp = &edgev1.Application{ApplicationId: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a72", RayGroupId: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a74"}

func (f *degradedFixture) authorize(token string, rc *edgev1.RequestContext) (*Grant, error) {
	g, den, err := f.pep.Authorize(context.Background(), token, degradedApp, rc)
	if den != nil {
		return nil, status.Error(codes.PermissionDenied, den.GetReason().String())
	}
	return g, err
}

// TestDegradedModeKeepsEstablishedSessions covers NFR-HA-02 (data plane
// part of #54): with the control plane unable to decide, a session that holds a
// grant keeps being served after the grant expires, up to expiry plus
// degraded_mode_max, without a decision call per request; then it fails.
// A session without a grant fails closed at once, and a changed client
// context is not served from the cache.
func TestDegradedModeKeepsEstablishedSessions(t *testing.T) {
	f := newDegradedFixture(t)
	rc := &edgev1.RequestContext{ClientIp: "198.51.100.7", UserAgent: "test"}
	if _, err := f.authorize("alice-token", rc); err != nil {
		t.Fatal(err)
	}
	f.answerUnavailable.Store(true)

	f.at(6 * time.Minute) // grant expired one minute ago
	if _, err := f.authorize("alice-token", rc); err != nil {
		t.Fatalf("established session refused in degraded mode: %v", err)
	}
	before := f.calls.Load()
	for range 20 {
		if _, err := f.authorize("alice-token", rc); err != nil {
			t.Fatal(err)
		}
	}
	if n := f.calls.Load() - before; n != 0 {
		t.Fatalf("%d decision calls during the retry interval, want 0", n)
	}
	f.at(9*time.Minute + 59*time.Second) // just inside expiry + 5 minutes
	if _, err := f.authorize("alice-token", rc); err != nil {
		t.Fatalf("refused before the degraded-mode limit: %v", err)
	}

	if _, err := f.authorize("bob-token", rc); status.Code(err) != codes.Unavailable {
		t.Fatalf("session without a grant: %v, want Unavailable (fail closed)", err)
	}
	if _, err := f.authorize("alice-token", &edgev1.RequestContext{ClientIp: "203.0.113.9", UserAgent: "test"}); err == nil {
		t.Fatal("changed client context served from the cache")
	}
}

// TestDegradedModeLimit covers NFR-HA-02: after expiry plus
// degraded_mode_max the cached grant is no longer served, and a recovered
// control plane ends degraded mode with a fresh decision.
func TestDegradedModeLimit(t *testing.T) {
	f := newDegradedFixture(t)
	rc := &edgev1.RequestContext{ClientIp: "198.51.100.7", UserAgent: "test"}
	if _, err := f.authorize("alice-token", rc); err != nil {
		t.Fatal(err)
	}
	f.answerUnavailable.Store(true)
	f.at(10*time.Minute + time.Second)
	if _, err := f.authorize("alice-token", rc); err == nil {
		t.Fatal("served after expiry plus degraded_mode_max")
	}

	f2 := newDegradedFixture(t)
	if _, err := f2.authorize("alice-token", rc); err != nil {
		t.Fatal(err)
	}
	f2.answerUnavailable.Store(true)
	f2.at(6 * time.Minute)
	if _, err := f2.authorize("alice-token", rc); err != nil {
		t.Fatal(err)
	}
	f2.answerUnavailable.Store(false)
	f2.at(6*time.Minute + 10*time.Second) // after the retry interval
	g, err := f2.authorize("alice-token", rc)
	if err != nil {
		t.Fatal(err)
	}
	if !f2.clock().Before(g.e.grant.GetExpiresAt().AsTime()) {
		t.Fatal("recovered control plane did not issue a fresh grant")
	}
}

// dial opens a tunnel stream with the grant and reports whether the
// ray got it.
func (f *degradedFixture) dial(g *Grant) error {
	before := f.tunnels.count()
	conn, err := g.e.dial(context.Background())
	if err != nil {
		if f.tunnels.count() != before {
			return fmt.Errorf("dial failed after sending the grant: %w", err)
		}
		return err
	}
	_ = conn.Close()
	if f.tunnels.count() != before+1 {
		return fmt.Errorf("dial succeeded without sending the grant")
	}
	return nil
}

// TestDegradedModeDialsNewStreams covers NFR-HA-02: while the control
// plane is unreachable, an established session opens new tunnel streams
// with its expired grant (the ray applies its own dgr window) up to
// the degraded-mode limit, and not after it.
func TestDegradedModeDialsNewStreams(t *testing.T) {
	f := newDegradedFixture(t)
	rc := &edgev1.RequestContext{ClientIp: "198.51.100.7", UserAgent: "test"}
	g, err := f.authorize("alice-token", rc)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.dial(g); err != nil {
		t.Fatalf("healthy dial: %v", err)
	}
	f.answerUnavailable.Store(true)
	f.at(6 * time.Minute)
	g, err = f.authorize("alice-token", rc)
	if err != nil {
		t.Fatalf("established session refused in degraded mode: %v", err)
	}
	if err := f.dial(g); err != nil {
		t.Fatalf("degraded dial: %v", err)
	}
	f.at(10*time.Minute + time.Second) // past expiry plus degraded_mode_max
	if err := f.dial(g); err == nil {
		t.Fatal("grant sent to a ray past the degraded-mode limit")
	}
}

// TestHealthyDataPlaneNeverSendsExpiredGrants covers NFR-HA-02 and
// access-grant.md section 2.3: grace applies only while the control plane
// cannot be reached. A control plane that answers with an error
// (throttling) or the local per-session decision limiter never lets an
// expired grant be served or sent to a ray.
func TestHealthyDataPlaneNeverSendsExpiredGrants(t *testing.T) {
	rc := &edgev1.RequestContext{ClientIp: "198.51.100.7", UserAgent: "test"}

	t.Run("control plane throttles", func(t *testing.T) {
		f := newDegradedFixture(t)
		g, err := f.authorize("alice-token", rc)
		if err != nil {
			t.Fatal(err)
		}
		f.throttle.Store(true)
		f.at(5*time.Minute + time.Second)
		if _, err := f.authorize("alice-token", rc); status.Code(err) != codes.ResourceExhausted {
			t.Fatalf("authorize with a throttling control plane: %v, want ResourceExhausted", err)
		}
		if err := f.dial(g); err == nil {
			t.Fatal("expired grant sent to a ray while the control plane is reachable")
		}
		f.at(5*time.Minute + 31*time.Second)
		if err := f.dial(g); err == nil {
			t.Fatal("grant sent past exp + 30 s while the control plane is reachable")
		}
	})

	t.Run("local limiter", func(t *testing.T) {
		f := newDegradedFixture(t)
		g, err := f.authorize("alice-token", rc)
		if err != nil {
			t.Fatal(err)
		}
		f.at(5*time.Minute + time.Second)
		key := SessionKey("alice-token")
		for {
			if ok, _ := f.pep.decisions.allow(string(key[:]), f.clock()); !ok {
				break
			}
		}
		if _, err := f.authorize("alice-token", rc); err == nil {
			t.Fatal("expired grant served when the local limiter refused a decision")
		}
		if err := f.dial(g); err == nil {
			t.Fatal("expired grant sent to a ray after a local limiter refusal")
		}
	})

	t.Run("renewal refused", func(t *testing.T) {
		f := newDegradedFixture(t)
		g, err := f.authorize("alice-token", rc)
		if err != nil {
			t.Fatal(err)
		}
		f.throttle.Store(true)
		f.at(5*time.Minute + time.Second)
		f.pep.renew(context.Background(), g.e)
		g.e.mu.Lock()
		closed := g.e.closed
		g.e.mu.Unlock()
		if !closed {
			t.Fatal("entry kept after expiry although the control plane answered the renewal")
		}
	})
}

// TestDegradedModeEndsWhenControlPlaneAnswers covers NFR-HA-02: an answer
// from the control plane to any session ends degraded use of every entry
// at once, without waiting for each entry's retry interval.
func TestDegradedModeEndsWhenControlPlaneAnswers(t *testing.T) {
	f := newDegradedFixture(t)
	rc := &edgev1.RequestContext{ClientIp: "198.51.100.7", UserAgent: "test"}
	alice, err := f.authorize("alice-token", rc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.authorize("carol-token", rc); err != nil {
		t.Fatal(err)
	}
	f.answerUnavailable.Store(true)
	f.at(6 * time.Minute)
	if _, err := f.authorize("alice-token", rc); err != nil {
		t.Fatal(err)
	}
	f.answerUnavailable.Store(false)
	f.at(6*time.Minute + time.Second) // inside alice's retry interval
	if _, err := f.authorize("carol-token", rc); err != nil {
		t.Fatal(err)
	}
	if err := f.dial(alice); err == nil {
		t.Fatal("expired grant sent after the control plane answered another session")
	}
	before := f.calls.Load()
	g, err := f.authorize("alice-token", rc)
	if err != nil {
		t.Fatal(err)
	}
	if f.calls.Load() == before {
		t.Fatal("degraded entry served from the cache after the control plane answered")
	}
	if !f.clock().Before(g.e.grant.GetExpiresAt().AsTime()) {
		t.Fatal("no fresh grant after recovery")
	}
}

// TestDegradedModeRevocationAndRenewal covers NFR-HA-02 with section 4.3
// step 9: a revocation that arrives while an entry serves in degraded mode
// closes it, and the renewal loop drops an entry once the degraded-mode
// limit has passed with the control plane still unreachable.
func TestDegradedModeRevocationAndRenewal(t *testing.T) {
	rc := &edgev1.RequestContext{ClientIp: "198.51.100.7", UserAgent: "test"}

	f := newDegradedFixture(t)
	if _, err := f.authorize("alice-token", rc); err != nil {
		t.Fatal(err)
	}
	f.answerUnavailable.Store(true)
	f.at(6 * time.Minute)
	g, err := f.authorize("alice-token", rc)
	if err != nil {
		t.Fatal(err)
	}
	key := SessionKey("alice-token")
	f.pep.ApplyRevocations([]*edgev1.Revocation{{
		Target:    &edgev1.Revocation_SessionTokenSha256{SessionTokenSha256: key[:]},
		RevokedAt: timestamppb.New(f.clock()), KeepUntil: timestamppb.New(f.clock().Add(time.Hour)),
		Reason: edgev1.RevocationReason_REVOCATION_REASON_SESSION_TERMINATED,
	}})
	if err := f.dial(g); err == nil {
		t.Fatal("revoked degraded entry still dials")
	}
	if _, err := f.authorize("alice-token", rc); err == nil {
		t.Fatal("revoked session served in degraded mode")
	}

	f2 := newDegradedFixture(t)
	g2, err := f2.authorize("alice-token", rc)
	if err != nil {
		t.Fatal(err)
	}
	f2.answerUnavailable.Store(true)
	f2.at(6 * time.Minute)
	f2.pep.renew(context.Background(), g2.e)
	if err := f2.dial(g2); err != nil {
		t.Fatalf("renewal failure inside the limit ended degraded mode: %v", err)
	}
	f2.at(10*time.Minute + time.Second)
	f2.pep.renew(context.Background(), g2.e)
	g2.e.mu.Lock()
	closed := g2.e.closed
	g2.e.mu.Unlock()
	if !closed {
		t.Fatal("renewal loop kept the entry past the degraded-mode limit")
	}
}

// TestDegradedWindowFromGrant covers NFR-HA-02 with ADR-0042: the
// degraded-mode window is the grant's verified grace period, exp + dgr +
// 30 s, and degraded_mode_max may shorten it but never extend it. A grant
// without dgr gets only the 30 s clock skew.
func TestDegradedWindowFromGrant(t *testing.T) {
	rc := &edgev1.RequestContext{ClientIp: "198.51.100.7", UserAgent: "test"}
	sixty, full := time.Minute, grant.MaxDegradedGrace
	for _, tc := range []struct {
		name        string
		dgr         *time.Duration
		degradedMax time.Duration
		inside      time.Duration // after exp, still served
		outside     time.Duration // after exp, refused
	}{
		{"dgr 60 s", &sixty, 5 * time.Minute, 89 * time.Second, 91 * time.Second},
		{"no dgr", nil, 5 * time.Minute, 29 * time.Second, 31 * time.Second},
		{"degraded_mode_max shortens", nil, 10 * time.Second, 9 * time.Second, 11 * time.Second},
		{"degraded_mode_max never extends", &sixty, 10 * time.Minute, 89 * time.Second, 91 * time.Second},
		{"dgr 300 s, degraded_mode_max 1 m", &full, time.Minute, 59 * time.Second, 61 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDegradedFixture(t)
			f.dgr = tc.dgr
			limit := tc.degradedMax
			f.pep.DegradedMax = func() time.Duration { return limit }
			g, err := f.authorize("alice-token", rc)
			if err != nil {
				t.Fatal(err)
			}
			exp := g.e.grant.GetExpiresAt().AsTime().Sub(f.start)
			f.answerUnavailable.Store(true)
			f.at(exp + time.Second)
			if g, err = f.authorize("alice-token", rc); err != nil {
				t.Fatalf("refused right after expiry: %v", err)
			}
			f.at(exp + tc.inside)
			if err := f.dial(g); err != nil {
				t.Fatalf("dial at exp+%v: %v", tc.inside, err)
			}
			f.at(exp + tc.outside)
			if err := f.dial(g); err == nil {
				t.Fatalf("dial at exp+%v succeeded", tc.outside)
			}
			if _, err := f.authorize("alice-token", rc); err == nil {
				t.Fatalf("served at exp+%v", tc.outside)
			}
		})
	}
}

// TestDegradedModeWhenControlPlaneCannotDecide covers NFR-HA-02 and the
// ADR-0042 addendum (decision on #110 note 2552): "unreachable" means the
// data plane cannot obtain a decision. A control plane that answers
// Unavailable because its own store is down counts, so an established
// session keeps its grant into the grace window; throttling
// (ResourceExhausted) never does (TestHealthyDataPlaneNeverSendsExpiredGrants).
func TestDegradedModeWhenControlPlaneCannotDecide(t *testing.T) {
	f := newDegradedFixture(t)
	rc := &edgev1.RequestContext{ClientIp: "198.51.100.7", UserAgent: "test"}
	g, err := f.authorize("alice-token", rc)
	if err != nil {
		t.Fatal(err)
	}
	f.storeDown.Store(true)
	f.at(5*time.Minute + time.Second)
	if _, err := f.authorize("alice-token", rc); err != nil {
		t.Fatalf("established session with the policy store down: %v, want degraded mode", err)
	}
	if err := f.dial(g); err != nil {
		t.Fatalf("grant in its grace window not sent while the control plane cannot decide: %v", err)
	}
	if _, err := f.authorize("bob-token", rc); status.Code(err) != codes.Unavailable {
		t.Fatalf("new session with the policy store down: %v, want Unavailable (fail closed)", err)
	}
}

// TestDegradedModeWithoutAnswer covers NFR-HA-02 and the ADR-0042 addendum
// for the transport half of "cannot obtain a decision": with no edge link,
// with a connection to a stopped control plane, and with a call that times
// out without an answer, an established session keeps its grant into the
// grace window and a new session fails closed.
func TestDegradedModeWithoutAnswer(t *testing.T) {
	stopped := func(t *testing.T) grpc.ClientConnInterface {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()
		cc, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cc.Close() })
		return cc
	}
	for _, tc := range []struct {
		name string
		cut  func(t *testing.T, f *degradedFixture)
		code codes.Code
	}{
		{"no edge link", func(_ *testing.T, f *degradedFixture) {
			links := NewLinks(slog.New(slog.NewTextHandler(io.Discard, nil)))
			f.pep.Access, f.pep.Auth = edgev1.NewAccessServiceClient(links), edgev1.NewAuthServiceClient(links)
		}, codes.Unavailable},
		{"control plane stopped", func(t *testing.T, f *degradedFixture) {
			cc := stopped(t)
			f.pep.Access, f.pep.Auth = edgev1.NewAccessServiceClient(cc), edgev1.NewAuthServiceClient(cc)
		}, codes.Unavailable},
		{"call times out", func(_ *testing.T, f *degradedFixture) {
			f.pep.decisionTimeout = 100 * time.Millisecond
			f.hang.Store(true)
		}, codes.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDegradedFixture(t)
			rc := &edgev1.RequestContext{ClientIp: "198.51.100.7", UserAgent: "test"}
			g, err := f.authorize("alice-token", rc)
			if err != nil {
				t.Fatal(err)
			}
			tc.cut(t, f)
			f.at(5*time.Minute + time.Second)
			if _, err := f.authorize("alice-token", rc); err != nil {
				t.Fatalf("established session: %v, want degraded mode", err)
			}
			if err := f.dial(g); err != nil {
				t.Fatalf("grant in its grace window not sent: %v", err)
			}
			if _, err := f.authorize("bob-token", rc); status.Code(err) != tc.code {
				t.Fatalf("new session: %v, want %v (fail closed)", err, tc.code)
			}
		})
	}
}
