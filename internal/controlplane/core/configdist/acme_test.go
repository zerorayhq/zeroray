package configdist_test

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/configdist"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/edgelink"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
)

// identified is a server stream whose context names the data plane replica
// from the test's "replica" metadata, as the edge link's identity
// interceptor does from the peer certificate.
type identified struct {
	grpc.ServerStream
	ctx context.Context
}

func (s identified) Context() context.Context { return s.ctx }

type acmeEnv struct {
	*env
	st      *store.Store
	streams *configdist.Streams
	client  edgev1.ConfigServiceClient
	pub     *configdist.AcmeChallenges
}

func setupACME(t *testing.T) *acmeEnv {
	t.Helper()
	e := setup(t)
	streams := &configdist.Streams{Pool: e.pool, Replica: "cp-0", Interval: 100 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); streams.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gs := grpc.NewServer(grpc.StreamInterceptor(func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, h grpc.StreamHandler) error {
		md, _ := metadata.FromIncomingContext(ss.Context())
		if r := md.Get("replica"); len(r) == 1 {
			ss = identified{ss, edgelink.WithReplica(ss.Context(), r[0])}
		}
		return h(srv, ss)
	}))
	edgev1.RegisterConfigServiceServer(gs, &configdist.ConfigService{D: e.dist, Streams: streams})
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(gs.Stop)
	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	st := store.New(e.pool)
	return &acmeEnv{env: e, st: st, streams: streams, client: edgev1.NewConfigServiceClient(conn),
		pub: &configdist.AcmeChallenges{Store: st, Timeout: 10 * time.Second, Poll: 50 * time.Millisecond, Freshness: 2 * time.Second}}
}

// replica is a fake data plane replica: it holds a WatchConfig stream,
// applies what it receives and reports the revision it runs in its tunnel
// report, as the data plane's tunnel server does (ADR-0076).
type replica struct {
	name       string
	challenges chan []*edgev1.AcmeChallenge // after every message
	changes    chan *edgev1.ConfigChange
}

func (e *acmeEnv) connect(t *testing.T, name string, report bool, caps ...string) *replica {
	t.Helper()
	ctx, cancel := context.WithCancel(metadata.AppendToOutgoingContext(context.Background(), "replica", name))
	t.Cleanup(cancel)
	stream, err := e.client.WatchConfig(ctx, &edgev1.WatchConfigRequest{Capabilities: caps})
	if err != nil {
		t.Fatal(err)
	}
	r := &replica{name: name, challenges: make(chan []*edgev1.AcmeChallenge, 1), changes: make(chan *edgev1.ConfigChange, 256)}
	go func() {
		var held []*edgev1.AcmeChallenge
		var reportedRev uint64
		var reportedOnce bool
		for {
			resp, err := stream.Recv()
			if err != nil {
				return
			}
			if s := resp.GetSnapshot(); s != nil {
				held = s.GetAcmeChallenges()
			}
			for _, c := range resp.GetDelta().GetChanges() {
				select {
				case r.changes <- c:
				default: // nobody reads them in this test
				}
				switch x := c.GetChange().(type) {
				case *edgev1.ConfigChange_UpsertAcmeChallenge:
					held = append(held, x.UpsertAcmeChallenge)
				case *edgev1.ConfigChange_DeleteAcmeChallenge:
					held = slices.DeleteFunc(held, func(h *edgev1.AcmeChallenge) bool {
						return h.GetHost() == x.DeleteAcmeChallenge.GetHost() && h.GetToken() == x.DeleteAcmeChallenge.GetToken()
					})
				}
			}
			// Keep only the latest state, so a slow reader never blocks the
			// stream.
			select {
			case <-r.challenges:
			default:
			}
			r.challenges <- slices.Clone(held)
			// Like the data plane, report on a new revision only: a tunnel
			// map delta keeps the revision, and reporting on it would loop
			// (issue #64).
			if report && (!reportedOnce || resp.GetRevision() != reportedRev) {
				reportedRev, reportedOnce = resp.GetRevision(), true
				raw, _ := proto.Marshal(&edgev1.ReportTunnelsRequest{Full: true, ConfigRevision: resp.GetRevision()})
				_ = store.PutTunnelReport(context.Background(), e.pool, store.TunnelReport{ReplicaID: name, PeerAddress: "10.0.0.1:8444", Report: raw, ControlPlaneReplica: "cp-0", ConfigRevision: resp.GetRevision()})
			}
		}
	}()
	// Wait until the stream is recorded as connected.
	deadline := time.Now().Add(5 * time.Second)
	for {
		got, err := store.ConnectedConfigStreams(context.Background(), e.pool, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if slices.ContainsFunc(got, func(s store.ConfigStream) bool { return s.DataPlaneReplica == name }) {
			return r
		}
		if time.Now().After(deadline) {
			t.Fatalf("stream of %s not recorded", name)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func challengeFor(host, token string) *edgev1.AcmeChallenge {
	return &edgev1.AcmeChallenge{Host: host, Token: token, Type: edgev1.AcmeChallengeType_ACME_CHALLENGE_TYPE_TLS_ALPN_01,
		KeyAuthorization: token + ".thumbprint", ExpiresAt: timestamppb.New(time.Now().Add(time.Hour))}
}

// TestAcmeChallengePublishAndWithdraw covers ADR-0053 decisions 2, 5 and 7
// for FR-CRT-01 (ACME source with TLS-ALPN-01): a published challenge
// reaches every data plane replica that advertises acme-challenges/1, the
// publisher returns only after each of them reports the new revision, and
// a withdrawal removes it again.
func TestAcmeChallengePublishAndWithdraw(t *testing.T) {
	e := setupACME(t)
	a := e.connect(t, "dp-a", true, configdist.CapabilityAcmeChallenges)
	b := e.connect(t, "dp-b", true, "other/1", configdist.CapabilityAcmeChallenges)
	ctx := context.Background()
	if err := e.pub.Publish(ctx, challengeFor("App.Example.org", "tok1")); err != nil {
		t.Fatal(err)
	}
	// Returned only after both replicas reported a revision with it, so
	// both must hold it now.
	for _, r := range []*replica{a, b} {
		waitChallenges(t, r, func(cs []*edgev1.AcmeChallenge) bool {
			return len(cs) == 1 && cs[0].GetHost() == "app.example.org" && cs[0].GetToken() == "tok1"
		})
	}
	// A data plane that connects later receives it in its snapshot.
	c := e.connect(t, "dp-c", true, configdist.CapabilityAcmeChallenges)
	waitChallenges(t, c, func(cs []*edgev1.AcmeChallenge) bool { return len(cs) == 1 })
	if err := e.pub.Withdraw(ctx, "app.example.org", "tok1"); err != nil {
		t.Fatal(err)
	}
	for _, r := range []*replica{a, b, c} {
		waitChallenges(t, r, func(cs []*edgev1.AcmeChallenge) bool { return len(cs) == 0 })
	}
	// Withdrawing again changes nothing.
	if err := e.pub.Withdraw(ctx, "app.example.org", "tok1"); err != nil {
		t.Fatal(err)
	}
}

// TestAcmeChallengeCapabilityGate covers ADR-0053 decision 5 (FR-CRT-01):
// with no data plane connected, or with a connected replica that does not
// advertise acme-challenges/1, publishing fails with
// ErrChallengesUnavailable and nothing is published.
func TestAcmeChallengeCapabilityGate(t *testing.T) {
	e := setupACME(t)
	ctx := context.Background()
	if err := e.pub.Publish(ctx, challengeFor("app.example.org", "tok1")); !errors.Is(err, configdist.ErrChallengesUnavailable) {
		t.Fatalf("no data plane: %v", err)
	}
	e.connect(t, "dp-new", true, configdist.CapabilityAcmeChallenges)
	old := e.connect(t, "dp-old", true)
	err := e.pub.Publish(ctx, challengeFor("app.example.org", "tok1"))
	if !errors.Is(err, configdist.ErrChallengesUnavailable) || !strings.Contains(err.Error(), "dp-old") {
		t.Fatalf("old replica: %v", err)
	}
	active, err := store.ActiveAcmeChallenges(ctx, e.pool, time.Now())
	if err != nil || len(active) != 0 {
		t.Fatalf("refused challenge stored: %v %v", active, err)
	}
	// Changes for challenges never reach a stream without the capability.
	if err := e.st.Tx(ctx, func(tx pgx.Tx) error {
		if err := store.PutAcmeChallenge(ctx, tx, store.AcmeChallenge{Host: "x.example.org", Token: "t", Type: 2, KeyAuthorization: "t.k",
			ExpiresAt: time.Now().Add(time.Hour)}, time.Now()); err != nil {
			return err
		}
		_, err := store.BumpRevision(ctx, tx, "test")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(3 * time.Second)
	for {
		select {
		case c := <-old.changes:
			if c.GetUpsertAcmeChallenge() != nil || c.GetDeleteAcmeChallenge() != nil {
				t.Fatalf("acme change sent to a replica without the capability: %v", c)
			}
		case cs := <-old.challenges:
			if len(cs) != 0 {
				t.Fatalf("acme challenges sent to a replica without the capability: %v", cs)
			}
		case <-deadline:
			return
		}
	}
}

// TestAcmeChallengeAckTimeout covers ADR-0053 decision 7 (FR-CRT-01): a
// replica that does not report the revision makes the publisher fail
// after its timeout, naming the replica, instead of telling the ACME
// server too early.
func TestAcmeChallengeAckTimeout(t *testing.T) {
	e := setupACME(t)
	e.connect(t, "dp-silent", false, configdist.CapabilityAcmeChallenges)
	e.pub.Timeout = 500 * time.Millisecond
	err := e.pub.Publish(context.Background(), challengeFor("app.example.org", "tok1"))
	if err == nil || !strings.Contains(err.Error(), "dp-silent") {
		t.Fatalf("publish without acknowledgement: %v", err)
	}
	if active, err := store.ActiveAcmeChallenges(context.Background(), e.pool, time.Now()); err != nil || len(active) != 0 {
		t.Fatalf("unacknowledged challenge not withdrawn: %v %v", active, err)
	}
	// Invalid challenges are refused before anything is stored.
	for _, c := range []*edgev1.AcmeChallenge{
		{Host: "*.example.org", Token: "t", Type: edgev1.AcmeChallengeType_ACME_CHALLENGE_TYPE_TLS_ALPN_01, KeyAuthorization: "t.k", ExpiresAt: timestamppb.Now()},
		{Host: "a.example.org", Token: "t", Type: edgev1.AcmeChallengeType_ACME_CHALLENGE_TYPE_UNSPECIFIED, KeyAuthorization: "t.k", ExpiresAt: timestamppb.Now()},
		{Host: "a.example.org", Token: "t", Type: edgev1.AcmeChallengeType_ACME_CHALLENGE_TYPE_TLS_ALPN_01, KeyAuthorization: "other.k", ExpiresAt: timestamppb.Now()},
		{Host: "a.example.org", Token: "t", Type: edgev1.AcmeChallengeType_ACME_CHALLENGE_TYPE_TLS_ALPN_01, KeyAuthorization: "t.k"},
	} {
		if err := e.pub.Publish(context.Background(), c); err == nil || errors.Is(err, configdist.ErrChallengesUnavailable) {
			t.Errorf("invalid challenge %v: %v", c, err)
		}
	}
}

func waitChallenges(t *testing.T, r *replica, ok func([]*edgev1.AcmeChallenge) bool) {
	t.Helper()
	deadline := time.After(5 * time.Second)
	var last []*edgev1.AcmeChallenge
	for {
		select {
		case cs := <-r.challenges:
			last = cs
			if ok(cs) {
				return
			}
		case <-deadline:
			t.Fatalf("%s holds challenges %v", r.name, last)
		}
	}
}

// TestAcmeChallengeLimitsAndExpiry covers the bounds of ADR-0076
// decision 3 (FR-CRT-01): a publish beyond MaxAcmeChallenges pending
// challenges is refused, an expired challenge is never distributed, and a
// publish replaces the other challenges of its host.
func TestAcmeChallengeLimitsAndExpiry(t *testing.T) {
	e := setupACME(t)
	r := e.connect(t, "dp-a", true, configdist.CapabilityAcmeChallenges)
	ctx := context.Background()
	now := time.Now()
	if _, err := e.pool.Exec(ctx, `INSERT INTO acme_challenges (host, token, type, key_authorization, expires_at)
		SELECT 'h' || i || '.example.org', 't', 2, 't.k', $1 FROM generate_series(1, $2::int) AS i`,
		now.Add(time.Hour), configdist.MaxAcmeChallenges); err != nil {
		t.Fatal(err)
	}
	err := e.pub.Publish(ctx, challengeFor("new.example.org", "tok"))
	if err == nil || !strings.Contains(err.Error(), "pending already") {
		t.Fatalf("publish beyond the limit: %v", err)
	}
	if _, err := e.pool.Exec(ctx, `DELETE FROM acme_challenges`); err != nil {
		t.Fatal(err)
	}
	// An expired row (a crash left it) is never distributed.
	if _, err := e.pool.Exec(ctx, `INSERT INTO acme_challenges (host, token, type, key_authorization, expires_at)
		VALUES ('old.example.org', 'x', 2, 'x.k', $1)`, now.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := e.pub.Publish(ctx, challengeFor("app.example.org", "tok1")); err != nil {
		t.Fatal(err)
	}
	if err := e.pub.Publish(ctx, challengeFor("app.example.org", "tok2")); err != nil {
		t.Fatal(err)
	}
	waitChallenges(t, r, func(cs []*edgev1.AcmeChallenge) bool {
		return len(cs) == 1 && cs[0].GetHost() == "app.example.org" && cs[0].GetToken() == "tok2"
	})
}

// TestConfigStreamCapabilitiesFollowOpenStreams covers ADR-0076
// decision 1: with two streams of one data plane replica, closing the
// newer one leaves the capabilities of the one still open, and closing
// both removes the replica.
func TestConfigStreamCapabilitiesFollowOpenStreams(t *testing.T) {
	e := setupACME(t)
	caps := func() ([]string, bool) {
		got, err := store.ConnectedConfigStreams(context.Background(), e.pool, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range got {
			if s.DataPlaneReplica == "dp-a" {
				return s.Capabilities, true
			}
		}
		return nil, false
	}
	open := func(c ...string) context.CancelFunc {
		ctx, cancel := context.WithCancel(metadata.AppendToOutgoingContext(context.Background(), "replica", "dp-a"))
		stream, err := e.client.WatchConfig(ctx, &edgev1.WatchConfigRequest{Capabilities: c})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := stream.Recv(); err != nil {
			t.Fatal(err)
		}
		return cancel
	}
	until := func(what string, ok func() bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for !ok() {
			if time.Now().After(deadline) {
				c, _ := caps()
				t.Fatalf("%s: capabilities stay at %v", what, c)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	closeOld := open(configdist.CapabilityAcmeChallenges)
	until("old stream", func() bool { c, _ := caps(); return slices.Equal(c, []string{configdist.CapabilityAcmeChallenges}) })
	closeNew := open("other/1")
	until("new stream", func() bool { c, _ := caps(); return slices.Equal(c, []string{"other/1"}) })
	closeNew()
	until("new stream closed", func() bool { c, _ := caps(); return slices.Equal(c, []string{configdist.CapabilityAcmeChallenges}) })
	closeOld()
	until("both closed", func() bool { _, ok := caps(); return !ok })
}
