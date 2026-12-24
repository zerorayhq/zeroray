package edge_test

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	"github.com/zerorayhq/zeroray/internal/contracts/protocheck"
	"github.com/zerorayhq/zeroray/internal/dataplane/edge"
	"github.com/zerorayhq/zeroray/internal/platform/mtls/mtlstest"
	"github.com/zerorayhq/zeroray/internal/policy/grant"
)

// Test identities. IDs are UUIDv7 as the contract requires; the CRM and the
// remote application use the IDs of the IF-6 examples.
const (
	baseDomain  = "example.test"
	portalHost  = "portal.example.test"
	crmHost     = "crm.example.test"
	wikiHost    = "wiki.example.test"
	crmID       = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a72"
	remoteID    = "0190a5c4-1234-7abc-8def-0123456789ab" // the path parameter value of the IF-6 conformance suite
	wikiID      = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a7b"
	telnetID    = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a7e" // remote application without recording
	groupID     = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a74"
	rayID       = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a75"
	certID      = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a7a"
	aliceToken  = "alice-session-token-0123456789abcdefghijklmnop"
	bobToken    = "bob-session-token-0123456789abcdefghijklmnopqr"
	aliceUserID = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a70"
	aliceSessID = "0193a6f0-2c11-7d4e-8b9a-5f1e2d3c4b5a"
)

// harness runs a real Edge against the Edge API fake and a fake tunnel
// server whose streams end in in-process HTTP backends, one per
// application.
type harness struct {
	t       *testing.T
	ca      *mtlstest.CA
	edge    *edge.Edge
	api     *fakes.Edge
	tunnels *fakeTunnels
	addr    string
	revs    chan *edgev1.WatchRevocationsResponse
	// config carries configuration updates after the first snapshot.
	config chan *edgev1.WatchConfigResponse
	jti    atomic.Int64
	// grantKey signs the IF-5 grants Authorize returns; its public key is
	// in the configuration snapshot.
	grantKey ed25519.PrivateKey
	// signKey, when set, signs the grants instead of grantKey (a key the
	// data plane does not know).
	signKey ed25519.PrivateKey
	// grantSID, when set, replaces the session ID in the grants.
	grantSID string
	// grantCtx, when set, replaces the ctx claim in the grants.
	grantCtx string
	// denyToken is denied by Authorize.
	denyToken string
	// staticCert, when set, replaces the snapshot's server certificates
	// (the Kubernetes secret source of FR-CRT-01).
	staticCert *tls.Certificate
	// slowApp's Authorize calls wait for slowGate (or their deadline).
	slowApp  string
	slowGate chan struct{}
	// stop shuts the edge down (idempotent).
	stop func()
	// links, when set by withRealLinks, carry the Edge API; linkFixture
	// is the listener they come from.
	links       *edge.Links
	linkFixture *linkFixture
	// snapHook adjusts the configuration snapshot.
	snapHook func(*edgev1.ConfigSnapshot)
	// watchReq is the latest WatchConfigRequest the edge sent.
	watchReq atomic.Pointer[edgev1.WatchConfigRequest]
}

// harnessOption adjusts the harness or the edge options before start.
type harnessOption func(*harness, *edge.Options)

func withOptions(f func(*edge.Options)) harnessOption {
	return func(_ *harness, o *edge.Options) { f(o) }
}

// withSlowAuthorize makes Authorize for app wait until the test ends.
func withSlowAuthorize(app string) harnessOption {
	return func(h *harness, _ *edge.Options) {
		h.slowApp, h.slowGate = app, make(chan struct{})
		h.t.Cleanup(func() { close(h.slowGate) })
	}
}

// withStaticCertificate serves every name from one static certificate and
// sends no server certificates in the snapshot.
func withStaticCertificate() harnessOption {
	return func(h *harness, o *edge.Options) {
		c := h.ca.Issue(h.t, mtlstest.Options{DNSNames: []string{baseDomain, "*." + baseDomain}, Server: true})
		h.staticCert = &c
		o.StaticCertificate = func() *tls.Certificate { return h.staticCert }
	}
}

func newHarness(t *testing.T, opts ...harnessOption) *harness {
	t.Helper()
	_, gk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, ca: mtlstest.NewCA(t, "public test CA"), revs: make(chan *edgev1.WatchRevocationsResponse, 16), config: make(chan *edgev1.WatchConfigResponse, 16), denyToken: bobToken, grantKey: gk}
	h.api = fakes.StartEdgeAPI(t)
	h.tunnels = newFakeTunnels(t)

	o := edge.Options{
		Logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		Conn:    h.api.Conn(),
		Tunnels: h.tunnels,
	}
	for _, f := range opts {
		f(h, &o)
	}
	h.programAPI()
	h.edge = edge.New(o)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); h.edge.Run(ctx) }()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h.addr = ln.Addr().String()
	go func() { defer wg.Done(); _ = h.edge.ServePublic(ctx, ln) }()
	var once sync.Once
	h.stop = func() { once.Do(func() { edge.Shutdown(cancel, wg.Wait, h.links, 30*time.Second) }) }
	t.Cleanup(h.stop)
	waitFor(t, 5*time.Second, func() bool { return h.edge.Store().Load() != nil })
	return h
}

func waitFor(t *testing.T, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (h *harness) snapshot() *edgev1.WatchConfigResponse {
	cert := h.ca.Issue(h.t, mtlstest.Options{DNSNames: []string{baseDomain, "*." + baseDomain}, Server: true})
	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		h.t.Fatal(err)
	}
	certs := []*edgev1.ServerCertificate{{CertificateId: certID, DnsNames: []string{baseDomain, "*." + baseDomain},
		CertificateChain: cert.Certificate, PrivateKey: keyDER, NotAfter: timestamppb.New(cert.Leaf.NotAfter)}}
	routeCert := certID
	if h.staticCert != nil {
		certs, routeCert = nil, ""
	}
	httpOpts := &edgev1.HttpOptions{ResponseHeaderTimeout: durationpb.New(10 * time.Second), IdleTimeout: durationpb.New(time.Minute)}
	snap := &edgev1.ConfigSnapshot{
		GeneratedAt: timestamppb.Now(),
		Settings: &edgev1.EdgeSettings{BaseDomain: baseDomain, PortalHostname: portalHost, TunnelHostname: "tunnel." + baseDomain,
			DegradedModeMax: durationpb.New(5 * time.Minute), RecordingNotice: map[string]string{"en": "This session is recorded.", "de": "Diese Sitzung wird aufgezeichnet."}},
		Applications: []*edgev1.Application{
			{ApplicationId: crmID, Name: "CRM", Slug: "crm", Protocol: commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_HTTP, RayGroupId: groupID, Enabled: true,
				Http: proto.Clone(httpOpts).(*edgev1.HttpOptions)},
			{ApplicationId: wikiID, Name: "Wiki", Slug: "wiki", Protocol: commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_HTTPS, RayGroupId: groupID, Enabled: true,
				Http: proto.Clone(httpOpts).(*edgev1.HttpOptions)},
			{ApplicationId: remoteID, Name: "Ops bastion", Slug: "ops", Protocol: commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_SSH, RayGroupId: groupID, Enabled: true,
				RecordingMode: edgev1.RecordingMode_RECORDING_MODE_REQUIRED},
			{ApplicationId: telnetID, Name: "Switch console", Slug: "switch", Protocol: commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_TELNET, RayGroupId: groupID, Enabled: true,
				RecordingMode: edgev1.RecordingMode_RECORDING_MODE_OFF},
		},
		Routes: []*edgev1.Route{
			{Hostname: portalHost, Kind: edgev1.RouteKind_ROUTE_KIND_PORTAL, CertificateId: routeCert},
			{Hostname: crmHost, Kind: edgev1.RouteKind_ROUTE_KIND_APPLICATION, ApplicationId: crmID, CertificateId: routeCert},
			{Hostname: wikiHost, Kind: edgev1.RouteKind_ROUTE_KIND_APPLICATION, ApplicationId: wikiID, CertificateId: routeCert},
			{Hostname: "tunnel." + baseDomain, Kind: edgev1.RouteKind_ROUTE_KIND_TUNNEL, CertificateId: routeCert},
		},
		RayGroups: []*edgev1.RayGroup{{RayGroupId: groupID, Name: "dc-a",
			Rays: []*edgev1.Ray{{RayId: rayID, Name: "conn-a1", State: edgev1.RayState_RAY_STATE_ACTIVE}}}},
		ServerCertificates: certs,
		GrantKeys:          h.grantKeySet(),
	}
	if h.snapHook != nil {
		h.snapHook(snap)
	}
	return &edgev1.WatchConfigResponse{Revision: 1, Update: &edgev1.WatchConfigResponse_Snapshot{Snapshot: snap}}
}

// grantKeySet publishes the harness grant key (IF-5 section 1.2).
func (h *harness) grantKeySet() *edgev1.GrantKeySet {
	pub := h.grantKey.Public().(ed25519.PublicKey)
	now := time.Now()
	return &edgev1.GrantKeySet{Keys: []*commonv1.GrantKey{{KeyId: grant.KeyID(pub), PublicKey: pub,
		NotBefore: timestamppb.New(now.Add(-time.Hour)), NotAfter: timestamppb.New(now.Add(48 * time.Hour))}}}
}

func (h *harness) session(token string) *edgev1.Session {
	ex, err := protocheck.FirstExample("zeroray.edge.v1.GetSessionResponse")
	if err != nil {
		h.t.Fatal(err)
	}
	s := ex.(*edgev1.GetSessionResponse).GetSession()
	now := time.Now()
	s.CreatedAt = timestamppb.New(now.Add(-time.Minute))
	s.IdleExpiresAt = timestamppb.New(now.Add(30 * time.Minute))
	s.ExpiresAt = timestamppb.New(now.Add(10 * time.Hour))
	if token == bobToken {
		s.User.UserId = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a7c"
		s.User.DisplayName = "Bob"
		s.SessionId = "0193a6f0-2c11-7d4e-8b9a-5f1e2d3c4b5b"
	} else {
		s.User.UserId = aliceUserID
		s.SessionId = aliceSessID
	}
	return s
}

// grant issues a signed IF-5 grant for the session of token, bound to the
// client context rc as the control plane binds it (access-grant.md 2.1).
func (h *harness) grant(token, app string, rc *edgev1.RequestContext) *edgev1.AccessGrant {
	now := time.Now().Truncate(time.Second)
	n := h.jti.Add(1)
	s := h.session(token)
	jti := fmt.Sprintf("0193a3e5-6c1e-7a40-9b6e-%012x", n)
	ctx, err := grant.ContextHash(rc.GetClientIp(), rc.GetUserAgent())
	if err != nil {
		h.t.Errorf("authorize request context: %v", err)
	}
	if h.grantCtx != "" {
		ctx = h.grantCtx
	}
	sid := s.GetSessionId()
	if h.grantSID != "" {
		sid = h.grantSID
	}
	key := h.grantKey
	if h.signKey != nil {
		key = h.signKey
	}
	tok, err := grant.Issue(context.Background(), grant.Ed25519Signer{Key: key}, grant.Claims{
		JTI: jti, SID: sid, Sub: s.GetUser().GetUserId(), App: app, CG: groupID,
		IAT: now, EXP: now.Add(5 * time.Minute), Ctx: ctx,
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return &edgev1.AccessGrant{
		Token:         tok,
		Jti:           jti,
		ApplicationId: app,
		RayGroupId:    groupID,
		IssuedAt:      timestamppb.New(now),
		ExpiresAt:     timestamppb.New(now.Add(5 * time.Minute)),
		RenewAfter:    timestamppb.New(now.Add(4 * time.Minute)),
		Flags:         &commonv1.GrantFlags{},
	}
}

func (h *harness) programAPI() {
	valid := func(tok string) bool { return tok == aliceToken || tok == bobToken }
	h.api.Handle(edgev1.ConfigService_WatchConfig_FullMethodName, fakes.ServerStream(
		func(ctx context.Context, req *edgev1.WatchConfigRequest, send func(*edgev1.WatchConfigResponse) error) error {
			h.watchReq.Store(req)
			if err := send(h.snapshot()); err != nil {
				return err
			}
			for {
				select {
				case <-ctx.Done():
					return nil
				case u := <-h.config:
					if err := send(u); err != nil {
						return err
					}
				}
			}
		}))
	h.api.Handle(edgev1.AccessService_WatchRevocations_FullMethodName, fakes.ServerStream(
		func(ctx context.Context, _ *edgev1.WatchRevocationsRequest, send func(*edgev1.WatchRevocationsResponse) error) error {
			if err := send(&edgev1.WatchRevocationsResponse{ReplayComplete: true}); err != nil {
				return err
			}
			for {
				select {
				case <-ctx.Done():
					return nil
				case r := <-h.revs:
					if err := send(r); err != nil {
						return err
					}
				}
			}
		}))
	h.api.Handle(edgev1.AuthService_GetSession_FullMethodName, fakes.Unary(
		func(_ context.Context, r *edgev1.GetSessionRequest) (*edgev1.GetSessionResponse, error) {
			if !valid(r.GetSessionToken()) {
				return nil, status.Error(codes.Unauthenticated, "unknown session")
			}
			return &edgev1.GetSessionResponse{Session: h.session(r.GetSessionToken())}, nil
		}))
	h.api.Handle(edgev1.AccessService_Authorize_FullMethodName, fakes.Unary(
		func(ctx context.Context, r *edgev1.AuthorizeRequest) (*edgev1.AuthorizeResponse, error) {
			if h.slowApp != "" && r.GetApplicationId() == h.slowApp {
				select {
				case <-h.slowGate:
				case <-ctx.Done():
				}
				return nil, status.Error(codes.Unavailable, "slow policy")
			}
			if !valid(r.GetSessionToken()) {
				return nil, status.Error(codes.Unauthenticated, "unknown session")
			}
			if r.GetSessionToken() == h.denyToken {
				return &edgev1.AuthorizeResponse{Decision: &edgev1.Decision{Outcome: &edgev1.Decision_Denial{
					Denial: &edgev1.Denial{Reason: edgev1.DenyReason_DENY_REASON_POLICY_DENIED, DecisionId: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a7d"}}}}, nil
			}
			g := h.grant(r.GetSessionToken(), r.GetApplicationId(), r.GetContext())
			res := &edgev1.AuthorizeResponse{Decision: &edgev1.Decision{Outcome: &edgev1.Decision_Grant{Grant: g}}}
			if r.GetApplicationId() == remoteID || r.GetApplicationId() == telnetID {
				res.RemoteParameters = remoteParameters(g)
			}
			return res, nil
		}))
}

// fakeTunnels is a TunnelServer whose streams are served by HTTP backends.
type fakeTunnels struct {
	t        *testing.T
	mu       sync.Mutex
	opens    []*tunnelv1.StreamOpen
	backends map[string]http.Handler
	// raw serves streams of applications without an HTTP backend, for
	// example the remote stream of a remote application.
	raw    map[string]func(net.Conn)
	conns  []net.Conn
	reject *tunnelv1.StreamReject
	// applies counts ApplyConfig calls.
	applies atomic.Int32
	// served counts tunnels handed to ServeTunnel.
	served atomic.Int32
}

func newFakeTunnels(t *testing.T) *fakeTunnels {
	return &fakeTunnels{t: t, backends: map[string]http.Handler{}, raw: map[string]func(net.Conn){}}
}

func (f *fakeTunnels) ServeTunnel(_ context.Context, conn *tls.Conn) error {
	f.served.Add(1)
	return conn.Close()
}
func (f *fakeTunnels) ApplyConfig(*edgev1.ConfigSnapshot)          { f.applies.Add(1) }
func (f *fakeTunnels) ApplyRevocations([]*edgev1.Revocation, bool) {}

func (f *fakeTunnels) OpenStream(_ context.Context, group string, open *tunnelv1.StreamOpen) (net.Conn, *tunnelv1.StreamOpenResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.opens = append(f.opens, proto.Clone(open).(*tunnelv1.StreamOpen))
	if f.reject != nil {
		return nil, &tunnelv1.StreamOpenResult{Result: &tunnelv1.StreamOpenResult_Reject{Reject: f.reject}}, nil
	}
	if serve := f.raw[open.GetApplicationId()]; serve != nil && group == groupID && open.GetAccessGrant() != "" {
		client, server := net.Pipe()
		f.conns = append(f.conns, server)
		go serve(server)
		return client, &tunnelv1.StreamOpenResult{Result: &tunnelv1.StreamOpenResult_Accept{Accept: &tunnelv1.StreamAccept{RayId: rayID}}}, nil
	}
	h := f.backends[open.GetApplicationId()]
	if h == nil || group != groupID || open.GetAccessGrant() == "" {
		return nil, nil, edge.ErrNoTunnel
	}
	client, server := net.Pipe()
	f.conns = append(f.conns, server)
	go serveOne(server, h)
	return client, &tunnelv1.StreamOpenResult{Result: &tunnelv1.StreamOpenResult_Accept{Accept: &tunnelv1.StreamAccept{RayId: rayID}}}, nil
}

func (f *fakeTunnels) openCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.opens)
}

// serveOne serves HTTP/1.1 on one connection.
func serveOne(c net.Conn, h http.Handler) {
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	_ = srv.Serve(&oneConnListener{c: c, done: make(chan struct{})})
}

type oneConnListener struct {
	c         net.Conn
	once      sync.Once
	closeOnce sync.Once
	done      chan struct{}
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	var c net.Conn
	l.once.Do(func() { c = l.c })
	if c != nil {
		return c, nil
	}
	<-l.done
	return nil, net.ErrClosed
}
func (l *oneConnListener) Close() error {
	l.closeOnce.Do(func() { close(l.done) })
	return nil
}

func (l *oneConnListener) Addr() net.Addr { return l.c.LocalAddr() }

// client returns a browser-like client: cookie jar, TLS against the test
// CA with the URL's host as SNI, every host dialed at the edge listener.
func (h *harness) client(h2 bool) *http.Client {
	jar, _ := cookiejar.New(nil)
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: h.ca.Pool, MinVersion: tls.VersionTLS13},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", h.addr)
		},
		ForceAttemptHTTP2: h2,
	}
	if !h2 {
		tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	}
	return &http.Client{Jar: jar, Transport: tr, Timeout: 20 * time.Second}
}

// login puts a portal session cookie for token into the client's jar, as
// a completed OIDC login would.
func login(c *http.Client, token string) {
	u, _ := url.Parse("https://" + portalHost + "/")
	c.Jar.SetCookies(u, []*http.Cookie{{Name: edge.CookiePortal, Value: token, Path: "/", Secure: true, HttpOnly: true}})
}

// rawTLS dials the edge listener with SNI host and ALPN http/1.1.
func (h *harness) rawTLS(host string) (*tls.Conn, *bufio.Reader) {
	h.t.Helper()
	c, err := tls.Dial("tcp", h.addr, &tls.Config{RootCAs: h.ca.Pool, ServerName: host, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS13})
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = c.Close() })
	return c, bufio.NewReader(c)
}

func sessionHash(token string) []byte {
	k := edge.SessionKey(token)
	return k[:]
}

func timestamppbNow(t time.Time) *timestamppb.Timestamp { return timestamppb.New(t) }
