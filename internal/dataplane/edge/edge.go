// Package edge is the data plane edge (specification section 5.4, WS4): the
// 8443 listener for the edge link and the data plane join, the 443 listener
// with SNI routing for the portal, application and tunnel hostnames, the
// Portal API (IF-6), session and application cookies with the cross-host
// authentication redirect, the policy enforcement point, and the IF-4 relay
// on the tunnel hostname. HTTP forwarding is in package httpproxy, tunnels
// in the WS5 tunnel server (TunnelServer). See README.md.
package edge

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/dataplane/remote"
	"github.com/zerorayhq/zeroray/internal/platform/logging"
	"github.com/zerorayhq/zeroray/internal/platform/metrics"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
	"github.com/zerorayhq/zeroray/internal/policy/grant"
)

// Options configure an Edge.
type Options struct {
	Logger *slog.Logger
	// Replica names this data plane replica in its own audit events.
	Replica string
	// Conn reaches the Edge API: the link pool in production, a fake in
	// tests.
	Conn grpc.ClientConnInterface
	// Links, when set, is the link pool behind Conn; the watch loops wait
	// for a link before subscribing.
	Links *Links
	// Tunnels is the WS5 tunnel server; nil means NoTunnels.
	Tunnels TunnelServer
	// StaticCertificate serves names no configured certificate covers, for
	// example a certificate mounted from a Kubernetes secret (FR-CRT-01).
	StaticCertificate func() *tls.Certificate
	// SelfSigned generates a self-signed certificate for names nothing else
	// covers (development, FR-CRT-01).
	SelfSigned bool
	// Portal serves the portal single-page application (WS8, its
	// web/portal.Handler): every portal host path outside the Portal API and
	// the remote channel, and the denied, error and asset paths under
	// /.zeroray/ on application hosts. Nil serves a placeholder portal page
	// and the data plane's own denied and error pages.
	Portal http.Handler
	// TrustedProxies are the load balancer addresses that must send a
	// PROXY protocol (v1 or v2) header on the public listener; the header
	// is never read from other peers (#55). Empty disables PROXY protocol.
	TrustedProxies []netip.Prefix
	// ForwardedProxies are the reverse proxies whose X-Forwarded-For
	// header carries the client address of portal and application
	// requests; they must send it, and it is ignored from other peers
	// (#173). Empty ignores X-Forwarded-For from everyone.
	ForwardedProxies []netip.Prefix
	// PeerIdentity, when set, enables the peer relay (ADR-0039): streams
	// for groups without a local tunnel go to a replica that holds one,
	// authenticated with this replica identity. Serve the other direction
	// with a PeerListener.
	PeerIdentity *Identity
	// TrustProxyRequestID adopts X-Request-ID from clients; false for the
	// internet-facing listener.
	TrustProxyRequestID bool
	// Metrics registers the data plane metric set of observability.md
	// section 3.4 (including the WS6 remote channel metrics); nil
	// registers nothing. Edge.Metrics returns the set.
	Metrics prometheus.Registerer
}

// Edge is the data plane edge of one replica.
type Edge struct {
	// appliedRevision is the configuration revision last handed to the
	// tunnel server; a tunnel map update keeps the revision (section 6.2).
	appliedRevision atomic.Uint64
	appliedOnce     atomic.Bool

	logger  *slog.Logger
	conn    grpc.ClientConnInterface
	links   *Links
	tunnels TunnelServer
	store   ConfigStore
	pep     *PEP
	sealer  Sealer
	tickets ticketCache
	limiter rateLimiter
	auth    edgev1.AuthServiceClient
	access  edgev1.AccessServiceClient
	enroll  edgev1.EnrollmentServiceClient
	portal  http.Handler
	remote  *remote.Handler
	events  *eventReporter
	// remoteActive counts running remote channel handlers, so shutdown
	// can wait for their session_end events before the final flush.
	remoteActive activeGroup

	// accessRequests relays the portal's access request calls (ADR-0069).
	accessRequests edgev1.AccessRequestServiceClient
	// requestLimiter limits access request creation per user (section 8.3).
	requestLimiter rateLimiter

	staticCert func() *tls.Certificate
	selfSigned bool
	ssMu       sync.Mutex
	sealMu     sync.Mutex
	sealCert   *tls.Certificate // certificate the sealing key was derived from
	ssCerts    map[string]*tls.Certificate
	acmeCerts  acmeCerts // TLS-ALPN-01 validation certificates (ADR-0053)
	trustReqID bool

	trustedProxies   []netip.Prefix
	forwardedProxies []netip.Prefix
	// proxyTimeout, when set, replaces handshakeTimeout for reading the
	// PROXY header (tests shorten it).
	proxyTimeout atomic.Int64

	replica string // replica name in audit events

	dm *metrics.DataPlane // nil without Options.Metrics

	// now is the clock of the rate limiter; nil means time.Now (tests
	// freeze it).
	now func() time.Time
}

func (e *Edge) clock() time.Time {
	if e.now != nil {
		return e.now()
	}
	return time.Now()
}

// New returns an Edge.
func New(o Options) *Edge {
	if o.Tunnels == nil {
		o.Tunnels = NoTunnels{}
	}
	e := &Edge{
		logger:     o.Logger,
		conn:       o.Conn,
		links:      o.Links,
		tunnels:    o.Tunnels,
		auth:       edgev1.NewAuthServiceClient(o.Conn),
		access:     edgev1.NewAccessServiceClient(o.Conn),
		enroll:     edgev1.NewEnrollmentServiceClient(o.Conn),
		portal:     o.Portal,
		staticCert: o.StaticCertificate,
		selfSigned: o.SelfSigned,
		ssCerts:    map[string]*tls.Certificate{},
		trustReqID: o.TrustProxyRequestID,

		trustedProxies:   o.TrustedProxies,
		forwardedProxies: o.ForwardedProxies,
		replica:          o.Replica,

		accessRequests: edgev1.NewAccessRequestServiceClient(o.Conn),
	}
	if o.PeerIdentity != nil {
		e.tunnels = &relayTunnels{TunnelServer: o.Tunnels, e: e, id: o.PeerIdentity}
	} else if _, ok := o.Tunnels.(tunnelWaiter); ok {
		e.tunnels = &relayTunnels{TunnelServer: o.Tunnels, e: e} // the wait for a tunnel, no peers
	}
	if o.Metrics != nil {
		e.dm = metrics.NewDataPlane(o.Metrics)
		e.tunnels = &meteredTunnels{TunnelServer: e.tunnels, m: e.dm}
	}
	e.events = newEventReporter(o.Conn, o.Links, o.Logger)
	e.remote = e.newRemote(o)
	e.pep = &PEP{Access: e.access, Auth: e.auth, Tunnels: e.tunnels, Logger: o.Logger, DegradedMax: e.degradedMax,
		Keys: e.grantKeys, ExpectedGroup: e.expectedGroup, Lockout: e.sessionLockout, UserLockout: e.userLockout}
	e.store.OnChange(e.configChanged)
	return e
}

// Store returns the configuration store.
func (e *Edge) Store() *ConfigStore { return &e.store }

// PEP returns the policy enforcement point.
func (e *Edge) PEP() *PEP { return e.pep }

// grantKeys returns the grant verification keys of the current
// configuration (IF-5 section 1.2), none before the first snapshot.
func (e *Edge) grantKeys() []grant.Key {
	if c := e.store.Load(); c != nil {
		return c.GrantKeys()
	}
	return nil
}

// expectedGroup is the local allow-list of IF-5 step 8: an enabled
// application of the current configuration and its ray group.
func (e *Edge) expectedGroup(app string) (string, bool) {
	c := e.store.Load()
	if c == nil {
		return "", false
	}
	a := c.Application(app)
	if a == nil || !a.GetEnabled() {
		return "", false
	}
	return a.GetRayGroupId(), true
}

func (e *Edge) degradedMax() time.Duration {
	if c := e.store.Load(); c != nil {
		if d := c.Settings().GetDegradedModeMax().AsDuration(); d > 0 {
			return d
		}
	}
	return 5 * time.Minute
}

func (e *Edge) configChanged(c *Config) {
	e.pep.InvalidateVerifications()
	if c.SkippedChanges > 0 {
		e.logger.Warn("configuration changes of unknown types skipped", "revision", c.Revision, "count", c.SkippedChanges)
	}
	if e.appliedOnce.Load() && e.appliedRevision.Load() == c.Revision {
		// Only the tunnel map changed (a delta that keeps the revision).
		// The tunnel server does not use the map, and handing it the
		// snapshot again makes it report its tunnels, which bumps the map
		// generation and sends the next such delta: a loop of about ten
		// applies a second (issue #64).
		e.logger.Debug("tunnel map updated", "revision", c.Revision, "generation", c.Snapshot.GetTunnelMap().GetGeneration())
		return
	}
	for _, err := range c.Skipped {
		e.logger.Error("configuration entry skipped", "revision", c.Revision, "error", err)
	}
	e.refreshSealKey()
	e.tunnels.ApplyConfig(c.Snapshot)
	e.appliedRevision.Store(c.Revision)
	e.appliedOnce.Store(true)
	e.logger.Info("configuration applied", "revision", c.Revision)
}

// refreshSealKey derives the sealing key from the certificate the portal
// host currently serves, whatever its source: the configuration snapshot,
// the static certificate or the self-signed fallback (ADR-0022).
func (e *Edge) refreshSealKey() {
	cfg := e.store.Load()
	if cfg == nil || cfg.PortalHost() == "" {
		return
	}
	c, err := e.getCertificate(&tls.ClientHelloInfo{ServerName: cfg.PortalHost()})
	if err != nil || c == nil {
		return
	}
	e.sealMu.Lock()
	defer e.sealMu.Unlock()
	if c == e.sealCert {
		return
	}
	der, err := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
	if err == nil {
		err = e.sealer.SetSecret(der)
	}
	if err != nil {
		e.logger.Error("sealing key derivation failed", "error", err)
		return
	}
	e.sealCert = c
}

// Run runs the configuration and revocation streams and grant renewal
// until ctx ends.
func (e *Edge) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, f := range []func(context.Context){e.watchConfig, e.watchRevocations, e.pep.RenewLoop, e.tickets.cleanupLoop, e.runEvents} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f(ctx)
		}()
	}
	wg.Wait()
}

// remoteDrainTimeout bounds how long shutdown waits for remote channels to
// close (recordings finish, session_end is emitted) before the audit
// reporter's final flush.
const remoteDrainTimeout = 10 * time.Second

// runEvents runs the audit event reporter. When ctx ends it first closes
// the remote channels and waits for their handlers to return, so their
// access.session_end events are queued before the reporter's final flush
// (FR-AUD-01).
func (e *Edge) runEvents(ctx context.Context) {
	evctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	go func() {
		select {
		case <-ctx.Done():
		case <-evctx.Done():
			return
		}
		e.remote.Shutdown()
		if !e.remoteActive.wait(remoteDrainTimeout) {
			e.logger.Warn("remote channels still open after the shutdown drain; their session_end events may be lost",
				"open", e.remoteActive.count(), "timeout", remoteDrainTimeout)
		}
		cancel()
	}()
	e.events.run(evctx)
}

// activeGroup counts running handlers and lets shutdown wait until none
// runs. Unlike sync.WaitGroup, enter may race with wait.
type activeGroup struct {
	mu   sync.Mutex
	n    int
	idle chan struct{} // closed when n drops to zero
}

func (g *activeGroup) enter() {
	g.mu.Lock()
	g.n++
	g.mu.Unlock()
}

func (g *activeGroup) leave() {
	g.mu.Lock()
	g.n--
	if g.n == 0 && g.idle != nil {
		close(g.idle)
		g.idle = nil
	}
	g.mu.Unlock()
}

// count returns the number of running handlers.
func (g *activeGroup) count() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.n
}

// wait reports whether no handler runs, waiting up to d.
func (g *activeGroup) wait(d time.Duration) bool {
	g.mu.Lock()
	if g.n == 0 {
		g.mu.Unlock()
		return true
	}
	if g.idle == nil {
		g.idle = make(chan struct{})
	}
	idle := g.idle
	g.mu.Unlock()
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-idle:
		return true
	case <-t.C:
		return false
	}
}

// configStaleAfter is how long a configuration snapshot counts after the
// replica lost every edge link (observability.md section 2.2, NFR-HA-02).
const configStaleAfter = 5 * time.Minute

// Ready is the readiness check "config" (observability.md section 2.2): a
// configuration snapshot is loaded, and after losing every edge link it
// counts for configStaleAfter, then the check fails.
func (e *Edge) Ready(context.Context) error {
	if e.store.Load() == nil {
		return errors.New("no configuration received yet")
	}
	if e.links != nil {
		if since, down := e.links.DownSince(); down && time.Since(since) > configStaleAfter {
			return errors.New("no edge link to the control plane for over 5 minutes")
		}
	}
	return nil
}

// TLSReady is the readiness check "tls" (observability.md section 2.2): a
// server certificate for the portal host is loaded.
func (e *Edge) TLSReady(context.Context) error {
	cfg := e.store.Load()
	if cfg == nil || cfg.PortalHost() == "" {
		return errors.New("portal host unknown: no configuration received yet")
	}
	if c, err := e.getCertificate(&tls.ClientHelloInfo{ServerName: cfg.PortalHost()}); err != nil || c == nil {
		return errors.New("no server certificate for the portal host")
	}
	return nil
}

// Handler routes requests on the 443 listener by host (section 5.4).
func (e *Edge) Handler() http.Handler {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cfg := e.store.Load()
		if cfg == nil {
			problem.Write(w, r, problem.New(problem.KindUnavailable, "the data plane has no configuration yet"))
			return
		}
		host := hostOnly(r.Host)
		route := cfg.Route(host)
		if route == nil && host == cfg.PortalHost() {
			route = &edgev1.Route{Hostname: host, Kind: edgev1.RouteKind_ROUTE_KIND_PORTAL}
		}
		switch route.GetKind() {
		case edgev1.RouteKind_ROUTE_KIND_PORTAL:
			e.observe(w, r, e.forwarded(func(w http.ResponseWriter, r *http.Request) { e.servePortal(w, r, cfg) }))
		case edgev1.RouteKind_ROUTE_KIND_APPLICATION:
			app := cfg.Application(route.GetApplicationId())
			if app == nil {
				problem.Write(w, r, problem.New(problem.KindNotFound, "unknown host"))
				return
			}
			e.observe(w, r, e.forwarded(func(w http.ResponseWriter, r *http.Request) { e.serveApplication(w, r, cfg, host, app) }))
		case edgev1.RouteKind_ROUTE_KIND_TUNNEL:
			e.serveTunnelHTTP(w, r)
		default:
			problem.Write(w, r, problem.New(problem.KindNotFound, "unknown host"))
		}
	})
	return logging.TrustedMiddleware(func(*http.Request) bool { return e.trustReqID }, h)
}

// ServePublic serves the 443 listener: TLS with the certificate for the
// SNI name, the tunnel ALPN handed to the tunnel server, HTTP/1.1 and HTTP/2
// to Handler (section 5.4, FR-ACC-01).
func (e *Edge) ServePublic(ctx context.Context, ln net.Listener) error {
	httpLn := newChanListener(ln.Addr())
	srv := &http.Server{
		Handler:           e.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h2", "http/1.1"}},
		ErrorLog:          slog.NewLogLogger(e.logger.Handler(), slog.LevelWarn),
		BaseContext:       func(net.Listener) context.Context { return context.WithoutCancel(ctx) },
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(httpLn) }()
	go func() {
		<-ctx.Done()
		_ = ln.Close()
		// Remote channels are hijacked connections that http.Server.Shutdown
		// does not track: close them with 1001 (IF-7 section 5).
		e.remote.Shutdown()
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, GetConfigForClient: e.publicTLSConfig}
	var backoff acceptBackoff
	for {
		conn, err := ln.Accept()
		if err != nil && ctx.Err() == nil && backoff.retry(ctx, err, e.logger, "public") {
			continue
		}
		backoff.ok()
		if err != nil {
			_ = httpLn.Close()
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				if serr := <-errc; serr != nil && !errors.Is(serr, http.ErrServerClosed) && !errors.Is(serr, net.ErrClosed) {
					return serr
				}
				return nil
			}
			return err
		}
		go e.handlePublic(ctx, conn, cfg, httpLn)
	}
}

func (e *Edge) handlePublic(ctx context.Context, raw net.Conn, cfg *tls.Config, httpLn *chanListener) {
	if trustedPeer(raw.RemoteAddr(), e.trustedProxies) {
		// A trusted load balancer must send a PROXY protocol header; it
		// carries the client address for rate limits, the request context
		// and X-Forwarded-For (#55).
		// One deadline for the whole header: a peer that trickles it byte
		// by byte is cut off after handshakeTimeout all the same.
		timeout := handshakeTimeout
		if d := time.Duration(e.proxyTimeout.Load()); d > 0 {
			timeout = d
		}
		_ = raw.SetReadDeadline(time.Now().Add(timeout))
		pc, err := readProxyHeader(raw)
		if err != nil {
			e.logger.Debug("public listener: PROXY protocol header refused", "remote", raw.RemoteAddr().String(), "error", err)
			_ = raw.Close()
			return
		}
		_ = raw.SetReadDeadline(time.Time{})
		raw = pc
	}
	conn := tls.Server(raw, cfg)
	hctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	err := conn.HandshakeContext(hctx)
	cancel()
	if err != nil {
		_ = conn.Close()
		return
	}
	if conn.ConnectionState().NegotiatedProtocol == ALPNACME {
		// A TLS-ALPN-01 validation ends with the handshake; nothing is
		// served on it (RFC 8737 section 3, ADR-0053).
		_ = conn.Close()
		return
	}
	if conn.ConnectionState().NegotiatedProtocol == ALPNTunnel {
		if len(conn.ConnectionState().PeerCertificates) == 0 {
			_ = conn.Close()
			return
		}
		if err := e.tunnels.ServeTunnel(ctx, conn); err != nil && ctx.Err() == nil {
			e.logger.InfoContext(ctx, "ray tunnel ended", "remote", conn.RemoteAddr().String(), "error", err)
		}
		return
	}
	if !httpLn.deliver(conn) {
		_ = conn.Close()
	}
}

func (e *Edge) publicTLSConfig(hello *tls.ClientHelloInfo) (*tls.Config, error) {
	name := strings.ToLower(hello.ServerName)
	cfg := e.store.Load()
	// ACME TLS-ALPN-01 comes before SNI routing, for every route kind
	// (ADR-0053 decision 4): only a host with a pending challenge and a
	// ClientHello that offers acme-tls/1 alone.
	if ch := cfg.acmeChallengeFor(hello, e.clock()); ch != nil {
		return e.acmeTLSConfig(ch)
	}
	if cfg != nil {
		if r := cfg.Route(name); r != nil && r.GetKind() == edgev1.RouteKind_ROUTE_KIND_TUNNEL {
			return e.tunnelTLSConfig(cfg), nil
		}
	}
	return &tls.Config{
		MinVersion:     tls.VersionTLS13,
		GetCertificate: e.getCertificate,
		NextProtos:     []string{"h2", "http/1.1"},
	}, nil
}

// tunnelTLSConfig serves the tunnel hostname: ray tunnels need a
// client certificate (ALPN zeroray-tunnel/1); the IF-4 relay accepts
// enrollment without one and renewal with one (HTTP/1.1).
func (e *Edge) tunnelTLSConfig(cfg *Config) *tls.Config {
	pool := cfg.TrustPool()
	return &tls.Config{
		MinVersion:     tls.VersionTLS13,
		GetCertificate: e.getCertificate,
		NextProtos:     []string{ALPNTunnel, "http/1.1"},
		ClientAuth:     tls.RequestClientCert,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				if cs.NegotiatedProtocol == ALPNTunnel {
					return errors.New("edge: tunnel without client certificate")
				}
				return nil
			}
			if pool == nil {
				return errors.New("edge: no trust bundle for client certificates")
			}
			id, err := mtls.VerifyPeer(cs.PeerCertificates, pool, x509.ExtKeyUsageClientAuth)
			if err != nil {
				return err
			}
			return e.checkRay(id, cs.PeerCertificates[0].SerialNumber.Text(16))
		},
	}
}

func (e *Edge) checkRay(id mtls.ID, serialHex string) error {
	if id.Role != mtls.RoleRay {
		return errors.New("edge: client certificate is not a ray identity")
	}
	cfg := e.store.Load()
	if cfg == nil {
		return errors.New("edge: no configuration")
	}
	if cfg.CertificateRevoked(strings.ToLower(serialHex)) {
		return errors.New("edge: ray certificate revoked")
	}
	c := cfg.Ray(id.Name)
	if c == nil || (c.GetState() != edgev1.RayState_RAY_STATE_ACTIVE && c.GetState() != edgev1.RayState_RAY_STATE_DISABLED) {
		return errors.New("edge: ray unknown or revoked")
	}
	return nil
}

// getCertificate selects the server certificate for the SNI name: from the
// configuration (hot reload with every revision), else the static
// certificate, else a self-signed one in development (FR-CRT-01).
func (e *Edge) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	name := strings.ToLower(hello.ServerName)
	if cfg := e.store.Load(); cfg != nil {
		if sc := cfg.certificateFor(name); sc != nil {
			return sc.cert, nil
		}
	}
	if e.staticCert != nil {
		if c := e.staticCert(); c != nil {
			return c, nil
		}
	}
	if e.selfSigned {
		if name == "" {
			name = "zeroray.invalid"
		}
		e.ssMu.Lock()
		defer e.ssMu.Unlock()
		if c := e.ssCerts[name]; c != nil && time.Now().Before(c.Leaf.NotAfter.Add(-time.Hour)) {
			return c, nil
		}
		c, err := selfSignedCertificate(name, 7*24*time.Hour, name)
		if err != nil {
			return nil, err
		}
		e.ssCerts[name] = &c
		return &c, nil
	}
	return nil, errors.New("edge: no certificate for this name")
}

func hostOnly(hostport string) string {
	h := hostport
	if host, _, err := net.SplitHostPort(hostport); err == nil {
		h = host
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

// requestContext collects the client context of a browser request
// (section 5.3, IF-2 RequestContext).
func requestContext(r *http.Request) *edgev1.RequestContext {
	ip := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		ip = host
	}
	hints := map[string]string{}
	for k, v := range r.Header {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "sec-ch-ua") && len(v) > 0 {
			hints[lk] = v[0]
		}
	}
	return &edgev1.RequestContext{
		ClientIp:       ip,
		UserAgent:      r.UserAgent(),
		ClientHints:    hints,
		AcceptLanguage: r.Header.Get("Accept-Language"),
		RequestId:      logging.RequestID(r.Context()),
	}
}

func clientIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

// chanListener is a net.Listener fed with connections whose TLS handshake
// the public listener already completed.
type chanListener struct {
	addr net.Addr
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func newChanListener(addr net.Addr) *chanListener {
	return &chanListener{addr: addr, ch: make(chan net.Conn), done: make(chan struct{})}
}

func (l *chanListener) deliver(c net.Conn) bool {
	select {
	case l.ch <- c:
		return true
	case <-l.done:
		return false
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *chanListener) Addr() net.Addr { return l.addr }
