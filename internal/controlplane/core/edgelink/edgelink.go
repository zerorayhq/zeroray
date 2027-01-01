// Package edgelink opens the edge link from a control plane replica to
// every data plane replica and serves the Edge API over it with the gRPC
// roles reversed (sections 4.1, 5.4, 6.2, NFR-SEC-05, ADR-0003 decision 2).
//
// The control plane dials TCP 8443 and is the TLS client; the data plane
// is the TLS server and the gRPC client. Every established, authenticated
// connection is handed to grpc.Server through a net.Listener whose Accept
// returns dialed connections, with transport credentials that expose the
// completed handshake, so handlers authorize by peer identity as usual.
package edgelink

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/stats"
	"google.golang.org/grpc/status"

	"github.com/zerorayhq/zeroray/internal/platform/logging"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
)

// ALPN is the application protocol of the edge link.
const ALPN = "zeroray-edge/1"

// DefaultPort is the edge link port of data plane replicas.
const DefaultPort = "8443"

// Timing of the link (ADR-0003 decision 2: the data plane pings every 15
// seconds and closes the link after 45 seconds without an answer).
const (
	HandshakeTimeout = 10 * time.Second
	// ResolveInterval is how often the targets are resolved while every
	// link is up. A new data plane replica (a rollout, a scale-up) is found
	// only by such a resolution, and it cannot report or serve the edge API
	// before a control plane replica has dialed it: with 30 s a rolling
	// restart left new replicas without a link for up to 30 s, so the
	// replicas they replaced were shown down (#198, run 47496513672). A
	// lookup of the headless Service name is cheap.
	ResolveInterval = 5 * time.Second
	// ResolveMinInterval separates the extra resolutions a failed dial or
	// a lost link asks for, so a replaced replica's address is dropped as
	// soon as the name stops resolving to it (#144).
	ResolveMinInterval = 2 * time.Second
	// SettleMinInterval is the first gap of the resolutions that follow a
	// resolution after which some resolved address has no link yet (the
	// control plane just started, or a replica was added or replaced):
	// they repeat after 1 s, doubling up to the resolve interval, until
	// every resolved address is linked. A dial to the address of a
	// terminated pod can hang for HandshakeTimeout without failing, so the
	// early resolution a failed dial asks for can come late (#203).
	SettleMinInterval = time.Second
	MinBackoff        = 250 * time.Millisecond
	MaxBackoff        = 15 * time.Second
	// NewTargetMaxBackoff caps the redial backoff of an address that has
	// not been linked yet, for its first NewTargetWindow: a starting data
	// plane replica is published by the headless Service (it publishes
	// addresses that are not ready) before it listens, and must not wait
	// up to MaxBackoff once it does (#203). An address that never answers
	// falls back to MaxBackoff after the window.
	NewTargetMaxBackoff = 2 * time.Second
	NewTargetWindow     = time.Minute
	// ServerPingInterval and ServerPingTimeout detect a dead data plane
	// from the control plane side.
	ServerPingInterval = 15 * time.Second
	ServerPingTimeout  = 30 * time.Second
	// CheckTimeout bounds one Check call, so a hanging database cannot
	// hold a handshake or the check of other links (#128).
	CheckTimeout = 5 * time.Second
	// MinReplaceInterval and MaxReplaceInterval bound how often one link
	// is replaced: a replacement that is still superseded (the replica has
	// not switched to its new certificate yet) is retried with backoff,
	// not on every check (#130).
	MinReplaceInterval = 30 * time.Second
	MaxReplaceInterval = 15 * time.Minute
)

// Draining of a replaced (superseded, not revoked) link (#130, ADR-0052):
// the link stays open while it carries unary calls or streams, such as the
// renewal whose revision superseded it or a recording upload, and closes
// once it has been idle for DrainGrace, so the last response is flushed,
// or when the data plane certificate it was established with expires.
const (
	DrainPoll  = 50 * time.Millisecond
	DrainGrace = 2 * time.Second
)

// Listener is a net.Listener whose Accept returns the edge link
// connections the Dialer established. Pass it to grpc.Server.Serve.
type Listener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

// NewListener returns an empty listener.
func NewListener() *Listener {
	return &Listener{conns: make(chan net.Conn), done: make(chan struct{})}
}

// Accept returns the next established link.
func (l *Listener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

// Close stops Accept; links already handed out stay open.
func (l *Listener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

// Addr returns a placeholder address.
func (l *Listener) Addr() net.Addr { return linkAddr{} }

type linkAddr struct{}

func (linkAddr) Network() string { return "edgelink" }
func (linkAddr) String() string  { return "edgelink" }

// offer hands c to Accept; it fails when the listener is closed or ctx ends.
func (l *Listener) offer(ctx context.Context, c net.Conn) error {
	select {
	case l.conns <- c:
		return nil
	case <-l.done:
		return net.ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}

// conn is an established link; closed is closed when gRPC closes it.
type conn struct {
	*tls.Conn
	addr   string // dialed address
	key    string // linkKey
	once   sync.Once
	closed chan struct{}
	// current is set when Check judged the link LinkKeep at admission:
	// it presents the replica's newest certificate.
	current bool
	// since is when the link was established; set under Dialer.mu.
	since time.Time
	// Transport activity for drain: gRPC counts a call as ended once its
	// status is queued, before the last bytes of a large answer are on the
	// wire, so a drained link also waits until its transport is quiet.
	traffic atomic.Uint64 // reads and writes that moved bytes, write starts
	writing atomic.Int64  // writes in progress, possibly blocked on the peer
}

func (c *conn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.traffic.Add(1)
	}
	return n, err
}

func (c *conn) Write(b []byte) (int, error) {
	c.writing.Add(1)
	c.traffic.Add(1)
	defer func() { c.traffic.Add(1); c.writing.Add(-1) }()
	return c.Conn.Write(b)
}

// quiet reports the transport activity counter and whether no write is in
// progress.
func (c *conn) quiet() (traffic uint64, idle bool) {
	idle = c.writing.Load() == 0
	return c.traffic.Load(), idle
}

func (c *conn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		close(c.closed)
		inflight.remove(c.key)
	})
	return err
}

// drain closes c once it has carried no call and moved no bytes for grace
// (looking every poll), when the peer certificate it was established with
// expires, or when ctx ends.
func (c *conn) drain(ctx context.Context, poll, grace time.Duration) {
	calls := inflight.of(c.key)
	var expiry <-chan time.Time
	if certs := c.ConnectionState().PeerCertificates; len(certs) > 0 {
		t := time.NewTimer(time.Until(certs[0].NotAfter))
		defer t.Stop()
		expiry = t.C
	}
	tick := time.NewTicker(poll)
	defer tick.Stop()
	var idleSince time.Time
	var seen, moved uint64
	for {
		select {
		case <-c.closed:
			return
		case <-ctx.Done():
			_ = c.Close()
			return
		case <-expiry:
			_ = c.Close()
			return
		case <-tick.C:
		}
		if calls == nil {
			_ = c.Close()
			return
		}
		active, started := calls.load()
		traffic, writeIdle := c.quiet()
		if active > 0 || started != seen || traffic != moved || !writeIdle {
			// Busy, a call started and ended since the last look, or the
			// transport is still moving the last answer (#130).
			idleSince, seen, moved = time.Time{}, started, traffic
			continue
		}
		if idleSince.IsZero() {
			idleSince = time.Now()
		}
		if time.Since(idleSince) >= grace {
			_ = c.Close()
			return
		}
	}
}

// Credentials are the transport credentials of the grpc.Server on the edge
// link: the TLS handshake already happened in the Dialer, so the server
// handshake only exposes it as credentials.TLSInfo.
func Credentials() credentials.TransportCredentials { return creds{} }

type creds struct{}

var errNotLink = errors.New("edgelink: connection was not established by the edge link dialer")

func (creds) ServerHandshake(c net.Conn) (net.Conn, credentials.AuthInfo, error) {
	lc, ok := c.(*conn)
	if !ok {
		return nil, nil, errNotLink
	}
	return lc, credentials.TLSInfo{
		State:          lc.ConnectionState(),
		CommonAuthInfo: credentials.CommonAuthInfo{SecurityLevel: credentials.PrivacyAndIntegrity},
	}, nil
}

func (creds) ClientHandshake(context.Context, string, net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return nil, nil, errors.New("edgelink: the control plane is never the gRPC client on the edge link")
}

func (creds) Info() credentials.ProtocolInfo {
	return credentials.ProtocolInfo{SecurityProtocol: "tls"}
}

func (c creds) Clone() credentials.TransportCredentials { return c }

func (creds) OverrideServerName(string) error { return nil }

// MaxRecvMsgSize is the largest Edge API message the control plane
// accepts: a recording chunk of at most 4 MiB of plaintext
// (api/spec/recording.md section 3), its 16-byte GCM tag and the fields of
// its WriteChunks message fit with room to spare. gRPC's default of 4 MiB
// would end a session whose recording mode is required at the first full
// chunk.
const MaxRecvMsgSize = 4<<20 + 64<<10

// ServerOptions are the grpc.Server options for the edge link: the
// handshake-exposing credentials, keepalive that accepts the data plane's
// 15-second pings and detects a dead peer, the peer identity check and the
// message size limit.
func ServerOptions() []grpc.ServerOption {
	return []grpc.ServerOption{
		grpc.Creds(Credentials()),
		grpc.MaxRecvMsgSize(MaxRecvMsgSize),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 10 * time.Second, PermitWithoutStream: true}),
		grpc.KeepaliveParams(keepalive.ServerParameters{Time: ServerPingInterval, Timeout: ServerPingTimeout}),
		grpc.StatsHandler(linkStats{}),
		grpc.ChainUnaryInterceptor(unaryIdentity, logging.UnaryServerInterceptor),
		grpc.ChainStreamInterceptor(streamIdentity, logging.StreamServerInterceptor),
	}
}

type replicaKey struct{}

// ReplicaFrom returns the data plane replica name of the peer, set by the
// identity interceptors of ServerOptions.
func ReplicaFrom(ctx context.Context) (string, bool) {
	r, ok := ctx.Value(replicaKey{}).(string)
	return r, ok
}

// WithReplica returns ctx carrying a replica name, for tests of services
// that run without the edge link.
func WithReplica(ctx context.Context, replica string) context.Context {
	return context.WithValue(ctx, replicaKey{}, replica)
}

// peerReplica authorizes the peer of a call: it must present a verified
// data plane identity. The Dialer verified the chain; this is defense in
// depth for every call.
func peerReplica(ctx context.Context) (string, error) {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return "", errNoPeer
	}
	info, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(info.State.PeerCertificates) == 0 {
		return "", errNoPeer
	}
	id, err := mtls.IDFromCert(info.State.PeerCertificates[0])
	if err != nil {
		return "", err
	}
	if id.Role != mtls.RoleDataPlane {
		return "", fmt.Errorf("edgelink: peer %s is not a data plane", id)
	}
	return id.Name, nil
}

var errNoPeer = errors.New("edgelink: no verified peer certificate")

func permissionDenied(err error) error { return status.Error(codes.PermissionDenied, err.Error()) }

type identityStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s identityStream) Context() context.Context { return s.ctx }

func unaryIdentity(ctx context.Context, req any, _ *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
	r, err := peerReplica(ctx)
	if err != nil {
		return nil, permissionDenied(err)
	}
	return h(WithReplica(ctx, r), req)
}

// linkStats counts the calls of every link from gRPC's stats events: a
// call ends at stats.End, after its status is written, so a drained link
// does not close between a handler's return and its response (#130).
type linkStats struct{}

type linkKeyCtx struct{}

func (linkStats) TagConn(ctx context.Context, info *stats.ConnTagInfo) context.Context {
	return context.WithValue(ctx, linkKeyCtx{}, linkKey(info.LocalAddr, info.RemoteAddr))
}

func (linkStats) HandleConn(context.Context, stats.ConnStats) {}

func (linkStats) TagRPC(ctx context.Context, _ *stats.RPCTagInfo) context.Context { return ctx }

func (linkStats) HandleRPC(ctx context.Context, s stats.RPCStats) {
	key, _ := ctx.Value(linkKeyCtx{}).(string)
	n := inflight.of(key)
	if n == nil {
		return
	}
	switch s.(type) {
	case *stats.Begin:
		n.begin()
	case *stats.End:
		n.end()
	}
}

// inflight counts the unary calls and streams per established link, so a
// replaced link is closed only once it is idle (conn.drain).
var inflight = &callCounter{m: map[string]*linkCalls{}}

type callCounter struct {
	mu sync.Mutex
	m  map[string]*linkCalls // linkKey -> calls
}

// linkCalls counts the calls of one link: active in flight, started ever.
type linkCalls struct {
	active  atomic.Int64
	started atomic.Uint64
}

func (l *linkCalls) begin() { l.started.Add(1); l.active.Add(1) }
func (l *linkCalls) end()   { l.active.Add(-1) }

// load reads active before started, so a call that begins in between is
// seen at least as started.
func (l *linkCalls) load() (active int64, started uint64) {
	active = l.active.Load()
	return active, l.started.Load()
}

func (c *callCounter) add(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m[key] = &linkCalls{}
}

func (c *callCounter) remove(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.m, key)
}

func (c *callCounter) of(key string) *linkCalls {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.m[key]
}

// linkKey identifies a link by its TCP endpoints, which the gRPC peer of a
// call carries too.
func linkKey(local, remote net.Addr) string {
	if local == nil || remote == nil {
		return ""
	}
	return local.String() + "|" + remote.String()
}

func streamIdentity(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, h grpc.StreamHandler) error {
	r, err := peerReplica(ss.Context())
	if err != nil {
		return permissionDenied(err)
	}
	return h(srv, identityStream{ss, WithReplica(ss.Context(), r)})
}

// Dialer keeps one edge link open to every data plane replica it finds.
type Dialer struct {
	// Targets are host:port entries; a host that resolves to several
	// addresses (a headless Kubernetes service) yields one link per
	// address. A missing port means 8443.
	Targets []string
	// TLS is the client configuration, typically mtls.MutualClientConfig
	// with mtls.AllowRoles(mtls.RoleDataPlane); ALPN is set by the Dialer.
	TLS *tls.Config
	// Listener receives the established links.
	Listener *Listener
	Logger   *slog.Logger
	// Resolver resolves target hosts; nil means net.DefaultResolver.
	Resolver interface {
		LookupHost(ctx context.Context, host string) ([]string, error)
	}
	// ResolveInterval overrides the re-resolution interval.
	ResolveInterval time.Duration
	// Join, when set, answers replicas that have not joined yet: they
	// negotiate ALPNJoin and send POST /join/v1/join over the dialed
	// connection (ADR-0003 decision 3). Nil offers only ALPN.
	Join Joiner
	// JoinCertificates, when set with Join, returns this replica's
	// certificates for the join connection, one per live component CA root
	// with every live root in its chain (WS11
	// pki.Service.ControlPlaneJoinCertificates, ADR-0047 "Data plane join
	// pin"). A joining replica pins one root and refuses a control plane
	// chain that does not chain to it; when it refuses the certificate of
	// the TLS configuration, the Dialer redials once with each join
	// certificate of another root, in the order given, until one is
	// accepted. Nil presents only the certificate of TLS.
	JoinCertificates func(ctx context.Context) ([]*tls.Certificate, error)
	// Check, when set, judges a link by the certificate chain the data
	// plane presented (leaf first, DER): right after the handshake, where
	// LinkClose refuses the link and anything else offers it, and on every
	// CheckLinks call. Each call gets CheckTimeout. An error means the
	// state is unknown (for example the database is down); the Dialer then
	// falls back to the last state it knows of the peer's identity: a peer
	// Check judged LinkClose stays refused and closed, any other peer is
	// admitted or kept and checked again later (ADR-0049 decision 3,
	// NFR-HA-02). Check itself can fall back further, for example to the
	// revoked serials of the distributed trust bundle. The remembered
	// verdicts live in memory only: a replica that starts while the state
	// cannot be read, and before it has a configuration snapshot, admits
	// every peer the TLS configuration accepts until the state is known.
	Check func(ctx context.Context, chain [][]byte) (LinkAction, error)

	// DrainPoll and DrainGrace override the draining of replaced links
	// (tests); set them before Run. Zero DrainPoll means the default
	// DrainPoll; zero DrainGrace means the default DrainGrace and a
	// negative one no grace.
	DrainPoll, DrainGrace time.Duration
	// MinReplace overrides MinReplaceInterval (tests with certificates of
	// a few seconds); set it before Run. Zero means MinReplaceInterval.
	MinReplace time.Duration

	resolveNow chan struct{} // asks Run for an early resolution

	mu       sync.Mutex
	links    map[string]*linkState // address -> link
	revoked  map[string]bool       // peer identities judged LinkClose or closed by CloseLinks
	draining map[*conn]struct{}    // replaced links waiting for their calls
}

// LinkAction is what the Dialer does with a link after Check (#128, #130).
type LinkAction int

const (
	// LinkKeep keeps the link.
	LinkKeep LinkAction = iota
	// LinkReplace dials a new link to the same address, offers it, and
	// only then closes the old one, so the replica keeps a link throughout
	// (make before break). Used when the replica holds a newer certificate
	// than the one this link was established with.
	LinkReplace
	// LinkClose closes the link at once, or refuses it right after the
	// handshake (a revoked or invalid certificate).
	LinkClose
)

// judge runs Check on the peer chain of c with CheckTimeout and records a
// LinkClose verdict for the peer identity, or clears it on another
// verdict. On an error it returns LinkClose if the identity was judged
// LinkClose before, and the error otherwise.
func (d *Dialer) judge(ctx context.Context, c *conn) (LinkAction, error) {
	cctx, cancel := context.WithTimeout(ctx, CheckTimeout)
	defer cancel()
	action, err := d.Check(cctx, chainOf(c))
	name := peerName(c)
	d.mu.Lock()
	defer d.mu.Unlock()
	if err != nil {
		if d.revoked[name] {
			return LinkClose, nil
		}
		return LinkKeep, err
	}
	if name != "" {
		if action == LinkClose {
			if d.revoked == nil {
				d.revoked = map[string]bool{}
			}
			d.revoked[name] = true
		} else {
			delete(d.revoked, name)
		}
	}
	return action, nil
}

// linkState is the Dialer's view of one address.
type linkState struct {
	up      bool
	c       *conn         // the established link while up
	replace chan struct{} // asks keep for a make-before-break redial
	current chan struct{} // tells keep the link was judged LinkKeep
}

// Up returns the addresses with an established link, sorted.
func (d *Dialer) Up() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []string
	for a, l := range d.links {
		if l.up {
			out = append(out, a)
		}
	}
	sort.Strings(out)
	return out
}

// LinkInfo is an established edge link: the data plane replica named by
// the peer certificate and when the link was established.
type LinkInfo struct {
	Replica string
	Since   time.Time
}

// Links returns the established links by replica name, sorted; links whose
// peer certificate names no data plane replica are left out. A replica
// reached through several addresses appears once per link.
func (d *Dialer) Links() []LinkInfo {
	type est struct {
		c     *conn
		since time.Time
	}
	d.mu.Lock()
	var conns []est
	for _, l := range d.links {
		if l.up && l.c != nil {
			conns = append(conns, est{l.c, l.c.since})
		}
	}
	d.mu.Unlock()
	out := make([]LinkInfo, 0, len(conns))
	for _, e := range conns {
		certs := e.c.ConnectionState().PeerCertificates
		if len(certs) == 0 {
			continue
		}
		id, err := mtls.IDFromCert(certs[0])
		if err != nil || id.Role != mtls.RoleDataPlane {
			continue
		}
		out = append(out, LinkInfo{Replica: id.Name, Since: e.since})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Replica < out[j].Replica })
	return out
}

// state returns the link state of addr, creating it.
func (d *Dialer) state(addr string) *linkState {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.links == nil {
		d.links = map[string]*linkState{}
	}
	l, ok := d.links[addr]
	if !ok {
		l = &linkState{replace: make(chan struct{}, 1), current: make(chan struct{}, 1)}
		d.links[addr] = l
	}
	return l
}

func (d *Dialer) setUp(addr string, c *conn) {
	l := d.state(addr)
	d.mu.Lock()
	defer d.mu.Unlock()
	l.up, l.c = c != nil, c
	if c != nil && c.since.IsZero() {
		c.since = time.Now()
	}
	if c != nil {
		// A request to replace the previous link does not apply to this one.
		select {
		case <-l.replace:
		default:
		}
	}
}

// established returns the established links by address.
func (d *Dialer) established() map[string]*linkState {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := map[string]*linkState{}
	for a, l := range d.links {
		if l.up && l.c != nil {
			out[a] = &linkState{up: true, c: l.c, replace: l.replace, current: l.current}
		}
	}
	return out
}

// CloseLinks closes every established link whose peer certificate names
// an identity match accepts and returns how many it closed. The Dialer
// redials them as usual, so a peer that must stay away is also refused by
// Check or by the TLS configuration (section 8.4, #128).
//
// The identities it closes are remembered as revoked, like a LinkClose
// verdict of Check, and replaced links still draining are closed too.
func (d *Dialer) CloseLinks(match func(mtls.ID) bool) int {
	conns := d.drainingConns()
	est := map[*conn]bool{}
	for _, l := range d.established() {
		est[l.c] = true
		conns = append(conns, l.c)
	}
	n := 0 // established links closed; draining ones are not counted
	for _, c := range conns {
		certs := c.ConnectionState().PeerCertificates
		if len(certs) == 0 {
			continue
		}
		id, err := mtls.IDFromCert(certs[0])
		if err != nil || !match(id) {
			continue
		}
		d.markRevoked(id.String())
		_ = c.Close()
		if est[c] {
			n++
		}
	}
	return n
}

func (d *Dialer) markRevoked(name string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.revoked == nil {
		d.revoked = map[string]bool{}
	}
	d.revoked[name] = true
}

func (d *Dialer) drainingConns() []*conn {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]*conn, 0, len(d.draining))
	for c := range d.draining {
		out = append(out, c)
	}
	return out
}

// closeDraining closes the replaced links of peer that are still draining.
func (d *Dialer) closeDraining(peer string) {
	for _, c := range d.drainingConns() {
		if peerName(c) == peer {
			_ = c.Close()
		}
	}
}

// drainOld lets a replaced link drain (conn.drain); CheckLinks and
// CloseLinks still close it at once when its peer is revoked.
//
// An older link of the same address still draining is closed: only the
// most recently replaced link drains (#130).
func (d *Dialer) drainOld(ctx context.Context, old *conn) {
	d.mu.Lock()
	if d.draining == nil {
		d.draining = map[*conn]struct{}{}
	}
	var older []*conn
	for c := range d.draining {
		if c.addr == old.addr {
			older = append(older, c)
		}
	}
	d.draining[old] = struct{}{}
	poll, grace := d.DrainPoll, d.DrainGrace
	d.mu.Unlock()
	if poll <= 0 {
		poll = DrainPoll
	}
	switch {
	case grace == 0:
		grace = DrainGrace
	case grace < 0:
		grace = 0
	}
	for _, c := range older {
		_ = c.Close()
	}
	go func() {
		old.drain(ctx, poll, grace)
		d.mu.Lock()
		delete(d.draining, old)
		d.mu.Unlock()
	}()
}

// CheckLinks runs Check on every established link, concurrently and each
// with CheckTimeout, and acts on the result: LinkClose closes the link,
// LinkReplace asks for a make-before-break redial, and LinkKeep keeps it.
// An unknown state falls back as described on Check. It returns the
// number of links closed. The caller runs it on every configuration
// revision change and at least once a minute (#128, #130).
func (d *Dialer) CheckLinks(ctx context.Context) int {
	if d.Check == nil {
		return 0
	}
	var mu sync.Mutex
	n := 0
	var wg sync.WaitGroup
	for addr, l := range d.established() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			action, err := d.judge(ctx, l.c)
			switch {
			case err != nil:
				if ctx.Err() == nil {
					d.logger().ErrorContext(ctx, "edge link state unknown; keeping the link of a peer not known to be revoked", "address", addr, "peer", peerName(l.c), "error", err)
				}
			case action == LinkClose:
				d.logger().WarnContext(ctx, "edge link closed: data plane certificate revoked or invalid", "address", addr, "peer", peerName(l.c))
				_ = l.c.Close()
				d.closeDraining(peerName(l.c))
				mu.Lock()
				n++
				mu.Unlock()
			case action == LinkReplace:
				select {
				case l.replace <- struct{}{}:
				default:
				}
			default:
				select {
				case l.current <- struct{}{}:
				default:
				}
			}
		}()
	}
	// Draining links are judged too: a revoked peer loses them at once,
	// also when its established link is gone (ADR-0049 decision 3).
	for _, c := range d.drainingConns() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if action, err := d.judge(ctx, c); err == nil && action == LinkClose {
				d.logger().WarnContext(ctx, "draining edge link closed: data plane certificate revoked or invalid", "peer", peerName(c))
				_ = c.Close()
			}
		}()
	}
	wg.Wait()
	return n
}

func (d *Dialer) logger() *slog.Logger {
	if d.Logger == nil {
		return slog.New(slog.DiscardHandler)
	}
	return d.Logger
}

func chainOf(c *conn) [][]byte {
	var chain [][]byte
	for _, cert := range c.ConnectionState().PeerCertificates {
		chain = append(chain, cert.Raw)
	}
	return chain
}

// admit runs Check right after the handshake: it reports false for a link
// that must be refused. With an unknown state, a peer identity judged
// LinkClose before is refused and any other peer admitted (ADR-0049
// decision 3; failing closed would turn every database blip into an edge
// link outage).
func (d *Dialer) admit(ctx context.Context, c *conn) bool {
	if d.Check == nil {
		return true
	}
	action, err := d.judge(ctx, c)
	if err != nil {
		if ctx.Err() == nil {
			d.logger().ErrorContext(ctx, "edge link state unknown; admitting a peer not known to be revoked", "peer", peerName(c), "error", err)
		}
		return true
	}
	if action == LinkClose {
		// The peer's replaced links still draining go too.
		d.closeDraining(peerName(c))
		return false
	}
	c.current = action == LinkKeep
	return true
}

func (d *Dialer) forget(addr string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.links, addr)
}

// Run resolves the targets periodically and keeps a link to each address
// until ctx ends.
func (d *Dialer) Run(ctx context.Context) error {
	if d.Listener == nil || d.TLS == nil {
		return errors.New("edgelink: Listener and TLS are required")
	}
	logger := d.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	interval := d.ResolveInterval
	if interval == 0 {
		interval = ResolveInterval
	}
	tlsCfg := d.TLS.Clone()
	tlsCfg.NextProtos = []string{ALPN}
	if d.Join != nil {
		var err error
		if tlsCfg, err = joinTLS(d.TLS); err != nil {
			return err
		}
	}
	d.resolveNow = make(chan struct{}, 1)
	running := map[string]context.CancelFunc{}
	var wg sync.WaitGroup
	defer func() {
		for _, cancel := range running {
			cancel()
		}
		wg.Wait()
	}()
	timer := time.NewTimer(interval)
	defer timer.Stop()
	minGap := min(ResolveMinInterval, interval)
	settle := min(SettleMinInterval, interval)
	var last time.Time
	resolved := false // the first resolution adds targets without a log line
	resolveFailures := 0
	for {
		addrs, err := d.resolve(ctx)
		last = time.Now() // the gap counts from the end of a lookup
		next := interval
		if err != nil && ctx.Err() == nil {
			// Warn once; while the name keeps failing, early resolutions
			// repeat every minGap, so repeats are debug messages.
			resolveFailures++
			if resolveFailures == 1 {
				logger.WarnContext(ctx, "edge link target resolution failed", "error", err)
			} else {
				logger.DebugContext(ctx, "edge link target resolution failed again", "failures", resolveFailures, "error", err)
			}
		}
		if err == nil {
			if resolveFailures > 0 && ctx.Err() == nil {
				logger.InfoContext(ctx, "edge link target resolution recovered", "failures", resolveFailures)
			}
			resolveFailures = 0
			for a, cancel := range running {
				if !slices.Contains(addrs, a) {
					// A replaced or removed replica: the name no longer
					// resolves to it, so it is not dialed again (#144).
					logger.InfoContext(ctx, "edge link target removed", "address", a)
					cancel()
					delete(running, a)
					d.forget(a)
				}
			}
			added := false
			for _, a := range addrs {
				if _, ok := running[a]; ok {
					continue
				}
				added = true
				if resolved {
					logger.InfoContext(ctx, "edge link target added", "address", a)
				}
				lctx, cancel := context.WithCancel(ctx)
				running[a] = cancel
				wg.Add(1)
				go func() {
					defer wg.Done()
					d.keep(lctx, a, tlsCfg, logger)
				}()
			}
			resolved = true
			// Until every resolved address is linked, resolve again soon:
			// after 1 s, doubling up to the interval (#203).
			if added {
				settle = min(SettleMinInterval, interval)
			}
			if d.unlinked(addrs) {
				next = settle
				settle = min(settle*2, interval)
			} else {
				settle = min(SettleMinInterval, interval)
			}
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(next)
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
		case <-d.resolveNow:
			// A dial failed or a link went down: the replica may have been
			// replaced. Resolve again soon, at most every minGap.
			if wait := minGap - time.Since(last); wait > 0 {
				select {
				case <-ctx.Done():
					return nil
				case <-time.After(wait):
				}
			}
		}
	}
}

// unlinked reports whether some of addrs has no established link.
func (d *Dialer) unlinked(addrs []string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, a := range addrs {
		if l := d.links[a]; l == nil || !l.up {
			return true
		}
	}
	return false
}

// askResolve asks Run for an early resolution.
func (d *Dialer) askResolve() {
	select {
	case d.resolveNow <- struct{}{}:
	default:
	}
}

// resolve returns the sorted, deduplicated addresses of all targets. It
// fails only when every target fails, so one bad entry does not tear down
// the links of the others.
func (d *Dialer) resolve(ctx context.Context) ([]string, error) {
	var r interface {
		LookupHost(ctx context.Context, host string) ([]string, error)
	} = net.DefaultResolver
	if d.Resolver != nil {
		r = d.Resolver
	}
	var out []string
	var errs []error
	for _, t := range d.Targets {
		host, port, err := net.SplitHostPort(t)
		if err != nil {
			host, port = strings.Trim(t, "[]"), DefaultPort
		}
		if net.ParseIP(host) != nil {
			out = append(out, net.JoinHostPort(host, port))
			continue
		}
		ips, err := r.LookupHost(ctx, host)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, ip := range ips {
			out = append(out, net.JoinHostPort(ip, port))
		}
	}
	if len(out) == 0 && len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// keep dials addr, hands the link to the listener, waits until it closes
// and redials with exponential backoff and jitter.
func (d *Dialer) keep(ctx context.Context, addr string, cfg *tls.Config, logger *slog.Logger) {
	backoff := MinBackoff
	failures := 0 // dial failures since the last link or join
	linked := false
	added := time.Now()
	for ctx.Err() == nil {
		start := time.Now()
		c, err := d.establish(ctx, addr, cfg)
		switch {
		case err == nil:
			failures = 0
			linked = true
			logger.InfoContext(ctx, "edge link up", "address", addr, "peer", peerName(c))
			d.setUp(addr, c)
			d.hold(ctx, addr, cfg, c, logger)
			d.setUp(addr, nil)
			if ctx.Err() == nil {
				logger.InfoContext(ctx, "edge link down", "address", addr)
				d.askResolve()
			}
			if time.Since(start) > MaxBackoff {
				backoff = MinBackoff
			}
		case errors.Is(err, errJoinServed):
			// The replica stores its certificate and serves the edge link
			// on the next connection.
			failures = 0
			logger.InfoContext(ctx, "data plane join answered", "address", addr)
			backoff = MinBackoff
		case ctx.Err() == nil:
			// The first failure is a warning; repeats until the next link
			// are debug messages, so an address that stays unreachable
			// does not flood the log (#144).
			failures++
			if failures == 1 {
				logger.WarnContext(ctx, "edge link dial failed", "address", addr, "error", err)
			} else {
				logger.DebugContext(ctx, "edge link dial failed again", "address", addr, "failures", failures, "error", err)
			}
			d.askResolve()
		}
		// Full jitter between half and all of the backoff.
		wait := backoff/2 + rand.N(backoff/2+1) //nolint:gosec // reconnect jitter, not a secret
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		limit := MaxBackoff
		if !linked && time.Since(added) < NewTargetWindow {
			// A replica that is still starting is linked within about
			// NewTargetMaxBackoff once it listens (#203).
			limit = NewTargetMaxBackoff
		}
		backoff = min(backoff*2, limit)
	}
}

// errRefused is returned by establish for a link Check refused.
var errRefused = errors.New("edgelink: data plane certificate revoked or invalid; link refused")

// establish dials addr, admits the link and offers it to the listener.
func (d *Dialer) establish(ctx context.Context, addr string, cfg *tls.Config) (*conn, error) {
	return d.establishNot(ctx, addr, cfg, nil)
}

// errSameCertificate is returned by establishNot for a replacement that
// presents the certificate of the link it would replace.
var errSameCertificate = errors.New("edgelink: replacement presents the superseded certificate")

// establishNot is establish for a replacement of old: a link that presents
// old's certificate is closed instead of offered, so a replica stuck on a
// superseded certificate does not pile up links (#130).
func (d *Dialer) establishNot(ctx context.Context, addr string, cfg *tls.Config, old *conn) (*conn, error) {
	c, err := d.dial(ctx, addr, cfg)
	if err != nil {
		return nil, err
	}
	c.addr = addr
	if old != nil && sameLeaf(c, old) {
		_ = c.Close()
		return nil, errSameCertificate
	}
	if !d.admit(ctx, c) {
		_ = c.Close()
		return nil, errRefused
	}
	if err := d.Listener.offer(ctx, c); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

// hold waits until the link closes or ctx ends. On a replace request it
// establishes a new link to the same address first and only then lets the
// old one drain: it stays open while it carries unary calls or streams and
// closes after it has been idle for DrainGrace, or when the certificate it
// was established with expires (conn.drain). If the new link fails, the
// old link stays. The data plane picks the link of each call, so moving
// new calls to the replacement is its part (IF-2 "Several links").
//
// Replacements of one link are at least MinReplaceInterval apart, doubling
// up to MaxReplaceInterval while they keep coming: a replica that still
// presents a superseded certificate is not redialed on every check.
func (d *Dialer) hold(ctx context.Context, addr string, cfg *tls.Config, c *conn, logger *slog.Logger) {
	l := d.state(addr)
	minimum := d.MinReplace
	if minimum <= 0 {
		minimum = MinReplaceInterval
	}
	var last time.Time
	interval := minimum
	// retry fires when a skipped or failed replacement is due again, so a
	// replica that switches to its new certificate a moment after the check
	// (its renewal response is still in flight) is replaced without
	// waiting for the next check round.
	retry := time.NewTimer(time.Hour)
	retry.Stop()
	defer retry.Stop()
	replace := func() {
		select {
		case l.replace <- struct{}{}:
		default:
		}
	}
	for {
		select {
		case <-c.closed:
			return
		case <-ctx.Done():
			_ = c.Close()
			return
		case <-l.current:
			// The replica presents its newest certificate: the next
			// renewal is replaced without waiting.
			last, interval = time.Time{}, minimum
			retry.Stop()
		case <-retry.C:
			replace()
		case <-l.replace:
			if !last.IsZero() {
				if wait := interval - time.Since(last); wait > 0 {
					retry.Reset(wait)
					continue
				}
				// Asked again after the previous replacement's interval:
				// the replica still presents an old certificate.
				interval = min(interval*2, MaxReplaceInterval)
			}
			last = time.Now()
			nc, err := d.establishNot(ctx, addr, cfg, c)
			if err != nil {
				if ctx.Err() == nil {
					logger.WarnContext(ctx, "edge link replacement failed; keeping the current link", "address", addr, "error", err)
					retry.Reset(interval)
				}
				continue
			}
			retry.Stop()
			logger.InfoContext(ctx, "edge link replaced", "address", addr, "peer", peerName(nc))
			if nc.current {
				// The replacement presents the newest certificate, so the
				// backoff for a stuck replica starts over, also when no
				// check round judged this link in between (renewals faster
				// than rounds, #130). The next replacement still waits the
				// minimum interval: a replica that renews in a loop cannot
				// make the control plane redial on every renewal.
				last, interval = time.Now(), minimum
			}
			old := c
			c = nc
			d.setUp(addr, c)
			// The old link's calls and streams, such as the renewal whose
			// revision superseded it or a recording upload, run to their end.
			d.drainOld(ctx, old)
		}
	}
}

func (d *Dialer) dial(ctx context.Context, addr string, cfg *tls.Config) (*conn, error) {
	dctx, cancel := context.WithTimeout(ctx, HandshakeTimeout)
	defer cancel()
	var presented *tls.Certificate
	if d.Join != nil && d.JoinCertificates != nil && cfg.GetClientCertificate != nil {
		// Remember the certificate shown, so a refused join is not retried
		// with a join certificate of the same root.
		cfg = cfg.Clone()
		get := cfg.GetClientCertificate
		cfg.GetClientCertificate = func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			c, err := get(cri)
			presented = c
			return c, err
		}
	}
	td := &tls.Dialer{NetDialer: &net.Dialer{KeepAlive: 15 * time.Second}, Config: cfg}
	nc, err := td.DialContext(dctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	tc := nc.(*tls.Conn)
	p := tc.ConnectionState().NegotiatedProtocol
	if p == ALPNJoin && d.Join != nil {
		return nil, d.join(ctx, addr, cfg, tc, presented)
	}
	if p != ALPN {
		_ = tc.Close()
		return nil, fmt.Errorf("edgelink: %s negotiated ALPN %q, want %q", addr, p, ALPN)
	}
	c := &conn{Conn: tc, key: linkKey(tc.LocalAddr(), tc.RemoteAddr()), closed: make(chan struct{})}
	inflight.add(c.key)
	return c, nil
}

// sameLeaf reports whether a and b present the same peer certificate.
func sameLeaf(a, b *conn) bool {
	ac, bc := a.ConnectionState().PeerCertificates, b.ConnectionState().PeerCertificates
	return len(ac) > 0 && len(bc) > 0 && bytes.Equal(ac[0].Raw, bc[0].Raw)
}

func peerName(c *conn) string {
	certs := c.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return ""
	}
	id, err := mtls.IDFromCert(certs[0])
	if err != nil {
		return ""
	}
	return id.String()
}

// PeerAddress returns the peer relay address (port 8444, section 5.4) of
// the data plane replica on the other end of a call's link.
func PeerAddress(ctx context.Context) string {
	p, ok := peer.FromContext(ctx)
	if !ok || p.Addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(p.Addr.String())
	if err != nil {
		return ""
	}
	return net.JoinHostPort(host, "8444")
}
