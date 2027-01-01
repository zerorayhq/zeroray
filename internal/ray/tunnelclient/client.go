// Package tunnelclient is the ray end of the IF-3 tunnel
// (api/proto/zeroray/tunnel/v1/README.md, specification sections 5.5 and
// 6.3): it dials the data plane on TCP 443 only (FR-CON-01, NFR-SEC-02),
// speaks TLS 1.3 with mutual authentication and ALPN zeroray-tunnel/1,
// runs yamux as the client, opens the control stream, negotiates the
// version, keeps the tunnel alive with Ping/Pong and reconnects with
// exponential backoff and jitter. It never listens on a socket.
//
// What the ray does with configuration, revocations and data streams
// is the Handler's business (package agent).
package tunnelclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/tunnelframe"
)

// SupportedVersions are the IF-3 protocol versions this ray speaks.
var SupportedVersions = []uint32{tunnelframe.ProtocolVersion}

// ErrRayRevoked is returned by Run when this ray was revoked: the data
// plane relayed a control-plane-signed ray revocation that the handler
// confirmed (FR-CON-05, ADR-0094). The ray must not reconnect with its
// current certificate.
var ErrRayRevoked = errors.New("tunnelclient: ray revoked")

// Handler is the ray logic behind the tunnels.
type Handler interface {
	// Hello returns the first control frame for a new tunnel. The client
	// sets supported_versions when it is empty.
	Hello() *tunnelv1.Hello
	// HandleConfig processes a ConfigUpdate.
	HandleConfig(t *Tunnel, u *tunnelv1.ConfigUpdate)
	// HandleRevoke applies the grant and scope entries of a Revoke. The
	// client marks the tunnel's initial revocation list as received after
	// it returns. For r.ray_revoked the client then asks
	// ConfirmRayRevocation with r.ray_revocation.
	HandleRevoke(t *Tunnel, r *tunnelv1.Revoke)
	// ConfirmRayRevocation verifies a control-plane-signed RayRevocation
	// (nil when the data plane sent none) from Revoke.ray_revocation or
	// Close.ray_revocation. When it verifies, the handler records the
	// revocation for good and returns true, and the client stops every
	// tunnel (ErrRayRevoked). Otherwise ray_revoked or CLOSE_CODE_REVOKED is
	// a claim of that data plane only: the client ends just that tunnel and
	// reconnects it with backoff (ADR-0094 decision 2.5).
	ConfirmRayRevocation(m *commonv1.SignedMessage) bool
	// HandleTrustUpdate applies the signed root rotations of a TrustUpdate
	// (ADR-0094 decision 3). Entries that fail are the handler's to log;
	// they never close the tunnel.
	HandleTrustUpdate(t *Tunnel, u *tunnelv1.TrustUpdate)
	// HandleStream owns a data stream the data plane opened; it must close
	// conn. The stream counts as open on its tunnel until HandleStream
	// returns, so a rotated tunnel is retired only after that (or at its
	// certificate's expiry); HandleStream should return only when the
	// stream is finished.
	HandleStream(t *Tunnel, conn net.Conn)
	// Health returns the periodic health report.
	Health() *tunnelv1.Health
}

// Config configures the client.
type Config struct {
	// Endpoints returns the tunnel endpoints (host:port); the client
	// rotates through them.
	Endpoints func() []string
	// TLSConfig returns the TLS configuration for one dial to the
	// endpoint host. The client sets ServerName (when empty), NextProtos
	// and the minimum version.
	TLSConfig func(host string) (*tls.Config, error)
	// Handler receives control messages and data streams.
	Handler Handler
	// Tunnels is the number of tunnels kept open; 0 means 2 (section 5.5).
	Tunnels int
	// Dial opens the TCP connection; nil uses net.Dialer.
	Dial func(ctx context.Context, addr string) (net.Conn, error)
	// DialSecured, when set, replaces TCP dial and TLS: it returns a
	// connection on which yamux runs directly. The IF-3 contract suite and
	// tests use it with in-memory data planes; production leaves it nil.
	DialSecured func(ctx context.Context, addr string) (net.Conn, error)
	// Logger; nil discards.
	Logger *slog.Logger

	// Timing; zero values use the contract values.
	KeepaliveInterval time.Duration // 15 s
	KeepaliveTimeout  time.Duration // 45 s
	HealthInterval    time.Duration // 10 s
	HandshakeTimeout  time.Duration // 15 s
	BackoffMin        time.Duration // 500 ms
	BackoffMax        time.Duration // 30 s
	RetireCheck       time.Duration // 1 s: how often a rotated tunnel checks for its last stream

	// Replica spreading (ADR-0080). A new tunnel that lands on a data
	// plane replica another tunnel of this ray already holds is closed
	// and redialed, up to SpreadAttempts times in a row (0 means 4, a
	// negative value turns spreading off); after that it is kept, and
	// every SpreadRecheck (0 means 30 s, doubling up to 10 minutes) the
	// slot tries once more to move it to another replica,
	// make-before-break.
	SpreadAttempts int
	SpreadRecheck  time.Duration
}

// maxSpreadRecheck caps the doubling SpreadRecheck interval.
const maxSpreadRecheck = 10 * time.Minute

// errSameReplica is returned by connect when the new tunnel landed on a
// replica another tunnel of this ray already holds and the caller asked
// for another replica; the tunnel was closed with CLOSE_CODE_SHUTDOWN.
var errSameReplica = errors.New("tunnelclient: replica already holds a tunnel of this ray")

// Client keeps the ray's tunnels open.
type Client struct {
	cfg Config
	log *slog.Logger

	mu       sync.Mutex
	tunnels  map[*Tunnel]struct{}
	draining bool
	drainDL  time.Time
	// rotateGen counts Rotate calls. A tunnel remembers the generation
	// from before its TLS handshake and is rotated on registration when
	// a Rotate happened meanwhile: it may present the superseded
	// certificate, and Rotate only reaches registered tunnels.
	rotateGen uint64
	revoked   atomic.Bool
	stop      chan struct{}
	stopOnce  sync.Once
	nextEP    atomic.Uint64
	seq       uint64 // registration order of tunnels, under mu
}

// New validates the configuration and returns a client.
func New(cfg Config) (*Client, error) {
	if cfg.Endpoints == nil || (cfg.TLSConfig == nil && cfg.DialSecured == nil) || cfg.Handler == nil {
		return nil, errors.New("tunnelclient: endpoints, TLS configuration and handler are required")
	}
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	def(&cfg.KeepaliveInterval, 15*time.Second)
	def(&cfg.KeepaliveTimeout, 45*time.Second)
	def(&cfg.HealthInterval, 10*time.Second)
	def(&cfg.HandshakeTimeout, 15*time.Second)
	def(&cfg.BackoffMin, 500*time.Millisecond)
	def(&cfg.BackoffMax, 30*time.Second)
	def(&cfg.RetireCheck, time.Second)
	def(&cfg.SpreadRecheck, 30*time.Second)
	if cfg.SpreadAttempts == 0 {
		cfg.SpreadAttempts = 4
	}
	if cfg.Tunnels <= 0 {
		cfg.Tunnels = 2
	}
	if cfg.Dial == nil {
		d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		cfg.Dial = func(ctx context.Context, addr string) (net.Conn, error) { return d.DialContext(ctx, "tcp", addr) }
	}
	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Client{cfg: cfg, log: log, tunnels: map[*Tunnel]struct{}{}, stop: make(chan struct{})}, nil
}

// Run keeps cfg.Tunnels tunnels open until ctx ends, Drain completes or the
// ray is revoked (ErrRayRevoked). It keeps retrying while the
// data plane is unreachable; the handler keeps serving with the
// configuration it has (section 5.5).
func (c *Client) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-c.stop:
			cancel()
		case <-ctx.Done():
		}
	}()
	var wg sync.WaitGroup
	for i := range c.cfg.Tunnels {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.slot(ctx, i)
		}()
	}
	wg.Wait()
	c.closeAll(tunnelv1.CloseCode_CLOSE_CODE_SHUTDOWN, "ray stopping")
	if c.revoked.Load() {
		return ErrRayRevoked
	}
	return nil
}

// slot keeps one tunnel open, redialing with backoff. It prefers a data
// plane replica that no other tunnel of this ray holds (ADR-0080): the
// data plane balances a group's streams only across the rays it has a
// tunnel to, so two tunnels on one replica leave every other replica
// without this ray (FR-CON-03, NFR-HA-01).
func (c *Client) slot(ctx context.Context, n int) {
	backoff := c.cfg.BackoffMin
	// spreadTries counts the spread rejections (errSameReplica) since this
	// slot last held a tunnel; ordinary connect errors neither reset nor
	// extend it, so they do not renew the spread budget. Spread redials
	// back off from BackoffMin, doubling up to spreadBackoffMax, so that
	// many rays redialing at once do not storm one replica.
	spreadTries := 0
	spreadBackoff := c.cfg.BackoffMin
	// revokedBackoff grows while established tunnels keep ending with an
	// unverified ray revocation, so a data plane that admits the ray and
	// then claims it revoked is redialed with backoff (ADR-0094 decision
	// 2.5); a tunnel that ends otherwise resets it.
	revokedBackoff := c.cfg.BackoffMin
	var retiring *Tunnel // rotated tunnel, retired once its replacement is up
outer:
	for ctx.Err() == nil && !c.isDraining() {
		t, err := c.connect(ctx, c.cfg.SpreadAttempts > 0 && spreadTries < c.cfg.SpreadAttempts)
		if err != nil {
			if errors.Is(err, ErrRayRevoked) {
				c.revoke()
				return
			}
			if errors.Is(err, errSameReplica) {
				// Not a failure: redial and let the load balancer pick again.
				spreadTries++
				c.log.Info("tunnel reached a replica this ray already holds, redialing", "slot", n, "attempt", spreadTries)
				if !c.sleep(ctx, jitter(spreadBackoff)) {
					return
				}
				spreadBackoff = min(spreadBackoff*2, c.spreadBackoffMax())
				continue
			}
			c.log.Warn("tunnel connect failed", "slot", n, "error", err)
			if !c.sleep(ctx, jitter(backoff)) {
				return
			}
			backoff = min(backoff*2, c.cfg.BackoffMax)
			continue
		}
		backoff = c.cfg.BackoffMin
		spreadTries = 0
		spreadBackoff = c.cfg.BackoffMin
		c.log.Info("tunnel established", "slot", n, "tunnel_id", t.ID, "replica_id", t.ReplicaID, "version", t.Version)
		if retiring != nil {
			go c.retire(retiring, "replaced by a tunnel with the renewed certificate")
			retiring = nil
		}
		recheck := c.cfg.SpreadRecheck
	wait:
		for {
			var respread <-chan time.Time
			var timer *time.Timer
			if c.cfg.SpreadAttempts > 0 && c.sharesReplica(t) {
				timer = time.NewTimer(jitter(recheck))
				respread = timer.C
			}
			select {
			case <-t.done:
			case <-t.peerDrain:
				// The data plane is going away: open a replacement now and let
				// the old tunnel finish its streams in the background.
				c.log.Info("data plane draining tunnel, reconnecting", "slot", n, "tunnel_id", t.ID)
				// During a rollout the other replicas are busy taking over
				// tunnels: keep the replacement wherever it lands and leave
				// spreading to the later recheck (ADR-0080).
				spreadTries = c.cfg.SpreadAttempts
			case <-t.rotate:
				// A renewed certificate: open a replacement first, then retire
				// this tunnel; until then it keeps serving.
				c.log.Info("rotating tunnel to the renewed certificate", "slot", n, "tunnel_id", t.ID)
				retiring = t
				stopTimer(timer)
				continue outer
			case <-ctx.Done():
				stopTimer(timer)
				return
			case <-respread:
				if nt := c.moveOff(ctx, n, t); nt != nil {
					t, recheck = nt, c.cfg.SpreadRecheck
				} else {
					recheck = min(recheck*2, maxSpreadRecheck)
				}
				continue wait
			}
			stopTimer(timer)
			break
		}
		// Only a confirmed ray revocation stops the ray; a REVOKED close
		// without one ended just this tunnel (ADR-0094 decision 2.5).
		if c.revoked.Load() {
			return
		}
		c.log.Info("reconnecting tunnel", "slot", n, "tunnel_id", t.ID, "close_code", t.closeReason().String())
		pause := c.cfg.BackoffMin
		if t.unverifiedRevoke.Load() {
			pause = revokedBackoff
			revokedBackoff = min(revokedBackoff*2, c.cfg.BackoffMax)
		} else {
			revokedBackoff = c.cfg.BackoffMin
		}
		// Short pause with jitter so that a replica restart does not make
		// every ray redial in the same millisecond.
		if !c.sleep(ctx, jitter(pause)) {
			return
		}
	}
}

// spreadBackoffMax caps the spread redial backoff: 5 s, or BackoffMax
// when that is lower.
func (c *Client) spreadBackoffMax() time.Duration {
	return min(5*time.Second, c.cfg.BackoffMax)
}

func stopTimer(t *time.Timer) {
	if t != nil {
		t.Stop()
	}
}

// moveOff tries once to replace t, which shares its replica with an
// earlier tunnel of this ray, by a tunnel to a replica no other tunnel
// holds (ADR-0080). On success it retires t, make-before-break, and
// returns the replacement; otherwise it returns nil and t stays.
func (c *Client) moveOff(ctx context.Context, n int, t *Tunnel) *Tunnel {
	if !c.sharesReplica(t) || t.Draining() {
		return nil
	}
	nt, err := c.connect(ctx, true)
	if err != nil {
		if errors.Is(err, ErrRayRevoked) {
			c.revoke()
		} else if !errors.Is(err, errSameReplica) {
			c.log.Info("tunnel could not move to another replica", "slot", n, "error", err)
		}
		return nil
	}
	c.log.Info("tunnel moved to another replica", "slot", n, "tunnel_id", nt.ID, "replica_id", nt.ReplicaID, "replaced_tunnel_id", t.ID, "replaced_replica_id", t.ReplicaID)
	go c.retire(t, "replaced by a tunnel to another replica")
	return nt
}

// sharesReplica reports whether a tunnel registered before t holds t's
// replica and still takes new streams.
func (c *Client) sharesReplica(t *Tunnel) bool {
	if t.ReplicaID == "" {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for u := range c.tunnels {
		if u != t && u.seq < t.seq && u.ReplicaID == t.ReplicaID && u.holdsReplica() {
			return true
		}
	}
	return false
}

// replicaHeldLocked reports whether a registered tunnel holds replica and
// still takes new streams. c.mu is held.
func (c *Client) replicaHeldLocked(replica string) bool {
	if replica == "" {
		return false
	}
	for u := range c.tunnels {
		if u.ReplicaID == replica && u.holdsReplica() {
			return true
		}
	}
	return false
}

// Rotate replaces every tunnel make-before-break, for example after the
// client certificate was renewed: each slot opens a new tunnel (which
// presents the current certificate), then the old one gets Drain, stops
// taking streams and closes once its streams ended or at the old
// certificate's expiry.
//
// A tunnel whose handshake is in flight is rotated as soon as it
// registers (see rotateGen). Repeated calls are safe: a tunnel is rotated
// at most once, and its replacement is rotated again only when it may
// carry a certificate older than the latest Rotate.
func (c *Client) Rotate() {
	c.mu.Lock()
	c.rotateGen++
	ts := c.snapshotLocked()
	c.mu.Unlock()
	for _, t := range ts {
		t.rotateOnce.Do(func() { close(t.rotate) })
	}
}

// retire drains a replaced tunnel (rotated to a renewed certificate or
// moved to another replica) and closes it when its streams ended.
func (c *Client) retire(t *Tunnel, reason string) {
	deadline := time.Now().Add(time.Hour)
	if t.clientCert != nil && t.clientCert.Leaf != nil {
		deadline = t.clientCert.Leaf.NotAfter
	}
	t.draining.Store(true)
	_ = t.Send(&tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_Drain{Drain: &tunnelv1.Drain{Deadline: timestamppb.New(deadline)}}})
	tick := time.NewTicker(c.cfg.RetireCheck)
	defer tick.Stop()
	for t.streams.Load() > 0 && time.Now().Before(deadline) {
		select {
		case <-t.done:
			return
		case <-tick.C:
		}
	}
	c.log.Info("tunnel retired", "tunnel_id", t.ID, "reason", reason)
	t.Close(tunnelv1.CloseCode_CLOSE_CODE_SHUTDOWN, reason)
}

func (c *Client) sleep(ctx context.Context, d time.Duration) bool {
	tm := time.NewTimer(d)
	defer tm.Stop()
	select {
	case <-tm.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// jitter returns a duration in [d/2, d).
func jitter(d time.Duration) time.Duration {
	if d <= 1 {
		return d
	}
	return d/2 + rand.N(d/2) // #nosec G404 -- jitter needs no cryptographic randomness.
}

func (c *Client) revoke() {
	c.revoked.Store(true)
	c.stopOnce.Do(func() { close(c.stop) })
}

func (c *Client) isDraining() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.draining
}

// Drain announces a graceful drain on every tunnel (SIGTERM, section 5.5):
// no new streams, existing streams continue until the deadline. Run returns
// once the deadline passed or every tunnel closed.
func (c *Client) Drain(deadline time.Time) {
	c.mu.Lock()
	c.draining, c.drainDL = true, deadline
	ts := c.snapshotLocked()
	c.mu.Unlock()
	for _, t := range ts {
		t.draining.Store(true)
		_ = t.Send(&tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_Drain{Drain: &tunnelv1.Drain{Deadline: timestamppb.New(deadline)}}})
	}
	go func() {
		tm := time.NewTimer(time.Until(deadline))
		defer tm.Stop()
		select {
		case <-tm.C:
		case <-c.stop:
		}
		c.stopOnce.Do(func() { close(c.stop) })
	}()
}

// SendEvents sends audit events on one connected tunnel; it returns an
// error when none is connected.
func (c *Client) SendEvents(audit []*commonv1.AuditRecord) error {
	if len(audit) == 0 {
		return nil
	}
	msg := &tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_Events{Events: &tunnelv1.Events{Audit: audit}}}
	last := errors.New("tunnelclient: no tunnel connected")
	for _, t := range c.Tunnels() {
		if last = t.Send(msg); last == nil {
			return nil
		}
	}
	return last
}

// Tunnels returns the open tunnels.
func (c *Client) Tunnels() []*Tunnel {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.snapshotLocked()
}

func (c *Client) snapshotLocked() []*Tunnel {
	out := make([]*Tunnel, 0, len(c.tunnels))
	for t := range c.tunnels {
		out = append(out, t)
	}
	return out
}

func (c *Client) closeAll(code tunnelv1.CloseCode, msg string) {
	for _, t := range c.Tunnels() {
		t.Close(code, msg)
	}
}

// CloseError is a Close frame the data plane sent during the handshake.
type CloseError struct{ Close *tunnelv1.Close }

func (e *CloseError) Error() string {
	return fmt.Sprintf("tunnelclient: data plane closed the tunnel: %s %s", e.Close.GetCode(), e.Close.GetMessage())
}

func yamuxConfig() *yamux.Config {
	y := yamux.DefaultConfig()
	y.EnableKeepAlive = false // Ping/Pong on the control stream are authoritative (IF-3)
	y.LogOutput = io.Discard
	y.AcceptBacklog = 1024
	// A larger per-stream window lets a single stream reach the 500 Mbit/s
	// target over higher-latency links; it is local tuning (IF-3 README).
	y.MaxStreamWindowSize = 1 << 20
	y.StreamOpenTimeout = 15 * time.Second
	y.StreamCloseTimeout = 30 * time.Second
	return y
}

// connect dials one tunnel and completes the handshake. With spread set,
// a tunnel that lands on a replica another tunnel of this ray holds is
// closed again and connect returns errSameReplica (ADR-0080).
func (c *Client) connect(ctx context.Context, spread bool) (*Tunnel, error) {
	eps := c.cfg.Endpoints()
	if len(eps) == 0 {
		return nil, errors.New("tunnelclient: no tunnel endpoint")
	}
	addr := eps[(c.nextEP.Add(1)-1)%uint64(len(eps))]
	// Read the rotation generation before any certificate is presented.
	c.mu.Lock()
	gen := c.rotateGen
	c.mu.Unlock()
	if c.cfg.DialSecured != nil {
		hctx, cancel := context.WithTimeout(ctx, c.cfg.HandshakeTimeout)
		defer cancel()
		conn, err := c.cfg.DialSecured(hctx, addr)
		if err != nil {
			return nil, err
		}
		return c.handshake(hctx, conn, nil, gen, spread)
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("tunnelclient: endpoint %q: %w", addr, err)
	}
	tlsCfg, err := c.cfg.TLSConfig(host)
	if err != nil {
		return nil, err
	}
	tlsCfg = tlsCfg.Clone()
	if tlsCfg.ServerName == "" {
		tlsCfg.ServerName = host
	}
	tlsCfg.NextProtos = []string{tunnelframe.ALPN}
	tlsCfg.MinVersion = tls.VersionTLS13
	// Remember the client certificate this tunnel presents: messages that
	// name the tunnel's certificate are signed with its key (ADR-0050).
	var presented *tls.Certificate
	if get := tlsCfg.GetClientCertificate; get != nil {
		tlsCfg.GetClientCertificate = func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			cert, err := get(cri)
			presented = cert
			return cert, err
		}
	}

	hctx, cancel := context.WithTimeout(ctx, c.cfg.HandshakeTimeout)
	defer cancel()
	raw, err := c.cfg.Dial(hctx, addr)
	if err != nil {
		return nil, err
	}
	conn := tls.Client(raw, tlsCfg)
	if err := conn.HandshakeContext(hctx); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("tunnelclient: TLS handshake with %s: %w", addr, err)
	}
	if conn.ConnectionState().NegotiatedProtocol != tunnelframe.ALPN {
		_ = conn.Close()
		return nil, fmt.Errorf("tunnelclient: %s did not negotiate ALPN %s", addr, tunnelframe.ALPN)
	}
	return c.handshake(hctx, conn, presented, gen, spread)
}

// handshake runs yamux and the Hello exchange on an established connection;
// cert is the client certificate presented in its TLS handshake, if known,
// gen the rotation generation read before that handshake, and spread
// whether a replica another tunnel holds is refused (errSameReplica).
func (c *Client) handshake(ctx context.Context, conn net.Conn, cert *tls.Certificate, gen uint64, spread bool) (*Tunnel, error) {
	session, err := yamux.Client(conn, yamuxConfig())
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	control, err := session.Open()
	if err != nil {
		_ = session.Close()
		return nil, err
	}
	hello := c.cfg.Handler.Hello()
	if len(hello.GetSupportedVersions()) == 0 {
		hello.SupportedVersions = slices.Clone(SupportedVersions)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = control.SetDeadline(dl)
	}
	if err := tunnelframe.Write(control, &tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_Hello{Hello: hello}}, tunnelframe.MaxControlFrame); err != nil {
		_ = session.Close()
		return nil, err
	}
	first := &tunnelv1.ControlMessage{}
	if err := tunnelframe.Read(control, first, tunnelframe.MaxControlFrame); err != nil {
		_ = session.Close()
		return nil, fmt.Errorf("tunnelclient: waiting for HelloAck: %w", err)
	}
	_ = control.SetDeadline(time.Time{})
	if cl := first.GetClose(); cl != nil {
		_ = session.Close()
		if cl.GetCode() == tunnelv1.CloseCode_CLOSE_CODE_REVOKED && c.cfg.Handler.ConfirmRayRevocation(cl.GetRayRevocation()) {
			return nil, fmt.Errorf("%w: %s", ErrRayRevoked, cl.GetMessage())
		}
		// Without a verified ray revocation a refusal as revoked is retried
		// with backoff, like any other refusal (ADR-0094 decision 2.5).
		return nil, &CloseError{Close: cl}
	}
	ack := first.GetHelloAck()
	if ack == nil {
		_ = session.Close()
		return nil, fmt.Errorf("tunnelclient: first frame is %T, want HelloAck", first.GetMessage())
	}
	if !slices.Contains(hello.GetSupportedVersions(), ack.GetSelectedVersion()) {
		writeClose(control, tunnelv1.CloseCode_CLOSE_CODE_VERSION_UNSUPPORTED, "selected version not offered")
		_ = session.Close()
		return nil, fmt.Errorf("tunnelclient: data plane selected version %d, offered %v", ack.GetSelectedVersion(), hello.GetSupportedVersions())
	}
	t := &Tunnel{
		clientCert: cert,
		ID:         ack.GetTunnelId(), ReplicaID: ack.GetReplicaId(), Version: ack.GetSelectedVersion(),
		client: c, session: session, control: control,
		done: make(chan struct{}), peerDrain: make(chan struct{}), rotate: make(chan struct{}),
	}
	t.lastPong.Store(time.Now().UnixNano())
	c.mu.Lock()
	// Checked and registered under one lock, so two slots that reach the
	// same replica at once do not both keep (or both drop) their tunnel.
	if spread && c.replicaHeldLocked(t.ReplicaID) {
		c.mu.Unlock()
		_ = control.SetWriteDeadline(time.Now().Add(time.Second))
		writeClose(control, tunnelv1.CloseCode_CLOSE_CODE_SHUTDOWN, "ray already holds a tunnel to this replica")
		_ = session.Close()
		return nil, errSameReplica
	}
	c.seq++
	t.seq = c.seq
	draining := c.draining
	dl := c.drainDL
	c.tunnels[t] = struct{}{}
	if c.rotateGen != gen {
		// A renewal overlapped the handshake: the slot replaces this
		// tunnel right away, like one Rotate reached (FR-CON-02).
		t.rotateOnce.Do(func() { close(t.rotate) })
	}
	c.mu.Unlock()
	go t.readLoop()
	go t.keepalive()
	go t.healthLoop()
	go t.acceptLoop()
	if draining {
		t.draining.Store(true)
		_ = t.Send(&tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_Drain{Drain: &tunnelv1.Drain{Deadline: timestamppb.New(dl)}}})
	}
	return t, nil
}

func writeClose(w io.Writer, code tunnelv1.CloseCode, msg string) {
	_ = tunnelframe.Write(w, &tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_Close{
		Close: &tunnelv1.Close{Code: code, Message: msg},
	}}, tunnelframe.MaxControlFrame)
}
