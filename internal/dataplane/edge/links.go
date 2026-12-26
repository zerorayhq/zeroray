package edge

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"

	"github.com/zerorayhq/zeroray/internal/platform/logging"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
)

// Edge link keepalive (ADR-0003 decision 2, IF-2 README): the data plane
// sends an HTTP/2 PING every 15 seconds and closes a link after 45 seconds
// without an answer. The control plane's gRPC server must permit pings at
// this interval (keepalive.EnforcementPolicy MinTime of at most 15 seconds).
const (
	linkPingInterval = 15 * time.Second
	linkPingTimeout  = 30 * time.Second // PING interval plus timeout = 45 seconds
)

// Links holds the edge links the control plane replicas opened to this
// replica and acts as one gRPC client connection: every RPC goes over a
// healthy link (IF-2 README, "Several links"). With no link, RPCs fail
// immediately with codes.Unavailable, so callers fail closed (NFR-HA-02).
type Links struct {
	logger *slog.Logger

	mu      sync.Mutex
	links   []*link
	next    int
	changed chan struct{} // closed and replaced when the set changes
	nextID  uint64
	moveID  uint64
	// downSince is when the last link went away (creation time before the
	// first link); zero while a link is up.
	downSince time.Time
}

var _ grpc.ClientConnInterface = (*Links)(nil)

type link struct {
	id   uint64
	peer mtls.ID
	cc   *grpc.ClientConn
	done chan struct{}
	// moved holds the callbacks of long-lived streams on this link that
	// asked to move to a newer link to the same replica (MovableStream).
	// Guarded by Links.mu; an entry is removed when its stream's context
	// ends.
	moved map[uint64]func()
}

// NewLinks returns an empty link set.
func NewLinks(logger *slog.Logger) *Links {
	return &Links{logger: logger, changed: make(chan struct{}), downSince: time.Now()}
}

// DownSince reports since when the replica has had no edge link, and
// whether it has none now.
func (l *Links) DownSince() (time.Time, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.downSince, len(l.links) == 0
}

// Count returns the number of links.
func (l *Links) Count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.links)
}

// Add turns an accepted edge link connection (TLS handshake done, peer
// authorized) into a gRPC client connection: the data plane is the gRPC
// client on a connection the control plane dialed (ADR-0003 decision 2).
// The link is removed when the connection ends.
func (l *Links) Add(conn *tls.Conn, peer mtls.ID) error {
	lc := &linkConn{Conn: conn, done: make(chan struct{})}
	var used atomic.Bool
	cc, err := grpc.NewClient("passthrough:///controlplane",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) {
			// The connection can be used once; a redial means the link is gone.
			if used.Swap(true) {
				return nil, errors.New("edge: link closed")
			}
			return lc, nil
		}),
		grpc.WithTransportCredentials(linkCredentials{state: conn.ConnectionState()}),
		// The request ID of a call's context travels as x-request-id
		// metadata (api/spec/observability.md section 4.1).
		grpc.WithChainUnaryInterceptor(logging.UnaryClientInterceptor),
		grpc.WithChainStreamInterceptor(logging.StreamClientInterceptor),
		// An idle link must stay up: the channel cannot redial it.
		grpc.WithIdleTimeout(0),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time:                linkPingInterval,
			Timeout:             linkPingTimeout,
			PermitWithoutStream: true,
		}),
	)
	if err != nil {
		_ = conn.Close()
		return err
	}
	cc.Connect()
	l.mu.Lock()
	l.nextID++
	ln := &link{id: l.nextID, peer: peer, cc: cc, done: lc.done}
	l.links = append(l.links, ln)
	l.downSince = time.Time{}
	l.notifyLocked()
	n := len(l.links)
	l.mu.Unlock()
	l.logger.Info("edge link up", "peer", peer.String(), "link", ln.id, "links", n)

	// Once the new link is ready, long-lived streams on older links to the
	// same replica move to it, so the replica can drain those links.
	go func() {
		for st := cc.GetState(); st != connectivity.Ready; st = cc.GetState() {
			if st == connectivity.Shutdown {
				return
			}
			if !cc.WaitForStateChange(context.Background(), st) {
				return
			}
		}
		l.supersede(ln)
	}()

	go func() {
		<-lc.done
		_ = cc.Close()
		l.mu.Lock()
		for i, x := range l.links {
			if x == ln {
				l.links = append(l.links[:i], l.links[i+1:]...)
				break
			}
		}
		if len(l.links) == 0 {
			l.downSince = time.Now()
		}
		l.notifyLocked()
		n := len(l.links)
		l.mu.Unlock()
		l.logger.Warn("edge link down", "peer", peer.String(), "link", ln.id, "links", n)
	}()
	return nil
}

func (l *Links) notifyLocked() {
	close(l.changed)
	l.changed = make(chan struct{})
}

// Shutdown ends the data plane's components in the order that keeps their
// last control plane calls working: cancel stops them, wait returns when
// they have all returned (the audit reporter's final flush and the
// recordings' last calls go over the links), and only then are the links
// closed. If wait has not returned after grace, the links are closed to
// unblock it and Shutdown keeps waiting; that second wait is unbounded, so
// a component that ignores both its context and the closed links blocks
// Shutdown until the process is killed. links may be nil; *Links is the
// LinkCloser of the data plane.
func Shutdown(cancel context.CancelFunc, wait func(), links LinkCloser, grace time.Duration) {
	cancel()
	done := make(chan struct{})
	go func() {
		wait()
		close(done)
	}()
	t := time.NewTimer(grace)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
		if links != nil {
			logger := slog.Default()
			if l, ok := links.(*Links); ok && l != nil && l.logger != nil {
				logger = l.logger
			}
			logger.Warn("components still running after the shutdown grace; closing control plane links", "grace", grace)
			links.CloseAll()
		}
		<-done
	}
	if links != nil {
		links.CloseAll()
	}
}

// LinkCloser closes the control plane links at the end of Shutdown.
type LinkCloser interface {
	CloseAll()
}

// CloseAll closes every link, for shutdown and tests. It is a no-op on a
// nil *Links.
func (l *Links) CloseAll() {
	if l == nil {
		return
	}
	l.mu.Lock()
	links := append([]*link(nil), l.links...)
	l.mu.Unlock()
	for _, ln := range links {
		_ = ln.cc.Close()
	}
}

// pick returns a link round-robin, or nil. Of several links to the same
// control plane replica only the newest usable one is picked (section 8.4,
// IF-2 README rule 4): the replica drains a link it superseded and closes
// it once no call has used it for a while (#128), so new calls and new
// streams leave it alone. A link whose connection already failed
// (TransientFailure or Shutdown, before the link is removed) is skipped in
// favour of the replica's next newest link. Streams already on an older
// link stay there until they end or move (MovableStream).
func (l *Links) pick() *link {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.pickLocked()
}

// pickLocked is pick with l.mu held.
func (l *Links) pickLocked() *link {
	cands := l.candidatesLocked()
	if len(cands) == 0 {
		return nil
	}
	l.next = (l.next + 1) % len(cands)
	return cands[l.next]
}

// candidatesLocked returns one link per control plane replica: the newest
// usable link, or the newest link when none is usable. l.links is in the
// order the links came up. l.mu is held.
func (l *Links) candidatesLocked() []*link {
	type best struct{ usable, newest *link }
	byPeer := map[mtls.ID]*best{}
	var order []mtls.ID
	for _, ln := range l.links {
		b := byPeer[ln.peer]
		if b == nil {
			b = &best{}
			byPeer[ln.peer] = b
			order = append(order, ln.peer)
		}
		b.newest = ln
		if usable(ln.cc.GetState()) {
			b.usable = ln
		}
	}
	cands := make([]*link, 0, len(order))
	for _, p := range order {
		b := byPeer[p]
		if b.usable != nil {
			cands = append(cands, b.usable)
		} else {
			cands = append(cands, b.newest)
		}
	}
	return cands
}

func usable(st connectivity.State) bool {
	return st != connectivity.TransientFailure && st != connectivity.Shutdown
}

// supersede runs the move callbacks of streams on links older than ln to
// the same replica.
func (l *Links) supersede(ln *link) {
	l.mu.Lock()
	var fns []func()
	for _, x := range l.links {
		if x.peer == ln.peer && x.id < ln.id {
			for _, fn := range x.moved {
				fns = append(fns, fn)
			}
			x.moved = nil
		}
	}
	l.mu.Unlock()
	if len(fns) > 0 {
		l.logger.Info("moving control plane streams to the newest edge link", "peer", ln.peer.String(), "link", ln.id, "streams", len(fns))
	}
	for _, fn := range fns {
		fn()
	}
}

type movableKey struct{}

// MovableStream marks ctx for a long-lived stream opened over Links: when a
// newer link to the same control plane replica is ready, moved is called
// once, and the caller should cancel the stream and reopen it, which picks
// the newest link (section 8.4, IF-2 README rule 4, #128). Finite streams
// need no mark. Connections other than Links ignore it.
func MovableStream(ctx context.Context, moved func()) context.Context {
	return context.WithValue(ctx, movableKey{}, moved)
}

// Wait blocks until at least one link exists or ctx ends.
func (l *Links) Wait(ctx context.Context) error {
	for {
		l.mu.Lock()
		n, ch := len(l.links), l.changed
		l.mu.Unlock()
		if n > 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ch:
		}
	}
}

var errNoLink = status.Error(codes.Unavailable, "no edge link to the control plane")

// Invoke implements grpc.ClientConnInterface.
func (l *Links) Invoke(ctx context.Context, method string, args, reply any, opts ...grpc.CallOption) error {
	ln := l.pick()
	if ln == nil {
		return errNoLink
	}
	return ln.cc.Invoke(ctx, method, args, reply, opts...)
}

// NewStream implements grpc.ClientConnInterface. The stream stays on the
// link it started on; callers reopen it when it fails (IF-2 README).
func (l *Links) NewStream(ctx context.Context, desc *grpc.StreamDesc, method string, opts ...grpc.CallOption) (grpc.ClientStream, error) {
	fn, movable := ctx.Value(movableKey{}).(func())
	l.mu.Lock()
	ln := l.pickLocked()
	if ln == nil {
		l.mu.Unlock()
		return nil, errNoLink
	}
	if movable {
		// Registered under the same lock as the choice, so a newer link
		// that becomes ready meanwhile still moves this stream.
		l.moveID++
		id := l.moveID
		if ln.moved == nil {
			ln.moved = map[uint64]func(){}
		}
		ln.moved[id] = fn
		context.AfterFunc(ctx, func() {
			l.mu.Lock()
			delete(ln.moved, id)
			l.mu.Unlock()
		})
	}
	l.mu.Unlock()
	return ln.cc.NewStream(ctx, desc, method, opts...)
}

// linkConn signals done when the connection fails or is closed.
type linkConn struct {
	net.Conn
	once sync.Once
	done chan struct{}
}

func (c *linkConn) finish() { c.once.Do(func() { close(c.done) }) }

func (c *linkConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err != nil {
		c.finish()
	}
	return n, err
}

func (c *linkConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if err != nil {
		c.finish()
	}
	return n, err
}

func (c *linkConn) Close() error {
	c.finish()
	return c.Conn.Close()
}

// linkCredentials are gRPC transport credentials for a connection whose TLS
// handshake is already complete: no second handshake, and the peer
// certificate is exposed as credentials.TLSInfo (ADR-0003 decision 2).
type linkCredentials struct {
	state tls.ConnectionState
}

func (c linkCredentials) ClientHandshake(_ context.Context, _ string, conn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return conn, credentials.TLSInfo{
		State:          c.state,
		CommonAuthInfo: credentials.CommonAuthInfo{SecurityLevel: credentials.PrivacyAndIntegrity},
	}, nil
}

func (linkCredentials) ServerHandshake(net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return nil, nil, errors.New("edge: link credentials are client-side only")
}

func (linkCredentials) Info() credentials.ProtocolInfo {
	return credentials.ProtocolInfo{SecurityProtocol: "tls"}
}

func (c linkCredentials) Clone() credentials.TransportCredentials { return c }

func (linkCredentials) OverrideServerName(string) error { return nil } //nolint:staticcheck // interface method
