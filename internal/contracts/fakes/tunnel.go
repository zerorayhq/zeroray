package fakes

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/protocheck"
	"github.com/zerorayhq/zeroray/internal/contracts/raytrust"
	"github.com/zerorayhq/zeroray/internal/contracts/tunnelframe"
)

// The tunnel fakes speak IF-3 over yamux on an in-memory connection. TLS,
// ALPN and certificate checks are outside the fakes: wrap the connection
// in tls.Client or tls.Server when a test needs them. The fakes answer
// Ping with Pong but send no Ping and enforce no keepalive timeout.

// FakeTunnelReplicaID is the replica ID the fake data plane reports.
const FakeTunnelReplicaID = "fake-replica-0"

// TunnelDataPlane is a fake data plane tunnel endpoint for testing a
// ray. Dial gives the ray a connection; for every connection
// the fake accepts the control stream, answers Hello with HelloAck (or
// Close with CLOSE_CODE_VERSION_UNSUPPORTED when the ray does not
// speak version 1), answers Ping, and records every control message.
type TunnelDataPlane struct {
	t       testing.TB
	mu      sync.Mutex
	tunnels []*DataPlaneTunnel
	pending []*DataPlaneTunnel // completed handshakes not yet returned by WaitTunnel
	// sessions holds every session, also those still in the handshake,
	// so that the cleanup closes them all; stopped is set by the cleanup.
	sessions []*yamux.Session
	stopped  bool
	arrived  chan struct{}
	tunnelN  int
	// rotations are sent in a TrustUpdate after HelloAck (ADR-0094).
	rotations []*commonv1.SignedMessage
}

// DataPlaneTunnel is one ray tunnel held by the fake data plane.
type DataPlaneTunnel struct {
	// Hello is the ray's first frame.
	Hello *tunnelv1.Hello
	// TunnelID is the ID sent in HelloAck.
	TunnelID string

	t       testing.TB
	session *yamux.Session
	control net.Conn
	writeMu sync.Mutex
	mu      sync.Mutex
	recv    []*tunnelv1.ControlMessage
	notify  chan struct{}
	done    chan struct{}
	invalid []string
}

// StartTunnelDataPlane starts the fake data plane and closes every tunnel
// when the test ends.
func StartTunnelDataPlane(t testing.TB) *TunnelDataPlane {
	f := &TunnelDataPlane{t: t, arrived: make(chan struct{}, 1)}
	t.Cleanup(func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.stopped = true
		for _, session := range f.sessions {
			_ = session.Close()
		}
	})
	return f
}

// Dial returns the ray's end of a new in-memory connection to the
// fake. It has the signature of net.Dialer.DialContext minus the address.
func (f *TunnelDataPlane) Dial(context.Context) (net.Conn, error) {
	client, server := net.Pipe()
	go f.serve(server)
	return client, nil
}

// SetRootRotations makes the fake send a TrustUpdate with these signed
// RootRotation messages right after HelloAck to every later tunnel whose
// Hello announces the capability `trust.root-rotation`, as a data plane does
// with the Edge API TrustBundle.ray_root_rotations (ADR-0094). Nil stops it.
// fakes.ComponentCA builds such messages.
func (f *TunnelDataPlane) SetRootRotations(rotations []*commonv1.SignedMessage) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rotations = rotations
}

// Tunnels returns every tunnel that completed the handshake, open or
// closed, in arrival order. A tunnel is listed only after the fake has
// written HelloAck and, when it sends one, the TrustUpdate, so a new entry
// means the ray has been sent everything the handshake carries.
func (f *TunnelDataPlane) Tunnels() []*DataPlaneTunnel {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*DataPlaneTunnel(nil), f.tunnels...)
}

// WaitTunnel returns the next tunnel that completed the handshake, failing
// the test after the timeout.
func (f *TunnelDataPlane) WaitTunnel(timeout time.Duration) *DataPlaneTunnel {
	f.t.Helper()
	deadline := time.After(timeout)
	for {
		f.mu.Lock()
		if len(f.pending) > 0 {
			tun := f.pending[0]
			f.pending = f.pending[1:]
			f.mu.Unlock()
			return tun
		}
		f.mu.Unlock()
		select {
		case <-f.arrived:
		case <-deadline:
			f.t.Fatalf("fakes: no tunnel completed the handshake within %s", timeout)
			return nil
		}
	}
}

func yamuxConfig() *yamux.Config {
	c := yamux.DefaultConfig()
	c.EnableKeepAlive = false // Ping/Pong on the control stream are authoritative
	c.LogOutput = io.Discard
	return c
}

func (f *TunnelDataPlane) serve(conn net.Conn) {
	session, err := yamux.Server(conn, yamuxConfig())
	if err != nil {
		_ = conn.Close()
		return
	}
	f.mu.Lock()
	if f.stopped {
		f.mu.Unlock()
		_ = session.Close()
		return
	}
	f.sessions = append(f.sessions, session)
	f.mu.Unlock()
	control, err := session.Accept()
	if err != nil {
		_ = session.Close()
		return
	}
	first := &tunnelv1.ControlMessage{}
	if err := tunnelframe.Read(control, first, tunnelframe.MaxControlFrame); err != nil {
		closeTunnel(control, session, tunnelv1.CloseCode_CLOSE_CODE_PROTOCOL_ERROR, err.Error())
		return
	}
	hello := first.GetHello()
	if hello == nil {
		closeTunnel(control, session, tunnelv1.CloseCode_CLOSE_CODE_PROTOCOL_ERROR, "first frame is not Hello")
		return
	}
	if err := protocheck.Validate(first); err != nil {
		f.t.Errorf("fakes: tunnel Hello violates the contract: %v", err)
		closeTunnel(control, session, tunnelv1.CloseCode_CLOSE_CODE_PROTOCOL_ERROR, err.Error())
		return
	}
	if !slices.Contains(hello.GetSupportedVersions(), tunnelframe.ProtocolVersion) {
		closeTunnel(control, session, tunnelv1.CloseCode_CLOSE_CODE_VERSION_UNSUPPORTED, "version 1 required")
		return
	}
	f.mu.Lock()
	f.tunnelN++
	tun := &DataPlaneTunnel{
		Hello: hello, TunnelID: fakeUUIDv7(f.tunnelN), t: f.t,
		session: session, control: control,
		notify: make(chan struct{}, 1), done: make(chan struct{}),
	}
	f.mu.Unlock()
	ack := &tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_HelloAck{HelloAck: &tunnelv1.HelloAck{
		SelectedVersion:   tunnelframe.ProtocolVersion,
		TunnelId:          tun.TunnelID,
		ReplicaId:         FakeTunnelReplicaID,
		KeepaliveInterval: durationpb.New(15 * time.Second),
		KeepaliveTimeout:  durationpb.New(45 * time.Second),
	}}}
	if err := tun.Send(ack); err != nil {
		_ = session.Close()
		return
	}
	f.mu.Lock()
	rotations := f.rotations
	f.mu.Unlock()
	if len(rotations) > 0 && slices.Contains(hello.GetCapabilities(), raytrust.Capability) {
		if err := tun.Send(&tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_TrustUpdate{
			TrustUpdate: &tunnelv1.TrustUpdate{RootRotations: rotations},
		}}); err != nil {
			_ = session.Close()
			return
		}
	}
	f.mu.Lock()
	f.tunnels = append(f.tunnels, tun)
	f.pending = append(f.pending, tun)
	f.mu.Unlock()
	select {
	case f.arrived <- struct{}{}:
	default:
	}
	tun.readLoop()
}

func closeTunnel(control net.Conn, session *yamux.Session, code tunnelv1.CloseCode, msg string) {
	closeTunnelWith(control, session, &tunnelv1.Close{Code: code, Message: msg})
}

func closeTunnelWith(control net.Conn, session *yamux.Session, cl *tunnelv1.Close) {
	_ = tunnelframe.Write(control, &tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_Close{
		Close: cl,
	}}, tunnelframe.MaxControlFrame)
	_ = control.Close()
	// Give the ray a moment to read the Close and end the session
	// itself; closing the session at once can make the peer's pending write
	// or read fail with "session shutdown" before the Close is delivered.
	select {
	case <-session.CloseChan():
	case <-time.After(time.Second):
	}
	_ = session.Close()
}

// readLoop records control messages and answers Ping until the tunnel
// closes.
func (tun *DataPlaneTunnel) readLoop() {
	defer close(tun.done)
	for {
		m := &tunnelv1.ControlMessage{}
		if err := tunnelframe.Read(tun.control, m, tunnelframe.MaxControlFrame); err != nil {
			if errors.Is(err, tunnelframe.ErrFrameTooLarge) || errors.Is(err, tunnelframe.ErrEmptyFrame) {
				closeTunnel(tun.control, tun.session, tunnelv1.CloseCode_CLOSE_CODE_PROTOCOL_ERROR, err.Error())
			}
			return
		}
		tun.mu.Lock()
		tun.recv = append(tun.recv, m)
		if err := protocheck.Validate(m); err != nil {
			tun.invalid = append(tun.invalid, err.Error())
		}
		tun.mu.Unlock()
		select {
		case tun.notify <- struct{}{}:
		default:
		}
		switch msg := m.Message.(type) {
		case *tunnelv1.ControlMessage_Ping:
			_ = tun.Send(&tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_Pong{
				Pong: &tunnelv1.Pong{Nonce: msg.Ping.GetNonce(), PingSentAt: msg.Ping.GetSentAt()},
			}})
		case *tunnelv1.ControlMessage_Close:
			_ = tun.session.Close()
			return
		}
	}
}

// Send writes a control message to the ray after checking it
// against the contract conventions; a violation fails the test.
func (tun *DataPlaneTunnel) Send(m *tunnelv1.ControlMessage) error {
	if err := protocheck.Validate(m); err != nil {
		tun.t.Errorf("fakes: control message violates the contract: %v", err)
		return err
	}
	tun.writeMu.Lock()
	defer tun.writeMu.Unlock()
	return tunnelframe.Write(tun.control, m, tunnelframe.MaxControlFrame)
}

// Received returns the control messages received after Hello.
func (tun *DataPlaneTunnel) Received() []*tunnelv1.ControlMessage {
	tun.mu.Lock()
	defer tun.mu.Unlock()
	return append([]*tunnelv1.ControlMessage(nil), tun.recv...)
}

// Invalid returns the contract violations of received control messages.
func (tun *DataPlaneTunnel) Invalid() []string {
	tun.mu.Lock()
	defer tun.mu.Unlock()
	return append([]string(nil), tun.invalid...)
}

// WaitFor returns the first received control message for which match is
// true, waiting up to timeout; it fails the test on timeout.
func (tun *DataPlaneTunnel) WaitFor(timeout time.Duration, match func(*tunnelv1.ControlMessage) bool) *tunnelv1.ControlMessage {
	tun.t.Helper()
	deadline := time.After(timeout)
	for {
		for _, m := range tun.Received() {
			if match(m) {
				return m
			}
		}
		select {
		case <-tun.notify:
		case <-tun.done:
			for _, m := range tun.Received() {
				if match(m) {
					return m
				}
			}
			tun.t.Fatalf("fakes: tunnel closed before the expected control message arrived")
			return nil
		case <-deadline:
			tun.t.Fatalf("fakes: expected control message did not arrive within %s", timeout)
			return nil
		}
	}
}

// OpenStream opens a data stream like the data plane does: it writes the
// StreamOpen header and reads the ray's StreamOpenResult. After an
// accept the returned connection carries raw bytes; after a reject it is
// closed and nil.
func (tun *DataPlaneTunnel) OpenStream(ctx context.Context, open *tunnelv1.StreamOpen) (*tunnelv1.StreamOpenResult, net.Conn, error) {
	if err := protocheck.Validate(open); err != nil {
		tun.t.Errorf("fakes: StreamOpen violates the contract: %v", err)
		return nil, nil, err
	}
	s, err := tun.session.OpenStream()
	if err != nil {
		return nil, nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = s.SetDeadline(dl)
	}
	if err := tunnelframe.Write(s, open, tunnelframe.MaxStreamHeaderFrame); err != nil {
		_ = s.Close()
		return nil, nil, err
	}
	result := &tunnelv1.StreamOpenResult{}
	if err := tunnelframe.Read(s, result, tunnelframe.MaxStreamHeaderFrame); err != nil {
		_ = s.Close()
		return nil, nil, err
	}
	_ = s.SetDeadline(time.Time{})
	if err := protocheck.Validate(result); err != nil {
		_ = s.Close()
		return result, nil, fmt.Errorf("fakes: StreamOpenResult violates the contract: %w", err)
	}
	if result.GetAccept() == nil {
		_ = s.Close()
		return result, nil, nil
	}
	return result, s, nil
}

// Close sends Close with the code and closes the tunnel.
func (tun *DataPlaneTunnel) Close(code tunnelv1.CloseCode, message string) {
	tun.writeMu.Lock()
	defer tun.writeMu.Unlock()
	closeTunnel(tun.control, tun.session, code, message)
}

// CloseWith sends the given Close, for example CLOSE_CODE_REVOKED with a
// signed ray_revocation (ADR-0094), and closes the tunnel.
func (tun *DataPlaneTunnel) CloseWith(cl *tunnelv1.Close) {
	tun.writeMu.Lock()
	defer tun.writeMu.Unlock()
	closeTunnelWith(tun.control, tun.session, cl)
}

// Done is closed when the tunnel has ended.
func (tun *DataPlaneTunnel) Done() <-chan struct{} { return tun.done }

// TunnelRay is a fake ray for testing the data plane's tunnel
// server. It dials with the given function, opens the control stream,
// sends Hello and waits for HelloAck; then it answers Ping, records
// control messages, and answers every data stream the data plane opens.
// It rejects a StreamOpen that violates the conventions (MALFORMED), has no
// access grant (GRANT_MISSING) or no stream type (UNSUPPORTED_STREAM_TYPE);
// it does not verify grants. Other streams go to the OnStreamOpen handler,
// by default StreamAccept followed by echoing the bytes it receives.
type TunnelRay struct {
	// HelloAck is the data plane's answer to Hello.
	HelloAck *tunnelv1.HelloAck

	t       testing.TB
	hello   *tunnelv1.Hello
	session *yamux.Session
	control net.Conn
	writeMu sync.Mutex
	mu      sync.Mutex
	recv    []*tunnelv1.ControlMessage
	opens   []*tunnelv1.StreamOpen
	onOpen  func(*tunnelv1.StreamOpen) (*tunnelv1.StreamOpenResult, func(net.Conn))
	notify  chan struct{}
	done    chan struct{}
}

// ExampleHello returns the contract example Hello.
func ExampleHello() *tunnelv1.Hello {
	all, _ := protocheck.Examples("zeroray.tunnel.v1.ControlMessage")
	for _, e := range all {
		if h := e.Message.(*tunnelv1.ControlMessage).GetHello(); h != nil {
			return proto.Clone(h).(*tunnelv1.Hello)
		}
	}
	return &tunnelv1.Hello{SupportedVersions: []uint32{tunnelframe.ProtocolVersion}}
}

// StartTunnelRay connects a fake ray through dial and
// completes the handshake with hello (ExampleHello when nil). It fails the
// test when the handshake fails and closes the tunnel when the test ends.
func StartTunnelRay(t testing.TB, dial func(context.Context) (net.Conn, error), hello *tunnelv1.Hello) *TunnelRay {
	t.Helper()
	c, err := ConnectTunnel(context.Background(), t, dial, hello)
	if err != nil {
		t.Fatalf("fakes: tunnel handshake: %v", err)
	}
	return c
}

// ConnectTunnel is StartTunnelRay returning the handshake error
// instead of failing the test, for tests that expect a refusal. A Close
// from the data plane during the handshake is returned as *CloseError.
func ConnectTunnel(ctx context.Context, t testing.TB, dial func(context.Context) (net.Conn, error), hello *tunnelv1.Hello) (*TunnelRay, error) {
	if hello == nil {
		hello = ExampleHello()
	}
	conn, err := dial(ctx)
	if err != nil {
		return nil, err
	}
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
	c := &TunnelRay{
		t: t, hello: hello, session: session, control: control,
		notify: make(chan struct{}, 1), done: make(chan struct{}),
	}
	t.Cleanup(func() { _ = session.Close() })
	if err := c.Send(&tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_Hello{Hello: hello}}); err != nil {
		_ = session.Close()
		return nil, err
	}
	first := &tunnelv1.ControlMessage{}
	if dl, ok := ctx.Deadline(); ok {
		_ = control.SetDeadline(dl)
	}
	if err := tunnelframe.Read(control, first, tunnelframe.MaxControlFrame); err != nil {
		_ = session.Close()
		return nil, err
	}
	_ = control.SetDeadline(time.Time{})
	if cl := first.GetClose(); cl != nil {
		_ = session.Close()
		return nil, &CloseError{Close: cl}
	}
	if first.GetHelloAck() == nil {
		_ = session.Close()
		return nil, fmt.Errorf("fakes: first frame from the data plane is %T, want HelloAck", first.Message)
	}
	if err := protocheck.Validate(first); err != nil {
		t.Errorf("fakes: HelloAck violates the contract: %v", err)
	}
	c.HelloAck = first.GetHelloAck()
	go c.readLoop()
	go c.acceptLoop()
	return c, nil
}

// CloseError reports a Close frame received during the handshake.
type CloseError struct{ Close *tunnelv1.Close }

func (e *CloseError) Error() string {
	return fmt.Sprintf("tunnel closed: %s %s", e.Close.GetCode(), e.Close.GetMessage())
}

// OnStreamOpen sets how the ray answers data streams: handle returns
// the StreamOpenResult and, for an accept, a function that owns the raw
// stream afterwards (nil echoes). The default accepts every stream.
func (c *TunnelRay) OnStreamOpen(handle func(*tunnelv1.StreamOpen) (*tunnelv1.StreamOpenResult, func(net.Conn))) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.onOpen = handle
}

// Send writes a control message after checking it against the contract
// conventions; a violation fails the test.
func (c *TunnelRay) Send(m *tunnelv1.ControlMessage) error {
	if err := protocheck.Validate(m); err != nil {
		c.t.Errorf("fakes: control message violates the contract: %v", err)
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return tunnelframe.Write(c.control, m, tunnelframe.MaxControlFrame)
}

// Received returns the control messages received after HelloAck.
func (c *TunnelRay) Received() []*tunnelv1.ControlMessage {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]*tunnelv1.ControlMessage(nil), c.recv...)
}

// StreamOpens returns the StreamOpen headers received.
func (c *TunnelRay) StreamOpens() []*tunnelv1.StreamOpen {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]*tunnelv1.StreamOpen(nil), c.opens...)
}

// WaitFor returns the first received control message for which match is
// true, waiting up to timeout; it fails the test on timeout.
func (c *TunnelRay) WaitFor(timeout time.Duration, match func(*tunnelv1.ControlMessage) bool) *tunnelv1.ControlMessage {
	c.t.Helper()
	deadline := time.After(timeout)
	for {
		for _, m := range c.Received() {
			if match(m) {
				return m
			}
		}
		select {
		case <-c.notify:
		case <-c.done:
			for _, m := range c.Received() {
				if match(m) {
					return m
				}
			}
			c.t.Fatalf("fakes: tunnel closed before the expected control message arrived")
			return nil
		case <-deadline:
			c.t.Fatalf("fakes: expected control message did not arrive within %s", timeout)
			return nil
		}
	}
}

// WriteRaw writes bytes to the control stream unframed, for tests of
// protocol violations such as oversized frames.
func (c *TunnelRay) WriteRaw(b []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_, err := c.control.Write(b)
	return err
}

// Done is closed when the control stream has ended.
func (c *TunnelRay) Done() <-chan struct{} { return c.done }

// Close sends Close with the code and closes the tunnel.
func (c *TunnelRay) Close(code tunnelv1.CloseCode, message string) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	closeTunnel(c.control, c.session, code, message)
}

func (c *TunnelRay) readLoop() {
	defer close(c.done)
	for {
		m := &tunnelv1.ControlMessage{}
		if err := tunnelframe.Read(c.control, m, tunnelframe.MaxControlFrame); err != nil {
			return
		}
		if err := protocheck.Validate(m); err != nil {
			c.t.Errorf("fakes: control message from the data plane violates the contract: %v", err)
		}
		c.mu.Lock()
		c.recv = append(c.recv, m)
		c.mu.Unlock()
		select {
		case c.notify <- struct{}{}:
		default:
		}
		switch msg := m.Message.(type) {
		case *tunnelv1.ControlMessage_Ping:
			_ = c.Send(&tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_Pong{
				Pong: &tunnelv1.Pong{Nonce: msg.Ping.GetNonce(), PingSentAt: msg.Ping.GetSentAt()},
			}})
		case *tunnelv1.ControlMessage_Close:
			_ = c.session.Close()
			return
		}
	}
}

func (c *TunnelRay) acceptLoop() {
	for {
		s, err := c.session.Accept()
		if err != nil {
			return
		}
		go c.serveStream(s)
	}
}

func (c *TunnelRay) serveStream(s net.Conn) {
	open := &tunnelv1.StreamOpen{}
	if err := tunnelframe.Read(s, open, tunnelframe.MaxStreamHeaderFrame); err != nil {
		_ = s.Close()
		return
	}
	c.mu.Lock()
	c.opens = append(c.opens, open)
	handle := c.onOpen
	c.mu.Unlock()
	var result *tunnelv1.StreamOpenResult
	var own func(net.Conn)
	if err := protocheck.Validate(open); err != nil {
		result = rejectResult(tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_MALFORMED, err.Error())
	} else if open.GetAccessGrant() == "" {
		result = rejectResult(tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_GRANT_MISSING, "access grant missing")
	} else if open.GetStreamType() == tunnelv1.StreamType_STREAM_TYPE_UNSPECIFIED {
		result = rejectResult(tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSUPPORTED_STREAM_TYPE, "stream type unspecified")
	} else if handle != nil {
		result, own = handle(proto.Clone(open).(*tunnelv1.StreamOpen))
		if result == nil {
			c.t.Errorf("fakes: OnStreamOpen handler returned no StreamOpenResult")
			result = rejectResult(tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_INTERNAL, "fake handler returned nothing")
		} else if err := protocheck.Validate(result); err != nil {
			c.t.Errorf("fakes: StreamOpenResult from OnStreamOpen violates the contract: %v", err)
			result = rejectResult(tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_INTERNAL, "fake handler result violates the contract")
		}
	} else {
		result = &tunnelv1.StreamOpenResult{Result: &tunnelv1.StreamOpenResult_Accept{Accept: &tunnelv1.StreamAccept{
			RayId: c.hello.GetRayId(),
		}}}
	}
	if err := tunnelframe.Write(s, result, tunnelframe.MaxStreamHeaderFrame); err != nil || result.GetAccept() == nil {
		_ = s.Close()
		return
	}
	if own != nil {
		own(s)
		return
	}
	_, _ = io.Copy(s, s)
	_ = s.Close()
}

func rejectResult(code tunnelv1.StreamRejectCode, msg string) *tunnelv1.StreamOpenResult {
	return &tunnelv1.StreamOpenResult{Result: &tunnelv1.StreamOpenResult_Reject{Reject: &tunnelv1.StreamReject{Code: code, Message: msg}}}
}

// fakeUUIDv7 returns a deterministic UUIDv7-shaped ID for fake resources.
func fakeUUIDv7(n int) string {
	return fmt.Sprintf("0190a5c4-0000-7000-8000-%012x", n)
}
