package tunnelclient

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"
	"google.golang.org/protobuf/types/known/timestamppb"

	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/tunnelframe"
)

// Tunnel is one established tunnel.
type Tunnel struct {
	// ID is the tunnel ID from HelloAck.
	ID string
	// ReplicaID is the data plane replica from HelloAck.
	ReplicaID string
	// Version is the negotiated protocol version.
	Version uint32

	client  *Client
	session *yamux.Session
	control net.Conn
	writeMu sync.Mutex

	revokeReady atomic.Bool
	draining    atomic.Bool
	lastPong    atomic.Int64
	pingNonce   atomic.Uint64
	reason      atomic.Int32 // CloseCode that ended the tunnel

	closeOnce sync.Once
	done      chan struct{}
	drainOnce sync.Once
	peerDrain chan struct{}
}

// RevokeReady reports whether the data plane's initial Revoke on this
// tunnel has been applied. Until then the ray rejects every stream
// with STREAM_REJECT_CODE_REVOKED (IF-3, ADR-0010).
func (t *Tunnel) RevokeReady() bool { return t.revokeReady.Load() }

// Draining reports whether either side announced a drain on this tunnel.
func (t *Tunnel) Draining() bool { return t.draining.Load() }

// Done is closed when the tunnel has ended.
func (t *Tunnel) Done() <-chan struct{} { return t.done }

// Send writes one control message.
func (t *Tunnel) Send(m *tunnelv1.ControlMessage) error {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	select {
	case <-t.done:
		return errors.New("tunnelclient: tunnel closed")
	default:
	}
	_ = t.control.SetWriteDeadline(time.Now().Add(t.client.cfg.KeepaliveTimeout))
	err := tunnelframe.Write(t.control, m, tunnelframe.MaxControlFrame)
	_ = t.control.SetWriteDeadline(time.Time{})
	return err
}

// Close sends Close with the code (best effort) and ends the tunnel.
func (t *Tunnel) Close(code tunnelv1.CloseCode, msg string) {
	t.closeOnce.Do(func() {
		t.reason.Store(int32(code))
		t.writeMu.Lock()
		_ = t.control.SetWriteDeadline(time.Now().Add(time.Second))
		writeClose(t.control, code, msg)
		t.writeMu.Unlock()
		t.finish()
	})
}

// finish tears the tunnel down without a Close frame.
func (t *Tunnel) finish() {
	_ = t.session.Close()
	t.client.mu.Lock()
	delete(t.client.tunnels, t)
	t.client.mu.Unlock()
	select {
	case <-t.done:
	default:
		close(t.done)
	}
}

func (t *Tunnel) end(code tunnelv1.CloseCode) {
	t.closeOnce.Do(func() {
		t.reason.Store(int32(code))
		t.finish()
	})
}

func (t *Tunnel) closeReason() tunnelv1.CloseCode { return tunnelv1.CloseCode(t.reason.Load()) }

func (t *Tunnel) readLoop() {
	h := t.client.cfg.Handler
	for {
		m := &tunnelv1.ControlMessage{}
		if err := tunnelframe.Read(t.control, m, tunnelframe.MaxControlFrame); err != nil {
			if errors.Is(err, tunnelframe.ErrFrameTooLarge) || errors.Is(err, tunnelframe.ErrEmptyFrame) {
				t.Close(tunnelv1.CloseCode_CLOSE_CODE_PROTOCOL_ERROR, "bad control frame")
				return
			}
			t.end(tunnelv1.CloseCode_CLOSE_CODE_UNSPECIFIED)
			return
		}
		switch msg := m.GetMessage().(type) {
		case *tunnelv1.ControlMessage_Ping:
			_ = t.Send(&tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_Pong{
				Pong: &tunnelv1.Pong{Nonce: msg.Ping.GetNonce(), PingSentAt: msg.Ping.GetSentAt()},
			}})
		case *tunnelv1.ControlMessage_Pong:
			t.lastPong.Store(time.Now().UnixNano())
		case *tunnelv1.ControlMessage_ConfigUpdate:
			h.HandleConfig(t, msg.ConfigUpdate)
		case *tunnelv1.ControlMessage_Revoke:
			h.HandleRevoke(t, msg.Revoke)
			t.revokeReady.Store(true)
			if msg.Revoke.GetRayRevoked() {
				t.client.revoke()
				t.Close(tunnelv1.CloseCode_CLOSE_CODE_REVOKED, "ray revoked")
				return
			}
		case *tunnelv1.ControlMessage_Drain:
			t.draining.Store(true)
			t.drainOnce.Do(func() { close(t.peerDrain) })
		case *tunnelv1.ControlMessage_Close:
			if msg.Close.GetCode() == tunnelv1.CloseCode_CLOSE_CODE_REVOKED {
				t.client.revoke()
			}
			t.end(msg.Close.GetCode())
			return
		case nil:
			t.Close(tunnelv1.CloseCode_CLOSE_CODE_PROTOCOL_ERROR, "control message without content")
			return
		default:
			// Hello, HelloAck, Health and Events never come from the data
			// plane after the handshake.
			t.Close(tunnelv1.CloseCode_CLOSE_CODE_PROTOCOL_ERROR, "unexpected control message")
			return
		}
	}
}

// keepalive sends Ping every interval and closes the tunnel when no Pong
// arrived within the timeout (IF-3 "Keepalive").
func (t *Tunnel) keepalive() {
	cfg := t.client.cfg
	tick := time.NewTicker(cfg.KeepaliveInterval)
	defer tick.Stop()
	for {
		select {
		case <-t.done:
			return
		case now := <-tick.C:
			if now.Sub(time.Unix(0, t.lastPong.Load())) > cfg.KeepaliveTimeout {
				t.Close(tunnelv1.CloseCode_CLOSE_CODE_KEEPALIVE_TIMEOUT, "no pong")
				return
			}
			_ = t.Send(&tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_Ping{
				Ping: &tunnelv1.Ping{Nonce: t.pingNonce.Add(1), SentAt: timestamppb.New(now)},
			}})
		}
	}
}

// healthLoop sends Health right away and then every interval (section 5.5).
func (t *Tunnel) healthLoop() {
	tick := time.NewTicker(t.client.cfg.HealthInterval)
	defer tick.Stop()
	for {
		if h := t.client.cfg.Handler.Health(); h != nil {
			_ = t.Send(&tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_Health{Health: h}})
		}
		select {
		case <-t.done:
			return
		case <-tick.C:
		}
	}
}

func (t *Tunnel) acceptLoop() {
	for {
		s, err := t.session.Accept()
		if err != nil {
			t.end(tunnelv1.CloseCode_CLOSE_CODE_UNSPECIFIED)
			return
		}
		go t.client.cfg.Handler.HandleStream(t, s)
	}
}
