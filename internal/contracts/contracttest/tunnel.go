package contracttest

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	"github.com/zerorayhq/zeroray/internal/contracts/protocheck"
	"github.com/zerorayhq/zeroray/internal/contracts/raytrust"
	"github.com/zerorayhq/zeroray/internal/contracts/tunnelframe"
)

const tunnelWait = 5 * time.Second

// TunnelDataPlaneTarget is a data plane tunnel endpoint under test.
type TunnelDataPlaneTarget struct {
	// Dial opens a connection to the endpoint, including TLS with the
	// zeroray-tunnel/1 ALPN for a real data plane.
	Dial func(context.Context) (net.Conn, error)
	// Hello is the ray's first frame; it must name the ray the
	// client certificate belongs to. Nil uses fakes.ExampleHello.
	Hello *tunnelv1.Hello
	// RootRotations, when set, are the signed RootRotation messages the
	// endpoint holds in its Edge API TrustBundle.ray_root_rotations
	// (ADR-0094). The suite then checks that a ray announcing
	// `trust.root-rotation` gets them unchanged in a TrustUpdate before any
	// ConfigUpdate or Revoke, and a ray without the capability gets no
	// TrustUpdate.
	RootRotations []*commonv1.SignedMessage
}

// RunTunnelDataPlane runs the IF-3 conformance suite against a data plane
// tunnel endpoint: handshake and HelloAck fields, Ping answered with the
// same nonce, Close with CLOSE_CODE_VERSION_UNSUPPORTED without a common
// version, the tunnel closed after an oversized control frame and, with
// RootRotations, the TrustUpdate relay of ADR-0094.
func RunTunnelDataPlane(t *testing.T, target TunnelDataPlaneTarget) {
	t.Helper()
	hello := func() *tunnelv1.Hello {
		if target.Hello != nil {
			return proto.Clone(target.Hello).(*tunnelv1.Hello)
		}
		return fakes.ExampleHello()
	}
	connect := func(t *testing.T, h *tunnelv1.Hello) (*fakes.TunnelRay, error) {
		ctx, cancel := context.WithTimeout(context.Background(), tunnelWait)
		defer cancel()
		return fakes.ConnectTunnel(ctx, t, target.Dial, h)
	}
	t.Run("handshake", func(t *testing.T) {
		c, err := connect(t, hello())
		if err != nil {
			t.Fatal(err)
		}
		ack := c.HelloAck
		if ack.GetSelectedVersion() != tunnelframe.ProtocolVersion {
			t.Errorf("selected version %d, want %d", ack.GetSelectedVersion(), tunnelframe.ProtocolVersion)
		}
		if err := protocheck.CheckUUIDv7(ack.GetTunnelId()); err != nil {
			t.Errorf("tunnel_id: %v", err)
		}
		if ack.GetReplicaId() == "" {
			t.Error("replica_id is empty")
		}
		if ack.GetKeepaliveInterval().AsDuration() != 15*time.Second || ack.GetKeepaliveTimeout().AsDuration() != 45*time.Second {
			t.Errorf("keepalive %s/%s, want 15s/45s (section 6.3)", ack.GetKeepaliveInterval().AsDuration(), ack.GetKeepaliveTimeout().AsDuration())
		}
	})
	t.Run("ping", func(t *testing.T) {
		c, err := connect(t, hello())
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Send(&tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_Ping{Ping: &tunnelv1.Ping{Nonce: 4242}}}); err != nil {
			t.Fatal(err)
		}
		c.WaitFor(tunnelWait, func(m *tunnelv1.ControlMessage) bool { return m.GetPong().GetNonce() == 4242 })
	})
	t.Run("version unsupported", func(t *testing.T) {
		h := hello()
		h.SupportedVersions = []uint32{99}
		_, err := connect(t, h)
		var ce *fakes.CloseError
		if !errors.As(err, &ce) || ce.Close.GetCode() != tunnelv1.CloseCode_CLOSE_CODE_VERSION_UNSUPPORTED {
			t.Fatalf("handshake with version 99: %v; want Close CLOSE_CODE_VERSION_UNSUPPORTED", err)
		}
	})
	if len(target.RootRotations) > 0 {
		t.Run("NFR-SEC-03 trust update relayed first to capable rays", func(t *testing.T) {
			h := hello()
			h.Capabilities = append(h.Capabilities, raytrust.Capability)
			c, err := connect(t, h)
			if err != nil {
				t.Fatal(err)
			}
			got := c.WaitFor(tunnelWait, func(m *tunnelv1.ControlMessage) bool { return m.GetTrustUpdate() != nil })
			for _, m := range c.Received() {
				if m == got {
					break
				}
				if m.GetConfigUpdate() != nil || m.GetRevoke() != nil {
					t.Fatalf("%T arrived before the TrustUpdate", m.GetMessage())
				}
			}
			want := &tunnelv1.TrustUpdate{RootRotations: target.RootRotations}
			if !proto.Equal(got.GetTrustUpdate(), want) {
				t.Errorf("TrustUpdate does not carry the root rotations unchanged")
			}
		})
		t.Run("NFR-OPS-01 no trust update without the capability", func(t *testing.T) {
			h := hello()
			h.Capabilities = slices.DeleteFunc(h.Capabilities, func(s string) bool { return s == raytrust.Capability })
			c, err := connect(t, h)
			if err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(time.Second)
			for time.Now().Before(deadline) {
				for _, m := range c.Received() {
					if m.GetTrustUpdate() != nil {
						t.Fatal("TrustUpdate sent to a ray without the capability; such a ray closes the tunnel")
					}
					if m.GetRevoke() != nil {
						return // the initial Revoke ends the handshake sequence
					}
				}
				time.Sleep(20 * time.Millisecond)
			}
		})
	}
	t.Run("oversized frame", func(t *testing.T) {
		c, err := connect(t, hello())
		if err != nil {
			t.Fatal(err)
		}
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], tunnelframe.MaxControlFrame+1)
		// The peer may close the session as soon as it reads the length, so a
		// write error ("session shutdown") is an acceptable outcome; the
		// check below is that the tunnel ends.
		_ = c.WriteRaw(hdr[:])
		select {
		case <-c.Done():
		case <-time.After(tunnelWait):
			t.Fatal("tunnel still open after an oversized control frame")
		}
	})
}

// RunTunnelRay runs the IF-3 conformance suite against a ray.
// start must launch the ray so that it connects through dial, which
// reaches a fake data plane (fakes.StartTunnelDataPlane). The suite checks
// the Hello frame, Pong answers, and that streams without an access grant
// or with an unusable header are rejected.
func RunTunnelRay(t *testing.T, start func(t *testing.T, dial func(context.Context) (net.Conn, error))) {
	t.Helper()
	dp := fakes.StartTunnelDataPlane(t)
	start(t, dp.Dial)
	tun := dp.WaitTunnel(tunnelWait)
	t.Run("hello", func(t *testing.T) {
		if err := protocheck.CheckUUIDv7(tun.Hello.GetRayId()); err != nil {
			t.Errorf("ray_id: %v", err)
		}
		if tun.Hello.GetRayVersion() == "" {
			t.Error("ray_version is empty")
		}
	})
	t.Run("ping", func(t *testing.T) {
		if err := tun.Send(&tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_Ping{Ping: &tunnelv1.Ping{Nonce: 77}}}); err != nil {
			t.Fatal(err)
		}
		tun.WaitFor(tunnelWait, func(m *tunnelv1.ControlMessage) bool { return m.GetPong().GetNonce() == 77 })
	})
	open := func(t *testing.T, m *tunnelv1.StreamOpen) *tunnelv1.StreamReject {
		ctx, cancel := context.WithTimeout(context.Background(), tunnelWait)
		defer cancel()
		res, conn, err := tun.OpenStream(ctx, m)
		if err != nil {
			t.Fatal(err)
		}
		if conn != nil {
			_ = conn.Close()
			t.Fatalf("stream accepted: %v", res)
		}
		return res.GetReject()
	}
	t.Run("grant missing", func(t *testing.T) {
		rej := open(t, &tunnelv1.StreamOpen{
			StreamType:    tunnelv1.StreamType_STREAM_TYPE_TCP,
			ApplicationId: exampleResourceID,
			RequestId:     "contracttest-1",
		})
		if rej.GetCode() != tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_GRANT_MISSING {
			t.Errorf("reject code %s, want STREAM_REJECT_CODE_GRANT_MISSING", rej.GetCode())
		}
	})
	t.Run("unusable header", func(t *testing.T) {
		rej := open(t, &tunnelv1.StreamOpen{
			ApplicationId: exampleResourceID,
			AccessGrant:   "v4.public.not-a-grant",
			RequestId:     "contracttest-2",
		})
		if rej == nil || rej.GetCode() == tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSPECIFIED {
			t.Errorf("reject %v, want a reject code", rej)
		}
	})
}
