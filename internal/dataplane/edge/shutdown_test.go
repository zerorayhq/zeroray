package edge_test

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	"github.com/zerorayhq/zeroray/internal/dataplane/edge"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
)

// rawCodec passes gRPC messages through unchanged, for the link proxy.
type rawCodec struct{}

func (rawCodec) Marshal(v any) ([]byte, error) { return *(v.(*[]byte)), nil }
func (rawCodec) Unmarshal(data []byte, v any) error {
	*(v.(*[]byte)) = append([]byte(nil), data...)
	return nil
}
func (rawCodec) Name() string { return "proto" }

// proxyHandler forwards every call arriving on a link to target, so a
// harness can run over real edge links while the Edge API fake answers.
func proxyHandler(target *grpc.ClientConn) grpc.StreamHandler {
	return func(_ any, ss grpc.ServerStream) error {
		method, _ := grpc.MethodFromServerStream(ss)
		ctx, cancel := context.WithCancel(ss.Context())
		defer cancel()
		if md, ok := metadata.FromIncomingContext(ctx); ok {
			ctx = metadata.NewOutgoingContext(ctx, md)
		}
		cs, err := target.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true, ClientStreams: true}, method, grpc.ForceCodec(rawCodec{}))
		if err != nil {
			return err
		}
		upErr := make(chan error, 1)
		go func() {
			for {
				var m []byte
				if err := ss.RecvMsg(&m); err != nil {
					_ = cs.CloseSend()
					if errors.Is(err, io.EOF) {
						err = nil
					}
					upErr <- err
					return
				}
				if err := cs.SendMsg(&m); err != nil {
					upErr <- nil // the response side reports the status
					return
				}
			}
		}()
		for {
			var m []byte
			if err := cs.RecvMsg(&m); err != nil {
				if errors.Is(err, io.EOF) {
					return nil
				}
				return err
			}
			if err := ss.SendMsg(&m); err != nil {
				return err
			}
		}
	}
}

// withRealLinks runs the edge over real edge links (a LinkListener dialed
// by a control plane replica) instead of a direct client connection, and
// stops it like cmd/dataplane: edge.Shutdown, which closes the links last.
func withRealLinks() harnessOption {
	return func(h *harness, o *edge.Options) {
		f := newLinkFixture(h.t, true)
		cert := f.cert(mtls.RoleControlPlane, "cp-0")
		pc, err := f.dialEdgeWith(cert, grpc.NewServer(grpc.ForceServerCodec(rawCodec{}), grpc.UnknownServiceHandler(proxyHandler(h.api.Conn()))))
		if err != nil {
			h.t.Fatal(err)
		}
		h.t.Cleanup(func() { _ = pc.Close() })
		waitFor(h.t, 5*time.Second, func() bool { return f.links.Count() > 0 })
		o.Conn, o.Links = f.links, f.links
		h.links, h.linkFixture = f.links, f
	}
}

// TestRemoteSessionEndOverLinksOnShutdown covers FR-AUD-01 one layer out:
// with the Edge API reached over real edge links and the process stopped
// in cmd/dataplane's order (edge.Shutdown), the session_end events of the
// channels open at shutdown still reach ReportEvents, because the links
// close only after the drain and the final flush.
func TestRemoteSessionEndOverLinksOnShutdown(t *testing.T) {
	sink := &auditSink{}
	h := newHarness(t, withRealLinks(), func(h *harness, _ *edge.Options) { sink.install(h.api) })
	for range 2 {
		connectRemote(t, h, newFakeGuacd())
	}
	waitFor(t, 5*time.Second, func() bool { return sink.count(`"action":"session_start"`) == 2 })
	h.stop()
	if n := sink.count(`"action":"session_end"`); n != 2 {
		t.Fatalf("%d session_end events reached ReportEvents after shutdown, want 2", n)
	}
}
