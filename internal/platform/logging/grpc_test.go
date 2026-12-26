package logging

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/emptypb"
)

// FR-MON-01: the request ID travels in the gRPC metadata key x-request-id
// (api/spec/observability.md section 4.1) and reaches the server handler's
// context; an invalid value is not adopted.
func TestGRPCRequestIDMetadata_FR_MON_01(t *testing.T) {
	var sent metadata.MD
	invoker := func(ctx context.Context, _ string, _, _ any, _ *grpc.ClientConn, _ ...grpc.CallOption) error {
		sent, _ = metadata.FromOutgoingContext(ctx)
		return nil
	}
	ctx := WithRequestID(context.Background(), "01a2b3c4-req")
	if err := UnaryClientInterceptor(ctx, "/x/Y", nil, nil, nil, invoker); err != nil {
		t.Fatal(err)
	}
	if got := sent.Get(MetadataRequestID); len(got) != 1 || got[0] != "01a2b3c4-req" {
		t.Fatalf("outgoing x-request-id = %v", got)
	}
	sent = nil
	if err := UnaryClientInterceptor(context.Background(), "/x/Y", nil, nil, nil, invoker); err != nil {
		t.Fatal(err)
	}
	if len(sent.Get(MetadataRequestID)) != 0 {
		t.Fatalf("x-request-id sent without a request ID: %v", sent)
	}

	handled := ""
	handler := func(ctx context.Context, _ any) (any, error) { handled = RequestID(ctx); return nil, nil }
	for _, tc := range []struct{ in, want string }{
		{"01a2b3c4-req", "01a2b3c4-req"},
		{"bad id\nwith newline", ""},
		{strings.Repeat("a", 129), ""},
	} {
		handled = "unset"
		in := metadata.NewIncomingContext(context.Background(), metadata.Pairs(MetadataRequestID, tc.in))
		if _, err := UnaryServerInterceptor(in, nil, nil, handler); err != nil {
			t.Fatal(err)
		}
		if handled != tc.want {
			t.Errorf("incoming %q: handler request ID %q, want %q", tc.in, handled, tc.want)
		}
	}

	var streamID string
	ss := &fakeServerStream{ctx: metadata.NewIncomingContext(context.Background(), metadata.Pairs(MetadataRequestID, "stream-id"))}
	if err := StreamServerInterceptor(nil, ss, nil, func(_ any, s grpc.ServerStream) error { streamID = RequestID(s.Context()); return nil }); err != nil {
		t.Fatal(err)
	}
	if streamID != "stream-id" {
		t.Fatalf("stream handler request ID %q", streamID)
	}
}

type fakeServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *fakeServerStream) Context() context.Context { return s.ctx }

// FR-MON-01: over a real gRPC connection the request ID of the client's
// context reaches the server handler's context, and a log record that
// already names request_id does not get it twice.
func TestGRPCRequestIDEndToEnd_FR_MON_01(t *testing.T) {
	lis := bufconn.Listen(1 << 16)
	var buf bytes.Buffer
	logger := slog.New(&contextHandler{Handler: slog.NewJSONHandler(&buf, nil)})
	srv := grpc.NewServer(grpc.ChainStreamInterceptor(StreamServerInterceptor), grpc.UnknownServiceHandler(func(_ any, ss grpc.ServerStream) error {
		var in emptypb.Empty
		if err := ss.RecvMsg(&in); err != nil {
			return err
		}
		logger.InfoContext(ss.Context(), "handled")
		logger.InfoContext(ss.Context(), "explicit", KeyRequestID, RequestID(ss.Context()))
		return ss.SendMsg(&emptypb.Empty{})
	}))
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	cc, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithChainUnaryInterceptor(UnaryClientInterceptor))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cc.Close() })
	ctx := WithRequestID(context.Background(), "e2e-req-1")
	if err := cc.Invoke(ctx, "/zeroray.test.v1.Test/Call", &emptypb.Empty{}, &emptypb.Empty{}); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("log lines: %q", lines)
	}
	for _, l := range lines {
		if n := strings.Count(l, `"request_id":"e2e-req-1"`); n != 1 {
			t.Errorf("request_id %d times in %s", n, l)
		}
	}
}
