package logging

import (
	"context"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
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
