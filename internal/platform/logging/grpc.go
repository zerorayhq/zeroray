package logging

import (
	"context"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

// gRPC carries the request ID in the metadata key MetadataRequestID
// (api/spec/observability.md section 4.1). The client interceptors forward
// the ID of the call's context; the server interceptors adopt a valid
// incoming ID into the handler's context, so its log records carry
// request_id. They are meant for connections whose peers are other ZeroRay
// components authenticated with mutual TLS (the edge link), which are
// trusted to set request IDs like the callers of Middleware.

// UnaryClientInterceptor forwards the request ID of ctx in the call's
// metadata.
func UnaryClientInterceptor(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
	return invoker(outgoingRequestID(ctx), method, req, reply, cc, opts...)
}

// StreamClientInterceptor forwards the request ID of ctx in the stream's
// metadata.
func StreamClientInterceptor(ctx context.Context, desc *grpc.StreamDesc, cc *grpc.ClientConn, method string, streamer grpc.Streamer, opts ...grpc.CallOption) (grpc.ClientStream, error) {
	return streamer(outgoingRequestID(ctx), desc, cc, method, opts...)
}

// UnaryServerInterceptor adopts a valid incoming request ID.
func UnaryServerInterceptor(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	return handler(incomingRequestID(ctx), req)
}

// StreamServerInterceptor adopts a valid incoming request ID for the
// stream's context.
func StreamServerInterceptor(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	ctx := incomingRequestID(ss.Context())
	if ctx == ss.Context() {
		return handler(srv, ss)
	}
	return handler(srv, &requestIDStream{ServerStream: ss, ctx: ctx})
}

type requestIDStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *requestIDStream) Context() context.Context { return s.ctx }

func outgoingRequestID(ctx context.Context) context.Context {
	id := RequestID(ctx)
	if !ValidRequestID(id) {
		return ctx
	}
	if md, ok := metadata.FromOutgoingContext(ctx); ok && len(md.Get(MetadataRequestID)) > 0 {
		return ctx
	}
	return metadata.AppendToOutgoingContext(ctx, MetadataRequestID, id)
}

func incomingRequestID(ctx context.Context) context.Context {
	if RequestID(ctx) != "" {
		return ctx
	}
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return ctx
	}
	if v := md.Get(MetadataRequestID); len(v) == 1 && ValidRequestID(v[0]) {
		return WithRequestID(ctx, v[0])
	}
	return ctx
}
