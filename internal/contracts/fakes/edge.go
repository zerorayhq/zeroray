package fakes

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/protocheck"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

// Edge is an in-memory fake of the IF-2 Edge API: all seven services on one
// gRPC server reached through an in-memory connection. Every message it
// receives and every message a handler sends is checked against the
// contract conventions (package protocheck); an invalid request ends the
// call with InvalidArgument and is recorded, an invalid response fails the
// test.
//
// Without a handler, a method answers from api/proto/examples: a unary call
// returns the first example of its response type; a server stream sends
// every example of its response type and then stays open until the client
// cancels (WatchConfig and WatchRevocations never end by contract); a
// client stream reads to the end and returns the first example; a
// bidirectional stream answers every request with the first example,
// copying fields of the same name and type from the request (so
// WriteChunks acknowledges each chunk's sequence number).
type Edge struct {
	t        testing.TB
	srv      *grpc.Server
	lis      *bufconn.Listener
	conn     *grpc.ClientConn
	methods  map[string]protoreflect.MethodDescriptor
	mu       sync.Mutex
	handlers map[string]EdgeHandler
	calls    []*EdgeCall
}

// EdgeCall is one recorded call.
type EdgeCall struct {
	Method    string // full method, for example edgev1.AccessService_Authorize_FullMethodName
	Requests  []proto.Message
	Responses []proto.Message
	// Invalid lists the contract violations of received messages.
	Invalid []string
	// Err is the status the call ended with; nil for OK.
	Err error
}

// EdgeHandler answers one method. Build it with Unary, ServerStream,
// ClientStream or BidiStream.
type EdgeHandler struct {
	in, out          protoreflect.FullName
	client, server   bool
	run              func(ctx context.Context, s *edgeStream) error
	describeForError string
}

// StartEdgeAPI starts the Edge API fake and stops it when the test ends.
func StartEdgeAPI(t testing.TB) *Edge {
	t.Helper()
	f := &Edge{
		t:        t,
		lis:      bufconn.Listen(1 << 20),
		methods:  map[string]protoreflect.MethodDescriptor{},
		handlers: map[string]EdgeHandler{},
	}
	for _, name := range protocheck.EdgeServices {
		d, err := protoregistry.GlobalFiles.FindDescriptorByName(name)
		if err != nil {
			t.Fatalf("fakes: %v", err)
		}
		sd := d.(protoreflect.ServiceDescriptor)
		for i := 0; i < sd.Methods().Len(); i++ {
			m := sd.Methods().Get(i)
			f.methods[fmt.Sprintf("/%s/%s", sd.FullName(), m.Name())] = m
		}
	}
	f.srv = grpc.NewServer(grpc.UnknownServiceHandler(f.handle))
	go func() { _ = f.srv.Serve(f.lis) }()
	conn, err := grpc.NewClient("passthrough:///edge-fake",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return f.lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("fakes: %v", err)
	}
	f.conn = conn
	t.Cleanup(func() {
		_ = conn.Close()
		f.srv.Stop()
	})
	return f
}

// Conn is a client connection to the fake, for example
// edgev1.NewAccessServiceClient(f.Conn()).
func (f *Edge) Conn() *grpc.ClientConn { return f.conn }

// Handle registers the handler of a full method name such as
// edgev1.AccessService_Authorize_FullMethodName, replacing any earlier one.
// It fails the test when the method is unknown or the handler's message
// types or streaming kind do not match the method.
func (f *Edge) Handle(fullMethod string, h EdgeHandler) {
	f.t.Helper()
	m, ok := f.methods[fullMethod]
	if !ok {
		f.t.Fatalf("fakes: the Edge API has no method %s", fullMethod)
	}
	if m.Input().FullName() != h.in || m.Output().FullName() != h.out {
		f.t.Fatalf("fakes: %s takes %s and returns %s; the handler takes %s and returns %s",
			fullMethod, m.Input().FullName(), m.Output().FullName(), h.in, h.out)
	}
	if m.IsStreamingClient() != h.client || m.IsStreamingServer() != h.server {
		f.t.Fatalf("fakes: %s is %s; the handler is %s", fullMethod, kind(m.IsStreamingClient(), m.IsStreamingServer()), h.describeForError)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.handlers[fullMethod] = h
}

// Calls returns the recorded calls in arrival order. Streams still open
// keep growing.
func (f *Edge) Calls() []EdgeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]EdgeCall, len(f.calls))
	for i, c := range f.calls {
		out[i] = *c
		out[i].Requests = append([]proto.Message(nil), c.Requests...)
		out[i].Responses = append([]proto.Message(nil), c.Responses...)
		out[i].Invalid = append([]string(nil), c.Invalid...)
	}
	return out
}

// CallsTo returns the recorded calls of one method.
func (f *Edge) CallsTo(fullMethod string) []EdgeCall {
	var out []EdgeCall
	for _, c := range f.Calls() {
		if c.Method == fullMethod {
			out = append(out, c)
		}
	}
	return out
}

func kind(client, server bool) string {
	switch {
	case client && server:
		return "a bidirectional stream (BidiStream)"
	case client:
		return "a client stream (ClientStream)"
	case server:
		return "a server stream (ServerStream)"
	default:
		return "unary (Unary)"
	}
}

func (f *Edge) handle(_ any, ss grpc.ServerStream) error {
	full, _ := grpc.MethodFromServerStream(ss)
	m, ok := f.methods[full]
	if !ok {
		return status.Errorf(codes.Unimplemented, "%s is not an Edge API method", full)
	}
	in, err := protoregistry.GlobalTypes.FindMessageByName(m.Input().FullName())
	if err != nil {
		return status.Error(codes.Internal, err.Error())
	}
	call := &EdgeCall{Method: full}
	f.mu.Lock()
	f.calls = append(f.calls, call)
	h, ok := f.handlers[full]
	f.mu.Unlock()
	if !ok {
		h = defaultEdgeHandler(m)
	}
	s := &edgeStream{f: f, ss: ss, in: in, call: call, method: m}
	err = h.run(ss.Context(), s)
	if s.invalid != nil {
		err = s.invalid
	}
	if err != nil {
		if _, ok := status.FromError(err); !ok {
			err = problem.GRPCStatus(err)
		}
	}
	f.mu.Lock()
	call.Err = err
	f.mu.Unlock()
	return err
}

// edgeStream wraps a server stream with validation and recording.
type edgeStream struct {
	f       *Edge
	ss      grpc.ServerStream
	in      protoreflect.MessageType
	method  protoreflect.MethodDescriptor
	call    *EdgeCall
	invalid error
}

func (s *edgeStream) recv() (proto.Message, error) {
	m := s.in.New().Interface()
	if err := s.ss.RecvMsg(m); err != nil {
		return nil, err
	}
	s.f.mu.Lock()
	s.call.Requests = append(s.call.Requests, m)
	s.f.mu.Unlock()
	if err := protocheck.Validate(m); err != nil {
		s.f.mu.Lock()
		s.call.Invalid = append(s.call.Invalid, err.Error())
		s.f.mu.Unlock()
		s.invalid = status.Errorf(codes.InvalidArgument, "%s violates the contract: %v", s.method.Input().FullName(), err)
		return nil, s.invalid
	}
	return m, nil
}

func (s *edgeStream) send(m proto.Message) error {
	if err := protocheck.Validate(m); err != nil {
		s.f.t.Errorf("fakes: %s: response violates the contract: %v", s.method.FullName(), err)
		return status.Errorf(codes.Internal, "fake response violates the contract: %v", err)
	}
	if err := s.ss.SendMsg(m); err != nil {
		return err
	}
	s.f.mu.Lock()
	s.call.Responses = append(s.call.Responses, m)
	s.f.mu.Unlock()
	return nil
}

func nameOf[M proto.Message]() protoreflect.FullName {
	var m M
	return m.ProtoReflect().Descriptor().FullName()
}

func typed[M proto.Message](m proto.Message) M {
	return m.(M)
}

// Unary builds the handler of a unary method.
func Unary[Req, Resp proto.Message](fn func(ctx context.Context, req Req) (Resp, error)) EdgeHandler {
	return EdgeHandler{
		in: nameOf[Req](), out: nameOf[Resp](), describeForError: kind(false, false),
		run: func(ctx context.Context, s *edgeStream) error {
			req, err := s.recv()
			if err != nil {
				return err
			}
			resp, err := fn(ctx, typed[Req](req))
			if err != nil {
				return err
			}
			return s.send(resp)
		},
	}
}

// ServerStream builds the handler of a server-streaming method.
func ServerStream[Req, Resp proto.Message](fn func(ctx context.Context, req Req, send func(Resp) error) error) EdgeHandler {
	return EdgeHandler{
		in: nameOf[Req](), out: nameOf[Resp](), server: true, describeForError: kind(false, true),
		run: func(ctx context.Context, s *edgeStream) error {
			req, err := s.recv()
			if err != nil {
				return err
			}
			return fn(ctx, typed[Req](req), func(r Resp) error { return s.send(r) })
		},
	}
}

// ClientStream builds the handler of a client-streaming method. recv
// returns io.EOF after the last message.
func ClientStream[Req, Resp proto.Message](fn func(ctx context.Context, recv func() (Req, error)) (Resp, error)) EdgeHandler {
	return EdgeHandler{
		in: nameOf[Req](), out: nameOf[Resp](), client: true, describeForError: kind(true, false),
		run: func(ctx context.Context, s *edgeStream) error {
			resp, err := fn(ctx, recvTyped[Req](s))
			if err != nil {
				return err
			}
			return s.send(resp)
		},
	}
}

// BidiStream builds the handler of a bidirectional streaming method.
func BidiStream[Req, Resp proto.Message](fn func(ctx context.Context, recv func() (Req, error), send func(Resp) error) error) EdgeHandler {
	return EdgeHandler{
		in: nameOf[Req](), out: nameOf[Resp](), client: true, server: true, describeForError: kind(true, true),
		run: func(ctx context.Context, s *edgeStream) error {
			return fn(ctx, recvTyped[Req](s), func(r Resp) error { return s.send(r) })
		},
	}
}

func recvTyped[Req proto.Message](s *edgeStream) func() (Req, error) {
	return func() (Req, error) {
		var zero Req
		m, err := s.recv()
		if err != nil {
			return zero, err
		}
		return typed[Req](m), nil
	}
}

// defaultEdgeHandler answers from the contract examples.
func defaultEdgeHandler(m protoreflect.MethodDescriptor) EdgeHandler {
	out := m.Output().FullName()
	h := EdgeHandler{in: m.Input().FullName(), out: out, client: m.IsStreamingClient(), server: m.IsStreamingServer()}
	example := func() (proto.Message, error) {
		ex, err := protocheck.FirstExample(out)
		if err != nil {
			return nil, status.Error(codes.Unimplemented, err.Error())
		}
		return ex, nil
	}
	switch {
	case h.client && h.server:
		h.run = func(_ context.Context, s *edgeStream) error {
			for {
				req, err := s.recv()
				if errors.Is(err, io.EOF) {
					return nil
				}
				if err != nil {
					return err
				}
				resp, err := example()
				if err != nil {
					return err
				}
				copySameFields(req, resp)
				if err := s.send(resp); err != nil {
					return err
				}
			}
		}
	case h.client:
		h.run = func(_ context.Context, s *edgeStream) error {
			for {
				_, err := s.recv()
				if errors.Is(err, io.EOF) {
					break
				}
				if err != nil {
					return err
				}
			}
			resp, err := example()
			if err != nil {
				return err
			}
			return s.send(resp)
		}
	case h.server:
		h.run = func(ctx context.Context, s *edgeStream) error {
			if _, err := s.recv(); err != nil {
				return err
			}
			all, err := protocheck.Examples(out)
			if err != nil {
				return status.Error(codes.Internal, err.Error())
			}
			for _, e := range all {
				if err := s.send(proto.Clone(e.Message)); err != nil {
					return err
				}
			}
			<-ctx.Done()
			return nil
		}
	default:
		h.run = func(_ context.Context, s *edgeStream) error {
			if _, err := s.recv(); err != nil {
				return err
			}
			resp, err := example()
			if err != nil {
				return err
			}
			return s.send(resp)
		}
	}
	return h
}

// copySameFields copies populated scalar fields of src into dst fields of
// the same name and kind.
func copySameFields(src, dst proto.Message) {
	sr, dr := src.ProtoReflect(), dst.ProtoReflect()
	fields := dr.Descriptor().Fields()
	sr.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if fd.IsList() || fd.IsMap() || fd.Kind() == protoreflect.MessageKind {
			return true
		}
		if d := fields.ByName(fd.Name()); d != nil && d.Kind() == fd.Kind() && !d.IsList() && d.ContainingOneof() == nil {
			dr.Set(d, v)
		}
		return true
	})
}

// Compile-time check that the generated package is linked, so the service
// descriptors are registered.
var _ = edgev1.AccessService_Authorize_FullMethodName
