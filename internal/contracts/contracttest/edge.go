package contracttest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	"github.com/zerorayhq/zeroray/internal/contracts/protocheck"
)

// EdgeTarget is an Edge API implementation under test.
type EdgeTarget struct {
	// Conn reaches the implementation, authenticated as a data plane.
	Conn grpc.ClientConnInterface
	// Skip lists full method names the suite does not exercise.
	Skip []string
	// Timeout bounds every call; zero means 5 seconds.
	Timeout time.Duration
	// StreamWait is how long the suite waits for the first message of a
	// server stream; a stream that is still open without a message after
	// it passes (watch streams may have nothing to send yet). Zero means
	// one second.
	StreamWait time.Duration
	// RequireOK lists full method names that must answer the example
	// requests with OK (for a server stream: with a first message). Use it
	// for the methods the test setup has seeded data for, so that an
	// implementation that refuses everything does not pass.
	RequireOK []string
}

// errStreamQuiet reports a server stream that stayed open without a message.
var errStreamQuiet = errors.New("server stream open, no message yet")

// refusalCodes are the status codes a correct implementation may return
// for a well-formed example request whose IDs or tokens it does not know.
// InvalidArgument is not among them: the examples are valid input.
var refusalCodes = []codes.Code{
	codes.NotFound, codes.PermissionDenied, codes.Unauthenticated,
	codes.FailedPrecondition, codes.AlreadyExists, codes.Aborted, codes.ResourceExhausted,
}

// RunEdge runs the conformance suite of the Edge API. For every method it
// sends each documented request example (api/proto/examples) and expects
// responses that pass the contract conventions (package protocheck), one of
// the refusal codes (not for methods in RequireOK), or for a server stream
// an open stream without a message yet; for requests with a resource ID field it
// sends a malformed ID and expects InvalidArgument; and it fails when a
// method has no request example.
func RunEdge(t *testing.T, target EdgeTarget) {
	t.Helper()
	timeout := target.Timeout
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	streamWait := target.StreamWait
	if streamWait == 0 {
		streamWait = time.Second
	}
	for _, svcName := range protocheck.EdgeServices {
		d, err := protoregistry.GlobalFiles.FindDescriptorByName(svcName)
		if err != nil {
			t.Fatal(err)
		}
		svc := d.(protoreflect.ServiceDescriptor)
		for i := 0; i < svc.Methods().Len(); i++ {
			m := svc.Methods().Get(i)
			full := fmt.Sprintf("/%s/%s", svc.FullName(), m.Name())
			if slices.Contains(target.Skip, full) {
				continue
			}
			t.Run(string(svc.Name())+"/"+string(m.Name()), func(t *testing.T) {
				examples, err := protocheck.Examples(m.Input().FullName())
				if err != nil {
					t.Fatal(err)
				}
				if len(examples) == 0 {
					t.Fatalf("no request example for %s in api/proto/examples", m.Input().FullName())
				}
				for _, ex := range examples {
					t.Run("example "+ex.Name, func(t *testing.T) {
						ctx, cancel := context.WithTimeout(context.Background(), timeout)
						defer cancel()
						responses, err := call(ctx, target.Conn, full, m, []proto.Message{ex.Message}, streamWait)
						required := slices.Contains(target.RequireOK, full)
						if errors.Is(err, errStreamQuiet) && !required {
							return
						}
						if err != nil {
							if required {
								t.Fatalf("%s: %v; want OK (RequireOK)", full, err)
							}
							if s, ok := status.FromError(err); !ok || !slices.Contains(refusalCodes, s.Code()) {
								t.Fatalf("%s: %v; want OK or one of %v", full, err, refusalCodes)
							}
							return
						}
						if len(responses) == 0 {
							t.Fatalf("%s: no response", full)
						}
						for _, r := range responses {
							if err := protocheck.Validate(r); err != nil {
								t.Errorf("%s: response violates the contract: %v", full, err)
							}
						}
					})
				}
				bad := proto.Clone(examples[0].Message)
				if field := corruptResourceID(bad.ProtoReflect()); field != "" {
					t.Run("malformed "+field, func(t *testing.T) {
						ctx, cancel := context.WithTimeout(context.Background(), timeout)
						defer cancel()
						_, err := call(ctx, target.Conn, full, m, []proto.Message{bad}, streamWait)
						if status.Code(err) != codes.InvalidArgument {
							t.Fatalf("%s with malformed %s: %v; want InvalidArgument", full, field, err)
						}
					})
				}
			})
		}
	}
}

// call performs one call of any streaming kind. For a server stream it
// returns after the first response, because watch streams never end, and
// returns errStreamQuiet when the stream stays open without a message for
// streamWait.
func call(ctx context.Context, conn grpc.ClientConnInterface, full string, m protoreflect.MethodDescriptor, requests []proto.Message, streamWait time.Duration) ([]proto.Message, error) {
	out, err := protoregistry.GlobalTypes.FindMessageByName(m.Output().FullName())
	if err != nil {
		return nil, err
	}
	if !m.IsStreamingClient() && !m.IsStreamingServer() {
		resp := out.New().Interface()
		if err := conn.Invoke(ctx, full, requests[0], resp); err != nil {
			return nil, err
		}
		return []proto.Message{resp}, nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	desc := &grpc.StreamDesc{StreamName: string(m.Name()), ClientStreams: m.IsStreamingClient(), ServerStreams: m.IsStreamingServer()}
	stream, err := conn.NewStream(ctx, desc, full)
	if err != nil {
		return nil, err
	}
	for _, r := range requests {
		if err := stream.SendMsg(r); err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
	}
	if err := stream.CloseSend(); err != nil {
		return nil, err
	}
	resp := out.New().Interface()
	if !m.IsStreamingServer() {
		if err := stream.RecvMsg(resp); err != nil {
			return nil, err
		}
		return []proto.Message{resp}, nil
	}
	got := make(chan error, 1)
	go func() { got <- stream.RecvMsg(resp) }()
	select {
	case err := <-got:
		if err != nil {
			return nil, err
		}
		return []proto.Message{resp}, nil
	case <-time.After(streamWait):
		cancel()
		if err := <-got; err == nil {
			return []proto.Message{resp}, nil // the message arrived as the wait ended
		}
		return nil, errStreamQuiet
	}
}

// corruptResourceID replaces the first non-empty UUID-valued *_id field
// (searching nested messages) with a malformed value (also invalid as a request ID) and returns its path.
func corruptResourceID(r protoreflect.Message) string {
	var found string
	r.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		switch {
		case fd.IsList() || fd.IsMap():
		case fd.Kind() == protoreflect.MessageKind:
			if p := corruptResourceID(v.Message()); p != "" {
				found = string(fd.Name()) + "." + p
			}
		case fd.Kind() == protoreflect.StringKind && !fd.IsList() && protocheck.IsResourceIDField(fd.Name()):
			if protocheck.CheckUUIDv7(v.String()) == nil {
				r.Set(fd, protoreflect.ValueOfString("not a uuid"))
				found = string(fd.Name())
			}
		}
		return found == ""
	})
	return found
}
