package fakes_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	portalapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/portal"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	"github.com/zerorayhq/zeroray/internal/contracts/protocheck"
)

// recordingTB captures test failures a fake reports, so the tests below can
// check that the fakes catch contract violations.
type recordingTB struct {
	testing.TB
	mu     sync.Mutex
	errors []string
}

type fatal struct{ msg string }

func (r *recordingTB) Errorf(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.errors = append(r.errors, fmt.Sprintf(format, args...))
}

func (r *recordingTB) Fatalf(format string, args ...any) {
	panic(fatal{fmt.Sprintf(format, args...)})
}

func (r *recordingTB) Helper() {}

func (r *recordingTB) failures() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.errors...)
}

func expectFatal(t *testing.T, contains string, fn func()) {
	t.Helper()
	defer func() {
		t.Helper()
		f, ok := recover().(fatal)
		if !ok {
			t.Fatalf("expected a test failure containing %q", contains)
		}
		if !strings.Contains(f.msg, contains) {
			t.Fatalf("failure %q does not contain %q", f.msg, contains)
		}
	}()
	fn()
}

//reqtrace:ignore
func TestRESTFakeValidatesRequestsAndRecordsCalls(t *testing.T) {
	f := fakes.StartPortalAPI(t)

	// The generated client reaches the fake; the default answer is the
	// contract example.
	client, err := portalapi.NewClientWithResponses(f.URL+"/api/portal/v1", portalapi.WithHTTPClient(f.Client))
	if err != nil {
		t.Fatal(err)
	}
	options, err := client.GetLoginOptionsWithResponse(context.Background(), &portalapi.GetLoginOptionsParams{})
	if err != nil || options.JSON200 == nil {
		t.Fatalf("getLoginOptions: %v %v", err, options.Status())
	}

	// An ID that is not a UUIDv7 violates the contract.
	req, _ := http.NewRequest(http.MethodPost, f.URL+"/api/portal/v1/applications/not-an-id:launch", strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Zeroray-CSRF", "token")
	req.AddCookie(&http.Cookie{Name: "__Host-zeroray-portal", Value: "session"})
	resp, err := f.Client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status %d, want 400", resp.StatusCode)
	}
	calls := f.CallsTo("launchApplication")
	if len(calls) != 1 || len(calls[0].Invalid) == 0 || calls[0].Request.PathParams["id"] != "not-an-id" {
		t.Fatalf("recorded calls: %+v", calls)
	}

	// Missing session cookie: 401.
	resp, err = f.Client.Get(f.URL + "/api/portal/v1/me")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("GET /me without cookie: %d, want 401", resp.StatusCode)
	}
}

//reqtrace:ignore
func TestRESTFakeRejectsResponsesThatViolateTheContract(t *testing.T) {
	rec := &recordingTB{TB: t}
	f := fakes.StartREST(rec, "portal")
	f.Respond("getLoginOptions", http.StatusOK, map[string]any{"unexpected": true})
	resp, err := f.Client.Get(f.URL + "/api/portal/v1/login-options")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("status %d, want 500: %s", resp.StatusCode, body)
	}
	if len(rec.failures()) == 0 {
		t.Error("the fake did not fail the test for an invalid programmed response")
	}
	expectFatal(t, "no operation", func() { f.On("noSuchOperation", nil) })
}

//reqtrace:ignore
func TestEdgeFakeHandlersValidationAndDefaults(t *testing.T) {
	ctx := context.Background()
	f := fakes.StartEdgeAPI(t)
	access := edgev1.NewAccessServiceClient(f.Conn())

	req, err := protocheck.FirstExample("zeroray.edge.v1.AuthorizeRequest")
	if err != nil {
		t.Fatal(err)
	}
	authorize := req.(*edgev1.AuthorizeRequest)

	f.Handle(edgev1.AccessService_Authorize_FullMethodName, fakes.Unary(func(_ context.Context, r *edgev1.AuthorizeRequest) (*edgev1.AuthorizeResponse, error) {
		return nil, status.Error(codes.PermissionDenied, "programmed")
	}))
	if _, err := access.Authorize(ctx, authorize); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("programmed handler: %v", err)
	}

	bad := proto.Clone(authorize).(*edgev1.AuthorizeRequest)
	bad.ApplicationId = "not-a-uuid"
	if _, err := access.Authorize(ctx, bad); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("invalid request: %v, want InvalidArgument", err)
	}
	calls := f.CallsTo(edgev1.AccessService_Authorize_FullMethodName)
	if len(calls) != 2 || len(calls[1].Invalid) == 0 || len(calls[0].Requests) != 1 {
		t.Fatalf("recorded calls: %+v", calls)
	}

	// WriteChunks acknowledges each chunk's sequence number by default.
	chunk, err := protocheck.FirstExample("zeroray.edge.v1.WriteChunksRequest")
	if err != nil {
		t.Fatal(err)
	}
	stream, err := edgev1.NewRecordingServiceClient(f.Conn()).WriteChunks(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for seq := uint64(1); seq <= 3; seq++ {
		c := chunk.(*edgev1.WriteChunksRequest)
		c.Sequence = seq
		if err := stream.Send(c); err != nil {
			t.Fatal(err)
		}
		ack, err := stream.Recv()
		if err != nil || ack.GetSequence() != seq {
			t.Fatalf("ack %d: %v %v", seq, ack, err)
		}
	}
	_ = stream.CloseSend()

	rec := &recordingTB{TB: t}
	strict := fakes.StartEdgeAPI(rec)
	expectFatal(t, "takes zeroray.edge.v1.AuthorizeRequest", func() {
		strict.Handle(edgev1.AccessService_Authorize_FullMethodName, fakes.Unary(func(context.Context, *edgev1.GetSessionRequest) (*edgev1.GetSessionResponse, error) {
			return nil, nil
		}))
	})
	expectFatal(t, "server stream", func() {
		strict.Handle(edgev1.AccessService_WatchRevocations_FullMethodName, fakes.Unary(func(context.Context, *edgev1.WatchRevocationsRequest) (*edgev1.WatchRevocationsResponse, error) {
			return nil, nil
		}))
	})
}

//reqtrace:ignore
func TestTunnelFakesTalkToEachOther(t *testing.T) {
	dp := fakes.StartTunnelDataPlane(t)
	conn := fakes.StartTunnelRay(t, dp.Dial, nil)
	tun := dp.WaitTunnel(5 * time.Second)
	if tun.Hello.GetRayId() != fakes.ExampleHello().GetRayId() || conn.HelloAck.GetTunnelId() != tun.TunnelID {
		t.Fatalf("handshake mismatch: %v / %v", tun.Hello, conn.HelloAck)
	}

	revoke := &tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_Revoke{Revoke: &tunnelv1.Revoke{
		Grants: []*tunnelv1.RevokedGrant{{Jti: "0190a5c4-0000-7000-8000-00000000abcd"}},
	}}}
	if err := tun.Send(revoke); err != nil {
		t.Fatal(err)
	}
	conn.WaitFor(5*time.Second, func(m *tunnelv1.ControlMessage) bool { return m.GetRevoke() != nil })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, stream, err := tun.OpenStream(ctx, &tunnelv1.StreamOpen{
		StreamType:    tunnelv1.StreamType_STREAM_TYPE_TCP,
		ApplicationId: "0190a5c4-1234-7abc-8def-0123456789ab",
		AccessGrant:   "v4.public.placeholder",
		RequestId:     "req-1",
	})
	if err != nil || res.GetAccept() == nil {
		t.Fatalf("open: %v %v", res, err)
	}
	defer func() { _ = stream.Close() }()
	if _, err := stream.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(stream, buf); err != nil || !bytes.Equal(buf, []byte("ping")) {
		t.Fatalf("echo: %q %v", buf, err)
	}
	if len(conn.StreamOpens()) != 1 {
		t.Fatalf("stream opens: %v", conn.StreamOpens())
	}
}

// TestTunnelDataPlaneServesManyTunnels guards against a bounded hand-off
// that stopped serving tunnels nobody waited for.
//
//reqtrace:ignore
func TestTunnelDataPlaneServesManyTunnels(t *testing.T) {
	dp := fakes.StartTunnelDataPlane(t)
	var last *fakes.TunnelRay
	for i := 0; i < 20; i++ {
		last = fakes.StartTunnelRay(t, dp.Dial, nil)
	}
	if err := last.Send(&tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_Ping{Ping: &tunnelv1.Ping{Nonce: 9}}}); err != nil {
		t.Fatal(err)
	}
	last.WaitFor(5*time.Second, func(m *tunnelv1.ControlMessage) bool { return m.GetPong().GetNonce() == 9 })
}
