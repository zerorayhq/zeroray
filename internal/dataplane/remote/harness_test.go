package remote

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	"github.com/zerorayhq/zeroray/internal/dataplane/remote/guac"
)

const (
	testOrigin  = "https://portal.example.test"
	testToken   = "TEST-ONLY-session-token-value"
	testAppID   = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a73"
	testGroupID = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a74"
	testConnID  = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a75"
	testUserID  = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a76"
	testSessID  = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a77"
)

// syncBuffer is a goroutine-safe log sink.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// fakeRecordingStore is the control plane side of IF-10: it seals a key to
// the data plane, decrypts and checks every chunk, and acknowledges it
// unless told to stall.
type fakeRecordingStore struct {
	mu       sync.Mutex
	id       uuid.UUID
	key      []byte
	chunks   map[uint64][]byte
	closed   *edgev1.CloseRecordingRequest
	stallAt  int // acknowledge chunks with sequence < stallAt; -1 means never stall
	ackWait  time.Duration
	openErr  error
	failures []string
}

func (s *fakeRecordingStore) file() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var b strings.Builder
	for i := uint64(0); ; i++ {
		c, ok := s.chunks[i]
		if !ok {
			break
		}
		b.Write(c)
	}
	return b.String()
}

func (s *fakeRecordingStore) install(t *testing.T, edge *fakes.Edge) {
	edge.Handle(edgev1.RecordingService_OpenRecording_FullMethodName, fakes.Unary(func(_ context.Context, req *edgev1.OpenRecordingRequest) (*edgev1.OpenRecordingResponse, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.openErr != nil {
			return nil, s.openErr
		}
		pub, err := ecdh.X25519().NewPublicKey(req.GetRecipientPublicKey())
		if err != nil {
			return nil, err
		}
		hpub, err := hpke.NewDHKEMPublicKey(pub)
		if err != nil {
			return nil, err
		}
		s.id = uuid.Must(uuid.NewV7())
		s.key = make([]byte, 32)
		_, _ = rand.Read(s.key)
		enc, snd, err := hpke.NewSender(hpub, hpke.HKDFSHA256(), hpke.AES256GCM(), append([]byte(recordingKeyInfo), s.id[:]...))
		if err != nil {
			return nil, err
		}
		sealed, err := snd.Seal(nil, s.key)
		if err != nil {
			return nil, err
		}
		s.chunks = map[uint64][]byte{}
		res := &edgev1.OpenRecordingResponse{RecordingId: s.id.String(), EncapsulatedKey: enc, SealedKey: sealed, Mode: edgev1.RecordingMode_RECORDING_MODE_REQUIRED}
		if s.ackWait > 0 {
			res.AckTimeout = durationpb.New(s.ackWait)
		}
		return res, nil
	}))
	edge.Handle(edgev1.RecordingService_WriteChunks_FullMethodName, fakes.BidiStream(func(ctx context.Context, recv func() (*edgev1.WriteChunksRequest, error), send func(*edgev1.WriteChunksResponse) error) error {
		for {
			req, err := recv()
			if err != nil {
				if errors.Is(err, io.EOF) {
					return nil
				}
				return err
			}
			s.mu.Lock()
			block, _ := aes.NewCipher(s.key)
			gcm, _ := cipher.NewGCM(block)
			pt, err := gcm.Open(nil, chunkNonce(req.GetSequence()), req.GetCiphertext(), chunkAAD(s.id, req.GetSequence()))
			if err != nil {
				s.failures = append(s.failures, "chunk does not decrypt")
			} else if sum := sha256.Sum256(pt); !bytes.Equal(sum[:], req.GetPlaintextSha256()) {
				s.failures = append(s.failures, "plaintext hash mismatch")
			} else {
				s.chunks[req.GetSequence()] = pt
			}
			stall := s.stallAt >= 0 && int(req.GetSequence()) >= s.stallAt
			s.mu.Unlock()
			if stall {
				continue
			}
			if err := send(&edgev1.WriteChunksResponse{Sequence: req.GetSequence(), StoredAt: timestamppb.Now()}); err != nil {
				return err
			}
		}
	}))
	edge.Handle(edgev1.RecordingService_CloseRecording_FullMethodName, fakes.Unary(func(_ context.Context, req *edgev1.CloseRecordingRequest) (*edgev1.CloseRecordingResponse, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.closed = req
		return &edgev1.CloseRecordingResponse{ChunkCount: req.GetFinalChunkCount()}, nil
	}))
}

func (s *fakeRecordingStore) stats() (failures []string, chunks int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.failures...), len(s.chunks)
}

func (s *fakeRecordingStore) closeReq() *edgev1.CloseRecordingRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

// fakeRay stands in for the ray and guacd behind an accepted
// stream: it reads the initial size (ADR-0029), then answers like a running
// session and collects what the data plane forwards.
type fakeRay struct {
	mu       sync.Mutex
	opens    []*tunnelv1.StreamOpen
	size     guac.Instruction
	received []guac.Instruction
	rejects  []tunnelv1.StreamRejectCode // answered in order before accepting
	conn     net.Conn
	gotSize  chan struct{}
}

func newFakeRay() *fakeRay { return &fakeRay{gotSize: make(chan struct{})} }

func (f *fakeRay) open(_ context.Context, group string, open *tunnelv1.StreamOpen) (net.Conn, *tunnelv1.StreamOpenResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.opens = append(f.opens, proto.Clone(open).(*tunnelv1.StreamOpen))
	if group != testGroupID {
		return nil, nil, errors.New("wrong group")
	}
	if len(f.rejects) > 0 {
		code := f.rejects[0]
		f.rejects = f.rejects[1:]
		return nil, &tunnelv1.StreamOpenResult{Result: &tunnelv1.StreamOpenResult_Reject{Reject: &tunnelv1.StreamReject{Code: code}}}, nil
	}
	dp, conn := net.Pipe()
	f.conn = conn
	go f.serve(conn)
	return dp, &tunnelv1.StreamOpenResult{Result: &tunnelv1.StreamOpenResult_Accept{Accept: &tunnelv1.StreamAccept{RayId: testConnID}}}, nil
}

func (f *fakeRay) serve(conn net.Conn) {
	r := guac.NewReader(conn, 0)
	size, err := r.Read()
	if err != nil {
		return
	}
	f.mu.Lock()
	f.size = size
	f.mu.Unlock()
	close(f.gotSize)
	for {
		in, err := r.Read()
		if err != nil {
			return
		}
		f.mu.Lock()
		f.received = append(f.received, in)
		f.mu.Unlock()
	}
}

func (f *fakeRay) send(t *testing.T, ins ...guac.Instruction) {
	t.Helper()
	<-f.gotSize
	f.mu.Lock()
	c := f.conn
	f.mu.Unlock()
	if err := guac.NewWriter(c).Write(ins...); err != nil {
		t.Fatalf("ray write: %v", err)
	}
}

// close ends the accepted stream the way guacd does when the target
// session ends.
func (f *fakeRay) close(t *testing.T) {
	t.Helper()
	<-f.gotSize
	f.mu.Lock()
	c := f.conn
	f.mu.Unlock()
	_ = c.Close()
}

func (f *fakeRay) openCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.opens)
}

func (f *fakeRay) receivedOpcodes() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, in := range f.received {
		out = append(out, in.Opcode)
	}
	return out
}

func (f *fakeRay) waitReceived(t *testing.T, op string) guac.Instruction {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		f.mu.Lock()
		for _, in := range f.received {
			if in.Opcode == op {
				f.mu.Unlock()
				return in
			}
		}
		f.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("ray never received %q; got %v", op, f.receivedOpcodes())
	return guac.Instruction{}
}

type harness struct {
	t         *testing.T
	edge      *fakes.Edge
	h         *Handler
	srv       *httptest.Server
	conn      *fakeRay
	store     *fakeRecordingStore
	app       *edgev1.Application
	flags     *commonv1.GrantFlags
	mode      tunnelv1.RemoteCredentialsMode
	logs      *syncBuffer
	auditMu   sync.Mutex
	audit     []map[string]any
	authN     atomic.Int32
	denyRenew atomic.Bool
	// rateLimit makes Authorize answer ResourceExhausted, as the PEP's
	// per-user decision limiter does (section 8.3).
	rateLimit atomic.Bool
	renewSoon atomic.Bool
}

func newHarness(t *testing.T, mode edgev1.RecordingMode) *harness {
	t.Helper()
	hs := &harness{
		t:     t,
		edge:  fakes.StartEdgeAPI(t),
		conn:  newFakeRay(),
		store: &fakeRecordingStore{stallAt: -1},
		app: &edgev1.Application{
			ApplicationId: testAppID, Name: "Jump host", Protocol: commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_SSH,
			RayGroupId: testGroupID, Enabled: true, RecordingMode: mode,
		},
		flags: &commonv1.GrantFlags{},
		mode:  tunnelv1.RemoteCredentialsMode_REMOTE_CREDENTIALS_MODE_STORED,
		logs:  &syncBuffer{},
	}
	hs.store.install(t, hs.edge)
	hs.edge.Handle(edgev1.AuthService_GetSession_FullMethodName, fakes.Unary(func(_ context.Context, req *edgev1.GetSessionRequest) (*edgev1.GetSessionResponse, error) {
		return &edgev1.GetSessionResponse{Session: &edgev1.Session{SessionId: testSessID, User: &edgev1.User{UserId: testUserID}}}, nil
	}))
	hs.edge.Handle(edgev1.AccessService_Authorize_FullMethodName, fakes.Unary(func(_ context.Context, req *edgev1.AuthorizeRequest) (*edgev1.AuthorizeResponse, error) {
		hs.authN.Add(1)
		if hs.rateLimit.Load() {
			return nil, status.Error(codes.ResourceExhausted, "too many authorization requests for this user")
		}
		return hs.allow(req.GetApplicationId()), nil
	}))
	hs.edge.Handle(edgev1.AccessService_RenewGrant_FullMethodName, fakes.Unary(func(_ context.Context, req *edgev1.RenewGrantRequest) (*edgev1.RenewGrantResponse, error) {
		if hs.denyRenew.Load() {
			return &edgev1.RenewGrantResponse{Decision: &edgev1.Decision{Outcome: &edgev1.Decision_Denial{Denial: &edgev1.Denial{Reason: edgev1.DenyReason_DENY_REASON_POLICY_DENIED}}}}, nil
		}
		a := hs.allow(req.GetApplicationId())
		return &edgev1.RenewGrantResponse{Decision: a.GetDecision(), RemoteParameters: a.GetRemoteParameters()}, nil
	}))
	hs.h = NewHandler(Deps{
		PortalOrigin: func() string { return testOrigin },
		SessionToken: func(r *http.Request) string {
			c, err := r.Cookie("__Host-zeroray_session")
			if err != nil {
				return ""
			}
			return c.Value
		},
		RequestContext: func(r *http.Request) *edgev1.RequestContext {
			return &edgev1.RequestContext{ClientIp: "192.0.2.10", UserAgent: r.UserAgent(), RequestId: "req-1"}
		},
		Application: func(id string) (*edgev1.Application, bool) {
			if id == hs.app.GetApplicationId() {
				return hs.app, true
			}
			return nil, false
		},
		Auth:       edgev1.NewAuthServiceClient(hs.edge.Conn()),
		Access:     edgev1.NewAccessServiceClient(hs.edge.Conn()),
		Recording:  edgev1.NewRecordingServiceClient(hs.edge.Conn()),
		OpenStream: hs.conn.open,
		Audit: func(r *commonv1.AuditRecord) {
			var ev map[string]any
			_ = json.Unmarshal(r.GetEventJson(), &ev)
			hs.auditMu.Lock()
			hs.audit = append(hs.audit, ev)
			hs.auditMu.Unlock()
		},
		Metrics: NewMetrics(nil),
		Logger:  slog.New(slog.NewTextHandler(hs.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	hs.srv = httptest.NewServer(hs.h)
	t.Cleanup(hs.srv.Close)
	return hs
}

func (hs *harness) allow(app string) *edgev1.AuthorizeResponse {
	rp := &tunnelv1.RemoteConnectionParameters{
		ApplicationId: app, GrantJti: uuid.Must(uuid.NewV7()).String(), Protocol: hs.app.GetProtocol(),
		Flags: hs.flags, CredentialsMode: hs.mode,
		SealedCredentials: &tunnelv1.SealedCredentials{Ciphertext: []byte("opaque-sealed-bytes")},
	}
	payload, _ := proto.Marshal(rp)
	now := time.Now()
	renewAt := now.Add(4 * time.Minute)
	if hs.renewSoon.Load() {
		renewAt = now
	}
	return &edgev1.AuthorizeResponse{
		Decision: &edgev1.Decision{Outcome: &edgev1.Decision_Grant{Grant: &edgev1.AccessGrant{
			Token: "v4.public.TEST-ONLY-grant", Jti: rp.GetGrantJti(), ApplicationId: app, RayGroupId: testGroupID,
			IssuedAt: timestamppb.New(now), ExpiresAt: timestamppb.New(now.Add(5 * time.Minute)),
			RenewAfter: timestamppb.New(renewAt), Flags: hs.flags,
		}}},
		RemoteParameters: &commonv1.SignedMessage{PayloadType: "zeroray.tunnel.v1.RemoteConnectionParameters", Payload: payload, KeyId: "TEST-ONLY-key-id-00001", Signature: make([]byte, 64)},
	}
}

// browser is a test WebSocket client.
type browser struct {
	t  *testing.T
	ws *websocket.Conn
	ch chan guac.Instruction
	cl chan websocket.CloseError
}

func (hs *harness) dial(query string, hdr http.Header) (*browser, int, error) {
	if hdr == nil {
		hdr = http.Header{}
		hdr.Set("Origin", testOrigin)
		hdr.Set("Cookie", "__Host-zeroray_session="+testToken)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, res, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(hs.srv.URL, "http")+"/remote/v1/connect"+query, &websocket.DialOptions{
		Subprotocols: []string{Subprotocol}, HTTPHeader: hdr,
	})
	code := 0
	if res != nil {
		code = res.StatusCode
		if res.Body != nil {
			_ = res.Body.Close()
		}
	}
	if err != nil {
		return nil, code, err
	}
	b := &browser{t: hs.t, ws: ws, ch: make(chan guac.Instruction, 1024), cl: make(chan websocket.CloseError, 1)}
	ws.SetReadLimit(maxServerMessage)
	go b.readLoop()
	hs.t.Cleanup(func() { _ = ws.CloseNow() })
	return b, code, nil
}

func (b *browser) readLoop() {
	for {
		_, msg, err := b.ws.Read(context.Background())
		if err != nil {
			var ce websocket.CloseError
			if errors.As(err, &ce) {
				b.cl <- ce
			} else {
				b.cl <- websocket.CloseError{Code: -1, Reason: err.Error()}
			}
			close(b.ch)
			return
		}
		ins, err := guac.ParseMessage(msg, 0)
		if err != nil {
			b.t.Errorf("server sent unparsable message %q", msg)
			continue
		}
		for _, in := range ins {
			b.ch <- in
		}
	}
}

func (b *browser) send(ins ...guac.Instruction) {
	b.t.Helper()
	var buf []byte
	for _, in := range ins {
		buf = append(buf, in.Raw...)
	}
	if err := b.ws.Write(context.Background(), websocket.MessageText, buf); err != nil {
		b.t.Fatalf("browser write: %v", err)
	}
}

// expect waits for an instruction with the opcode (and first argument when
// arg0 is not empty), skipping others.
func (b *browser) expect(op string, args ...string) guac.Instruction {
	b.t.Helper()
	timeout := time.After(15 * time.Second)
	for {
		select {
		case in, ok := <-b.ch:
			if !ok {
				b.t.Fatalf("channel closed while waiting for %s %v: %+v", op, args, <-b.cl)
			}
			if in.Opcode != op {
				continue
			}
			match := true
			for i, a := range args {
				if in.Arg(i) != a {
					match = false
				}
			}
			if match {
				return in
			}
		case <-timeout:
			b.t.Fatalf("timeout waiting for %s %v", op, args)
		}
	}
}

// closed waits for the close and returns its code.
func (b *browser) closed(within time.Duration) websocket.CloseError {
	b.t.Helper()
	timeout := time.After(within)
	for {
		select {
		case <-b.ch:
		case ce := <-b.cl:
			return ce
		case <-timeout:
			b.t.Fatalf("channel not closed within %s", within)
		}
	}
}

// connect runs the lifecycle up to `connected`.
func (hs *harness) connect() *browser {
	hs.t.Helper()
	b, _, err := hs.dial("?application="+testAppID, nil)
	if err != nil {
		hs.t.Fatal(err)
	}
	b.expect("")
	b.send(guac.New("size", "1280", "720", "96"))
	b.expect("zeroray-status", "authorizing")
	if m := modeName(hs.app.GetRecordingMode()); m != "" {
		b.expect("zeroray-recording", m, "notice")
		b.send(guac.New("zeroray-recording-ack", m))
	}
	b.expect("zeroray-status", "connected")
	return b
}

func (hs *harness) events(action string) []map[string]any {
	hs.auditMu.Lock()
	defer hs.auditMu.Unlock()
	var out []map[string]any
	for _, e := range hs.audit {
		if e["action"] == action {
			out = append(out, e)
		}
	}
	return out
}

var errUnavailable = status.Error(codes.Unavailable, "recording store down")

func durationpbSeconds(n int64) *durationpb.Duration {
	return durationpb.New(time.Duration(n) * time.Second)
}
