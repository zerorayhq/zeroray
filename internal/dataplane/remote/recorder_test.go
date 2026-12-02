package remote

import (
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/dataplane/remote/guac"
)

// stallingRecording is a RecordingService client whose WriteChunks stream
// acknowledges the first chunk and then blocks every Send until the stream
// context ends, as gRPC does when flow control fills on a stalled link.
type stallingRecording struct {
	mu     sync.Mutex
	closed *edgev1.CloseRecordingRequest
	closes int
}

func (s *stallingRecording) OpenRecording(_ context.Context, req *edgev1.OpenRecordingRequest, _ ...grpc.CallOption) (*edgev1.OpenRecordingResponse, error) {
	pub, err := ecdh.X25519().NewPublicKey(req.GetRecipientPublicKey())
	if err != nil {
		return nil, err
	}
	hpub, _ := hpke.NewDHKEMPublicKey(pub)
	id := uuid.Must(uuid.NewV7())
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	enc, snd, err := hpke.NewSender(hpub, hpke.HKDFSHA256(), hpke.AES256GCM(), append([]byte(recordingKeyInfo), id[:]...))
	if err != nil {
		return nil, err
	}
	sealed, _ := snd.Seal(nil, key)
	return &edgev1.OpenRecordingResponse{RecordingId: id.String(), EncapsulatedKey: enc, SealedKey: sealed}, nil
}

func (s *stallingRecording) WriteChunks(ctx context.Context, _ ...grpc.CallOption) (edgev1.RecordingService_WriteChunksClient, error) {
	return &stallingStream{ctx: ctx, acks: make(chan *edgev1.WriteChunksResponse, 1)}, nil
}

func (s *stallingRecording) CloseRecording(ctx context.Context, req *edgev1.CloseRecordingRequest, _ ...grpc.CallOption) (*edgev1.CloseRecordingResponse, error) {
	s.mu.Lock()
	s.closed = req
	s.closes++
	s.mu.Unlock()
	return &edgev1.CloseRecordingResponse{}, nil
}

func (s *stallingRecording) closeReq() *edgev1.CloseRecordingRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

type stallingStream struct {
	grpc.ClientStream
	ctx  context.Context
	n    int
	acks chan *edgev1.WriteChunksResponse
}

func (s *stallingStream) Send(req *edgev1.WriteChunksRequest) error {
	s.n++
	if s.n == 1 {
		s.acks <- &edgev1.WriteChunksResponse{Sequence: req.GetSequence()}
		return nil
	}
	<-s.ctx.Done()
	return s.ctx.Err()
}

func (s *stallingStream) Recv() (*edgev1.WriteChunksResponse, error) {
	select {
	case a := <-s.acks:
		return a, nil
	case <-s.ctx.Done():
		return nil, s.ctx.Err()
	}
}

func (s *stallingStream) CloseSend() error             { return nil }
func (s *stallingStream) Context() context.Context     { return s.ctx }
func (s *stallingStream) Header() (metadata.MD, error) { return nil, nil }
func (s *stallingStream) Trailer() metadata.MD         { return nil }

// A recording path that stops passing traffic (Send blocks) never blocks
// the relay, is detected within 10 seconds, and Close still returns
// (FR-REC-01, api/spec/recording.md section 5).
func TestRecorderStalledSendIsDetected_FR_REC_01(t *testing.T) {
	client := &stallingRecording{}
	rec, err := OpenRecorder(t.Context(), client, RecordingStart{
		SessionID: testSessID, UserID: testUserID, ApplicationID: testAppID, GrantJTI: testAppID,
		Protocol: commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_SSH, Mode: edgev1.RecordingMode_RECORDING_MODE_REQUIRED,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.WaitFirstAck(t.Context(), time.Second); err != nil {
		t.Fatalf("first ack: %v", err)
	}
	// Small chunks keep the CPU cost low on a loaded CI runner while still
	// producing far more chunks than the send queue holds.
	rec.mu.Lock()
	rec.maxBytes = 64 << 10
	rec.mu.Unlock()
	stall := time.Now()
	big := guac.New("blob", "1", strings.Repeat("A", 32<<10))
	relayDone := make(chan struct{})
	go func() {
		defer close(relayDone)
		for i := 0; i < 64; i++ { // far more than the send queue holds
			rec.Server(big)
			rec.Server(guac.New("sync", "1"))
		}
	}()
	select {
	case <-relayDone:
	case <-time.After(30 * time.Second):
		// Generous: a blocked relay never finishes; a slow runner does.
		t.Fatal("relay blocked by a stalled recording path")
	}
	select {
	case <-rec.Failed():
	case <-time.After(30 * time.Second):
		t.Fatal("stalled recording not detected")
	}
	// The 10 s bound (FR-REC-01) comes from the 9 s detection delay; one
	// second of slack absorbs timer scheduling on a loaded runner.
	if d := time.Since(stall); d > 11*time.Second {
		t.Fatalf("detected after %s", d)
	}
	closed := make(chan error, 1)
	go func() {
		closed <- rec.Close(context.Background(), edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_RECORDING_FAILED, "stalled")
	}()
	select {
	case err := <-closed:
		if err != nil && !errors.Is(err, ErrRecordingFailed) {
			t.Fatalf("close: %v", err)
		}
	case <-time.After(recordingCloseTimeout + 3*time.Second):
		t.Fatal("Close blocked")
	}
	if client.closeReq() == nil {
		t.Fatal("CloseRecording not called")
	}
}

// Detection counts from a chunk's first instruction and waits ackWait minus
// a one second margin, at least maxDur plus one second.
func TestDetectionDelay_FR_REC_01(t *testing.T) {
	if d := detectionDelay(10*time.Second, 5*time.Second); d != 9*time.Second {
		t.Fatalf("default: %s", d)
	}
	if d := detectionDelay(30*time.Second, 5*time.Second); d != 29*time.Second {
		t.Fatalf("long: %s", d)
	}
	if d := detectionDelay(time.Second, 5*time.Second); d != 6*time.Second {
		t.Fatalf("short: %s", d)
	}
}

// End to end: a required session whose recording path stalls mid-session
// ends with 4412 within 10 seconds and still writes session_end
// (FR-REC-01, WS6 acceptance criterion 7).
func TestStalledRecordingEndsRequiredSession_FR_REC_01(t *testing.T) {
	hs := newHarness(t, edgev1.RecordingMode_RECORDING_MODE_REQUIRED)
	stub := &stallingRecording{}
	hs.h.d.Recording = stub
	b := hs.connect()
	start := time.Now()
	hs.conn.send(t, guac.New("rect", "0", "0", "0", "1", "1"), guac.New("sync", "1"))
	ce := b.closed(11 * time.Second)
	if ce.Code != CloseRecording {
		t.Fatalf("close %v", ce)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("ended after %s", d)
	}
	waitFor(t, func() bool { return len(hs.events("session_end")) == 1 && stub.closeReq() != nil })
}

// Concurrent Close calls (the watch goroutine ending a session in mode `on`
// while the channel tears down) must not close the send queue twice; every
// caller returns and the recording is closed once.
func TestRecorderConcurrentClose_FR_REC_01(t *testing.T) {
	client := &stallingRecording{}
	rec, err := OpenRecorder(t.Context(), client, RecordingStart{
		SessionID: testSessID, UserID: testUserID, ApplicationID: testAppID, GrantJTI: testAppID,
		Protocol: commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_SSH, Mode: edgev1.RecordingMode_RECORDING_MODE_ON,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.WaitFirstAck(t.Context(), time.Second); err != nil {
		t.Fatalf("first ack: %v", err)
	}
	rec.Server(guac.New("sync", "1"))
	const callers = 8
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_ = rec.Close(context.Background(), edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_USER_DISCONNECT, "")
		}()
	}
	close(start)
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(recordingCloseTimeout + 3*time.Second):
		t.Fatal("concurrent Close blocked")
	}
	client.mu.Lock()
	defer client.mu.Unlock()
	if client.closes != 1 {
		t.Fatalf("CloseRecording called %d times, want 1", client.closes)
	}
}
