package remote

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/dataplane/remote/guac"
)

// Recording format constants (api/spec/recording.md).
const (
	recordingFormat       = "1"
	maxChunkBytes         = 4 << 20
	maxChunkDuration      = 5 * time.Second
	defaultAckTimeout     = 10 * time.Second
	recordingKeyInfo      = "zeroray/recording-key/v1"
	recordingAADTag       = "zeroray/recording/v1"
	recordingTimeLayout   = "2006-01-02T15:04:05.000Z"
	recordingCloseTimeout = 5 * time.Second
)

// ErrRecordingFailed is reported when chunk acknowledgements stop or the
// recording stream breaks (FR-REC-01).
var ErrRecordingFailed = errors.New("remote: recording failed")

// RecordingStart is what the channel knows when it opens a recording.
type RecordingStart struct {
	SessionToken  string // secret, never logged
	SessionID     string
	UserID        string
	ApplicationID string
	GrantJTI      string
	Protocol      commonv1.ApplicationProtocol
	Mode          edgev1.RecordingMode
	RequestID     string
	// Metrics counts acknowledged and failed chunks; may be nil.
	Metrics *Metrics
}

// Recorder writes one IF-10 recording: it builds the recording file from the
// relayed instructions, splits it into chunks, encrypts each chunk once with
// the per-recording key and sends it over RecordingService.WriteChunks. It
// keeps nothing on disk (section 5.12).
type Recorder struct {
	client    edgev1.RecordingServiceClient
	id        string
	idRaw     [16]byte
	aead      cipher.AEAD
	maxBytes  int
	maxDur    time.Duration
	ackWait   time.Duration
	metrics   *Metrics
	now       func() time.Time
	start     time.Time // monotonic origin of offsets
	startedAt time.Time

	mu         sync.Mutex
	chunk      []byte
	chunkStart time.Time
	chunkFirst time.Time
	seq        uint64
	pending    map[uint64]time.Time // first-instruction time of chunks not yet acknowledged
	closed     bool
	// ending is set by the first Close once the end marker is queued; later
	// Close calls wait on closeDone instead of closing the queue again.
	ending    bool
	closeDone chan struct{}
	closeErr  error
	stream    edgev1.RecordingService_WriteChunksClient
	cancel    context.CancelFunc
	// queue decouples Send from r.mu: a stalled edge link blocks only the
	// sender goroutine, never the relay or the failure detection.
	queue      chan *edgev1.WriteChunksRequest
	senderDone chan struct{}
	// detectAfter is how long a queued chunk may stay unacknowledged.
	detectAfter time.Duration

	firstAck chan struct{}
	failed   chan struct{}
	failOnce sync.Once
	recvDone chan struct{}
}

// OpenRecorder calls OpenRecording, unseals the recording key, opens the
// WriteChunks stream and writes the header (api/spec/recording.md sections
// 2.1 and 4). now may be nil.
func OpenRecorder(ctx context.Context, client edgev1.RecordingServiceClient, st RecordingStart, now func() time.Time) (*Recorder, error) {
	if now == nil {
		now = time.Now
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	startedAt := now()
	res, err := client.OpenRecording(ctx, &edgev1.OpenRecordingRequest{
		SessionToken:       st.SessionToken,
		ApplicationId:      st.ApplicationID,
		GrantJti:           st.GrantJTI,
		Protocol:           st.Protocol,
		RecipientPublicKey: priv.PublicKey().Bytes(),
		StartedAt:          timestamppb.New(startedAt),
		RequestId:          st.RequestID,
	})
	if err != nil {
		return nil, fmt.Errorf("remote: open recording: %w", err)
	}
	id, err := uuid.Parse(res.GetRecordingId())
	if err != nil {
		return nil, fmt.Errorf("remote: open recording: bad recording ID: %w", err)
	}
	hpriv, err := hpke.NewDHKEMPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	r, err := hpke.NewRecipient(res.GetEncapsulatedKey(), hpriv, hpke.HKDFSHA256(), hpke.AES256GCM(), append([]byte(recordingKeyInfo), id[:]...))
	if err != nil {
		return nil, fmt.Errorf("remote: open recording: unseal: %w", err)
	}
	key, err := r.Open(nil, res.GetSealedKey())
	if err != nil || len(key) != 32 {
		return nil, errors.New("remote: open recording: recording key does not unseal")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	rec := &Recorder{
		client: client, id: id.String(), idRaw: id, aead: aead,
		maxBytes: maxChunkBytes, maxDur: maxChunkDuration, ackWait: defaultAckTimeout,
		now: now, start: startedAt, metrics: st.Metrics, startedAt: startedAt.UTC(),
		pending: map[uint64]time.Time{}, firstAck: make(chan struct{}),
		failed: make(chan struct{}), recvDone: make(chan struct{}),
		queue: make(chan *edgev1.WriteChunksRequest, sendQueueLen), senderDone: make(chan struct{}), closeDone: make(chan struct{}),
	}
	if n := int(res.GetMaxChunkBytes()); n > 0 && n < rec.maxBytes {
		rec.maxBytes = n
	}
	if d := res.GetMaxChunkDuration().AsDuration(); d > 0 && d < rec.maxDur {
		rec.maxDur = d
	}
	if d := res.GetAckTimeout().AsDuration(); d > 0 {
		rec.ackWait = d
	}
	rec.detectAfter = detectionDelay(rec.ackWait, rec.maxDur)
	// The stream outlives the channel context on purpose: the final chunks
	// are sent after the channel ended. fail() and Close cancel it, which
	// also unblocks a Send stuck on a stalled link.
	sctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	stream, err := client.WriteChunks(sctx)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("remote: write chunks: %w", err)
	}
	rec.stream, rec.cancel = stream, cancel
	go rec.sendLoop()
	go rec.recvLoop()
	go rec.tickLoop()
	mode := "on"
	if st.Mode == edgev1.RecordingMode_RECORDING_MODE_REQUIRED {
		mode = "required"
	}
	rec.mu.Lock()
	err = rec.appendLocked(guac.New("zeroray-recording-header", recordingFormat, rec.id, st.SessionID,
		st.ApplicationID, st.UserID, protocolName(st.Protocol), mode, rec.startedAt.Format(recordingTimeLayout)).Raw)
	rec.mu.Unlock()
	if err != nil {
		rec.fail()
		return nil, err
	}
	return rec, nil
}

// ID returns the recording ID.
func (r *Recorder) ID() string { return r.id }

// Failed is closed when the recording failed: an acknowledgement is overdue,
// the stream broke or a chunk could not be sent.
func (r *Recorder) Failed() <-chan struct{} { return r.failed }

// WaitFirstAck flushes the header chunk and waits for the acknowledgement of
// sequence 0, as mode required demands before the session starts
// (api/spec/recording.md section 5).
func (r *Recorder) WaitFirstAck(ctx context.Context, timeout time.Duration) error {
	r.mu.Lock()
	err := r.flushLocked()
	r.mu.Unlock()
	if err != nil {
		return err
	}
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case <-r.firstAck:
		return nil
	case <-r.failed:
		return ErrRecordingFailed
	case <-t.C:
		return ErrRecordingFailed
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (r *Recorder) offset() int64 { return r.now().Sub(r.start).Milliseconds() }

// Server records a server instruction forwarded to the browser. A server
// `sync` closes the frame group with the recording's own offset
// (api/spec/recording.md section 2.1).
func (r *Recorder) Server(in guac.Instruction) {
	r.mu.Lock()
	defer r.mu.Unlock()
	raw := in.Raw
	isSync := in.Opcode == "sync"
	if isSync {
		raw = guac.New("sync", strconv.FormatInt(r.offset(), 10)).Raw
	}
	if err := r.appendLocked(raw); err != nil {
		r.fail()
	}
}

// Browser records a browser input instruction (`key`, three-argument
// `mouse`).
func (r *Recorder) Browser(in guac.Instruction) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.appendLocked(in.Raw); err != nil {
		r.fail()
	}
}

// appendLocked appends one instruction, closing the current chunk first
// when the size or duration rule of section 3 says so.
func (r *Recorder) appendLocked(raw []byte) error {
	if r.closed || r.ending {
		return nil
	}
	if len(raw) > r.maxBytes {
		return ErrRecordingFailed
	}
	now := r.now()
	if len(r.chunk) > 0 && (len(r.chunk)+len(raw) > r.maxBytes || now.Sub(r.chunkStart) >= r.maxDur) {
		if err := r.flushLocked(); err != nil {
			return err
		}
	}
	if len(r.chunk) == 0 {
		r.chunkStart = now
		r.chunkFirst = now
	}
	r.chunk = append(r.chunk, raw...)
	return nil
}

// flushLocked encrypts and sends the current chunk (section 4).
func (r *Recorder) flushLocked() error {
	if r.closed || len(r.chunk) == 0 {
		return nil
	}
	seq := r.seq
	ct := r.aead.Seal(nil, chunkNonce(seq), r.chunk, chunkAAD(r.idRaw, seq))
	sum := sha256.Sum256(r.chunk)
	req := &edgev1.WriteChunksRequest{
		RecordingId:     r.id,
		Sequence:        seq,
		Ciphertext:      ct,
		PlaintextSha256: sum[:],
		FirstFrameAt:    timestamppb.New(r.chunkFirst),
		LastFrameAt:     timestamppb.New(r.now()),
	}
	r.chunk = nil
	r.seq++
	r.pending[seq] = r.chunkFirst
	select {
	case r.queue <- req:
		return nil
	default:
		// The link cannot keep up; a recording with a gap is a failed one.
		r.fail()
		return ErrRecordingFailed
	}
}

// sendQueueLen bounds the chunks waiting for Send (at most 4 MiB each).
const sendQueueLen = 8

// detectionDelay is how long the oldest unacknowledged chunk may be, counted
// from its first instruction. Counting from the first instruction rather than
// from the send keeps the detection of a stalled path within ackWait of the
// stall (api/spec/recording.md section 5: 10 seconds), although a chunk is
// queued up to maxDur after it began. One second is kept as margin for the
// ticker; the delay never drops below maxDur plus one second, so healthy
// chunks closed by the timer are not flagged.
func detectionDelay(ackWait, maxDur time.Duration) time.Duration {
	d := ackWait - time.Second
	if min := maxDur + time.Second; d < min {
		d = min
	}
	return d
}

// sendLoop is the only caller of stream.Send and CloseSend.
func (r *Recorder) sendLoop() {
	defer close(r.senderDone)
	for req := range r.queue {
		if err := r.stream.Send(req); err != nil {
			r.fail()
			// Drain so Close does not wait on a dead stream.
			for range r.queue {
			}
			return
		}
	}
	_ = r.stream.CloseSend()
}

func chunkNonce(seq uint64) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint64(n[4:], seq)
	return n
}

func chunkAAD(id [16]byte, seq uint64) []byte {
	aad := make([]byte, 0, len(recordingAADTag)+16+8)
	aad = append(aad, recordingAADTag...)
	aad = append(aad, id[:]...)
	return binary.BigEndian.AppendUint64(aad, seq)
}

func (r *Recorder) recvLoop() {
	defer close(r.recvDone)
	for {
		ack, err := r.stream.Recv()
		if err != nil {
			r.mu.Lock()
			closed := r.closed
			r.mu.Unlock()
			if !closed {
				r.fail()
			}
			return
		}
		r.mu.Lock()
		_, known := r.pending[ack.GetSequence()]
		delete(r.pending, ack.GetSequence())
		r.mu.Unlock()
		if known && r.metrics != nil {
			r.metrics.Chunks.WithLabelValues("success").Inc()
		}
		if ack.GetSequence() == 0 {
			select {
			case <-r.firstAck:
			default:
				close(r.firstAck)
			}
		}
	}
}

// tickLoop closes idle chunks by timer and detects overdue
// acknowledgements.
func (r *Recorder) tickLoop() {
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-r.failed:
			return
		case <-r.recvDone:
			return
		case <-t.C:
		}
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			return
		}
		now := r.now()
		var err error
		if len(r.chunk) > 0 && now.Sub(r.chunkStart) >= r.maxDur {
			err = r.flushLocked()
		}
		overdue := false
		for _, sent := range r.pending {
			if now.Sub(sent) > r.detectAfter {
				overdue = true
			}
		}
		r.mu.Unlock()
		if err != nil || overdue {
			r.fail()
			return
		}
	}
}

func (r *Recorder) fail() {
	r.failOnce.Do(func() {
		if r.metrics != nil {
			r.metrics.Chunks.WithLabelValues("failure").Inc()
		}
		close(r.failed)
		r.cancel()
	})
}

// Close writes the closing `sync` and the end instruction, sends the last
// chunk, waits briefly for the outstanding acknowledgements and calls
// CloseRecording (sections 2.1 and 3). reason is an IF-8 session end reason.
func (r *Recorder) Close(ctx context.Context, reason edgev1.RecordingCloseReason, detail string) error {
	r.mu.Lock()
	if r.ending {
		// Another Close is running (for example the watch goroutine and the
		// channel teardown); wait for it instead of closing the queue twice.
		r.mu.Unlock()
		select {
		case <-r.closeDone:
			return r.closeErr
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	off := r.offset()
	_ = r.appendLocked(guac.New("sync", strconv.FormatInt(off, 10)).Raw)
	endedAt := r.startedAt.Add(time.Duration(off) * time.Millisecond)
	if n := r.now().UTC(); n.After(endedAt) {
		endedAt = n
	}
	_ = r.appendLocked(guac.New("zeroray-recording-end", reasonName(reason), endedAt.Format(recordingTimeLayout)).Raw)
	sendErr := r.flushLocked()
	count := r.seq
	r.ending = true
	r.mu.Unlock()
	err := r.finish(ctx, reason, detail, count, endedAt, sendErr)
	r.closeErr = err
	close(r.closeDone)
	return err
}

// finish waits for outstanding acknowledgements, stops the sender and
// closes the recording; it runs once, from the first Close.
func (r *Recorder) finish(ctx context.Context, reason edgev1.RecordingCloseReason, detail string, count uint64, endedAt time.Time, sendErr error) error {

	deadline := time.Now().Add(recordingCloseTimeout)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		n := len(r.pending)
		r.mu.Unlock()
		if n == 0 {
			break
		}
		select {
		case <-r.failed:
			deadline = time.Now()
		case <-time.After(20 * time.Millisecond):
		}
	}
	r.mu.Lock()
	r.closed = true
	close(r.queue)
	r.mu.Unlock()
	// The sender ends after CloseSend; a Send stuck on a stalled link is
	// released by cancelling the stream.
	select {
	case <-r.senderDone:
	case <-time.After(time.Until(deadline) + 100*time.Millisecond):
	}
	r.cancel()
	<-r.senderDone
	cctx, ccancel := context.WithTimeout(ctx, recordingCloseTimeout)
	defer ccancel()
	_, err := r.client.CloseRecording(cctx, &edgev1.CloseRecordingRequest{
		RecordingId:     r.id,
		Reason:          reason,
		ReasonDetail:    detail,
		FinalChunkCount: count,
		EndedAt:         timestamppb.New(endedAt),
	})
	if err != nil {
		return fmt.Errorf("remote: close recording: %w", err)
	}
	return sendErr
}

func protocolName(p commonv1.ApplicationProtocol) string {
	switch p {
	case commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_RDP:
		return "rdp"
	case commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_VNC:
		return "vnc"
	case commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_SSH:
		return "ssh"
	case commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_TELNET:
		return "telnet"
	}
	return ""
}

func reasonName(r edgev1.RecordingCloseReason) string {
	switch r {
	case edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_USER_DISCONNECT:
		return "user_disconnect"
	case edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_TARGET_CLOSED:
		return "target_closed"
	case edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_REVOKED:
		return "revoked"
	case edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_IDLE_TIMEOUT:
		return "idle_timeout"
	case edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_LOGOUT:
		return "logout"
	case edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_POLICY_DENIED:
		return "policy_denied"
	case edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_RECORDING_FAILED:
		return "recording_failed"
	case edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_RAY_LOST:
		return "ray_lost"
	}
	return "error"
}
