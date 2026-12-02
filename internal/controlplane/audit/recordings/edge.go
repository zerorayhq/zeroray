package recordings

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
)

var protocols = map[commonv1.ApplicationProtocol]string{
	commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_RDP:    "rdp",
	commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_VNC:    "vnc",
	commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_SSH:    "ssh",
	commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_TELNET: "telnet",
}

var closeReasons = map[edgev1.RecordingCloseReason]string{
	edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_USER_DISCONNECT:  "user_disconnect",
	edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_TARGET_CLOSED:    "target_closed",
	edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_REVOKED:          "revoked",
	edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_IDLE_TIMEOUT:     "idle_timeout",
	edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_LOGOUT:           "logout",
	edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_POLICY_DENIED:    "policy_denied",
	edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_RECORDING_FAILED: "recording_failed",
	edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_RAY_LOST:         "ray_lost",
	edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_ERROR:            "error",
}

func unavailable(err error) error {
	return status.Error(codes.Unavailable, "recording store unavailable: "+err.Error())
}

// OpenRecording implements IF-10: it checks the session and the
// application's recording mode, creates the index row with the wrapped
// key, writes access.recording_start and returns the key sealed to the data
// plane's one-time key.
func (s *Service) OpenRecording(ctx context.Context, req *edgev1.OpenRecordingRequest) (*edgev1.OpenRecordingResponse, error) {
	proto, ok := protocols[req.GetProtocol()]
	if !ok {
		return nil, status.Error(codes.InvalidArgument, "protocol is not a remote protocol")
	}
	if _, err := uuid.Parse(req.GetApplicationId()); err != nil {
		return nil, status.Error(codes.InvalidArgument, "application_id is not a UUID")
	}
	if len(req.GetRecipientPublicKey()) != 32 {
		return nil, status.Error(codes.InvalidArgument, "recipient_public_key must be 32 bytes")
	}
	if req.GetSessionToken() == "" {
		return nil, status.Error(codes.Unauthenticated, "session token missing")
	}
	var jti *string
	if v := req.GetGrantJti(); v != "" {
		if _, err := uuid.Parse(v); err != nil {
			return nil, status.Error(codes.InvalidArgument, "grant_jti is not a UUID")
		}
		jti = &v
	}
	now := s.now()
	sess, err := s.d.Sessions.SessionByTokenHash(ctx, sha256.Sum256([]byte(req.GetSessionToken())))
	if errors.Is(err, contracts.ErrNotFound) {
		return nil, status.Error(codes.Unauthenticated, "unknown session")
	}
	if err != nil {
		return nil, unavailable(err)
	}
	if sess.EndedAt != nil || !sess.ExpiresAt.After(now) {
		return nil, status.Error(codes.PermissionDenied, "session ended")
	}
	app, err := s.d.Applications.GetApplication(ctx, req.GetApplicationId())
	if errors.Is(err, contracts.ErrNotFound) {
		return nil, status.Error(codes.NotFound, "unknown application")
	}
	if err != nil {
		return nil, unavailable(err)
	}
	if string(app.Protocol) != proto {
		return nil, status.Error(codes.InvalidArgument, "protocol differs from the application's protocol")
	}
	mode, retention := "", 0
	if app.Remote != nil && app.Remote.Recording != nil {
		if app.Remote.Recording.Mode != nil {
			mode = string(*app.Remote.Recording.Mode)
		}
		if app.Remote.Recording.RetentionDays != nil {
			retention = *app.Remote.Recording.RetentionDays
		}
	}
	if mode != "on" && mode != "required" {
		return nil, status.Error(codes.FailedPrecondition, "application is not recorded")
	}
	if retention <= 0 {
		retention = s.defaultRetention(ctx)
	}

	id := s.newID()
	rid := uuid.MustParse(id)
	key := make([]byte, keySize)
	if _, err := io.ReadFull(s.rand, key); err != nil {
		return nil, unavailable(err)
	}
	enc, sealed, err := sealKey(req.GetRecipientPublicKey(), rid, key)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "recipient_public_key is not an X25519 key")
	}
	wrapped, err := s.d.Keys.Seal(ctx, key, wrapAD(rid))
	if err != nil {
		return nil, unavailable(err)
	}
	userRef, err := json.Marshal(sess.User)
	if err != nil {
		return nil, unavailable(err)
	}
	started := now
	if req.GetStartedAt().IsValid() {
		started = req.GetStartedAt().AsTime()
	}
	var reqID *string
	if v := req.GetRequestId(); v != "" && requestIDRe.MatchString(v) {
		reqID = &v
	}
	_, err = s.d.Pool.Exec(ctx, `INSERT INTO recordings (id, session_id, user_ref, user_id, application_id,
		application_name, protocol, mode, grant_jti, request_id, state, started_at, wrapped_key, retention_days,
		last_activity_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'recording', $11, $12, $13, $14)`,
		id, sess.Id.String(), userRef, sess.User.Id.String(), req.GetApplicationId(), app.Name, proto, mode, jti, reqID,
		started, wrapped, retention, now)
	if err != nil {
		return nil, unavailable(err)
	}
	ev := audit.Event{
		ID: audit.NewEventID(), Time: now, Class: audit.ClassAccess, Action: "recording_start", Outcome: audit.OutcomeSuccess,
		Actor:     userActor(sess.User),
		Target:    appTarget(app, req.GetApplicationId()),
		SessionID: sess.Id.String(),
		Component: audit.ComponentControlPlane,
		Details:   map[string]any{"recording_id": id, "mode": mode},
	}
	if reqID != nil {
		ev.RequestID = *reqID
	}
	if err := s.emit(ctx, ev); err != nil {
		// Without the start entry the recording must not exist.
		_, _ = s.d.Pool.Exec(context.WithoutCancel(ctx), `DELETE FROM recordings WHERE id = $1`, id)
		return nil, unavailable(err)
	}
	s.active.Inc()
	pbMode := edgev1.RecordingMode_RECORDING_MODE_ON
	if mode == "required" {
		pbMode = edgev1.RecordingMode_RECORDING_MODE_REQUIRED
	}
	return &edgev1.OpenRecordingResponse{
		RecordingId:      id,
		EncapsulatedKey:  enc,
		SealedKey:        sealed,
		Mode:             pbMode,
		MaxChunkBytes:    MaxChunkPlaintext,
		MaxChunkDuration: durationpb.New(maxChunkDuration),
		AckTimeout:       durationpb.New(ackTimeout),
	}, nil
}

func (s *Service) defaultRetention(ctx context.Context) int {
	if s.d.Settings != nil {
		if st, err := s.d.Settings.GetSettings(ctx); err == nil && st.Recording.DefaultRetentionDays != nil && *st.Recording.DefaultRetentionDays > 0 {
			return *st.Recording.DefaultRetentionDays
		}
	}
	return DefaultRetentionDays
}

// openRec is the part of an index row the chunk stream needs.
type openRec struct {
	id      string
	rid     [16]byte
	key     []byte
	nextSeq uint64 // one past the highest stored sequence
}

// canonicalID parses a recording ID and returns its canonical lowercase,
// hyphenated form, so that every lookup, comparison, object key and audit
// event uses the same spelling of one recording.
func canonicalID(id string) (string, uuid.UUID, error) {
	rid, err := uuid.Parse(id)
	if err != nil {
		return "", uuid.UUID{}, status.Error(codes.InvalidArgument, "recording_id is not a UUID")
	}
	return rid.String(), rid, nil
}

func (s *Service) loadOpen(ctx context.Context, raw string) (*openRec, error) {
	id, rid, err := canonicalID(raw)
	if err != nil {
		return nil, err
	}
	var state string
	var wrapped []byte
	var maxSeq *int64
	err = s.d.Pool.QueryRow(ctx, `SELECT r.state, r.wrapped_key, (SELECT max(sequence) FROM recording_chunks c WHERE c.recording_id = r.id)
		FROM recordings r WHERE r.id = $1`, id).Scan(&state, &wrapped, &maxSeq)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, status.Error(codes.NotFound, "unknown recording")
	}
	if err != nil {
		return nil, unavailable(err)
	}
	if state != "recording" {
		return nil, status.Error(codes.FailedPrecondition, "recording is closed")
	}
	key, err := s.d.Keys.Open(ctx, wrapped, wrapAD(rid))
	if err != nil {
		return nil, unavailable(err)
	}
	r := &openRec{id: id, rid: rid, key: key}
	if maxSeq != nil {
		r.nextSeq = uint64(*maxSeq) + 1 // #nosec G115 -- sequence is non-negative by the table check.
	}
	return r, nil
}

// WriteChunks implements IF-10: each chunk is decrypted and checked against
// its plaintext hash, its ciphertext is stored unchanged in object storage,
// its hash and sizes go to recording_chunks, and only then is it
// acknowledged. A resent chunk with the same hash is acknowledged again.
func (s *Service) WriteChunks(stream edgev1.RecordingService_WriteChunksServer) error {
	ctx := stream.Context()
	var rec *openRec
	for {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if rec == nil {
			if rec, err = s.loadOpen(ctx, req.GetRecordingId()); err != nil {
				return err
			}
		} else if id, _, err := canonicalID(req.GetRecordingId()); err != nil || id != rec.id {
			return status.Error(codes.InvalidArgument, "recording_id changed within the stream")
		}
		storedAt, err := s.storeChunk(ctx, rec, req)
		if err != nil {
			return err
		}
		if err := stream.Send(&edgev1.WriteChunksResponse{Sequence: req.GetSequence(), StoredAt: timestamppb.New(storedAt)}); err != nil {
			return err
		}
	}
}

func (s *Service) storeChunk(ctx context.Context, rec *openRec, req *edgev1.WriteChunksRequest) (time.Time, error) {
	seq := req.GetSequence()
	ct := req.GetCiphertext()
	sum := req.GetPlaintextSha256()
	if len(sum) != sha256.Size {
		return time.Time{}, status.Error(codes.InvalidArgument, "plaintext_sha256 must be 32 bytes")
	}
	if len(ct) <= gcmTagSize || len(ct) > MaxChunkPlaintext+gcmTagSize {
		return time.Time{}, status.Error(codes.InvalidArgument, "chunk size out of range")
	}
	if seq < rec.nextSeq {
		// A resend after a broken stream: acknowledge it again when it is
		// the chunk already stored.
		var stored []byte
		var at time.Time
		err := s.d.Pool.QueryRow(ctx, `SELECT plaintext_sha256, stored_at FROM recording_chunks
			WHERE recording_id = $1 AND sequence = $2`, rec.id, int64(seq)).Scan(&stored, &at) // #nosec G115 -- seq < nextSeq fits.
		if err == nil && bytes.Equal(stored, sum) {
			return at, nil
		}
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return time.Time{}, unavailable(err)
		}
		if err == nil {
			return time.Time{}, status.Error(codes.InvalidArgument, "sequence already stored with a different hash")
		}
	} else if seq > rec.nextSeq {
		return time.Time{}, status.Errorf(codes.InvalidArgument, "sequence %d skips %d", seq, rec.nextSeq)
	}
	pt, err := openChunk(rec.key, rec.rid, seq, ct)
	if err != nil {
		return time.Time{}, status.Error(codes.InvalidArgument, "chunk does not authenticate")
	}
	if got := sha256.Sum256(pt); !bytes.Equal(got[:], sum) {
		return time.Time{}, status.Error(codes.InvalidArgument, "plaintext_sha256 does not match the chunk")
	}
	var first, last *time.Time
	if t := req.GetFirstFrameAt(); t.IsValid() {
		v := t.AsTime()
		first = &v
	}
	if t := req.GetLastFrameAt(); t.IsValid() {
		v := t.AsTime()
		last = &v
	}
	now := s.now()
	tx, err := s.d.Pool.Begin(ctx)
	if err != nil {
		return time.Time{}, unavailable(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout = '`+lockTimeout+`'`); err != nil {
		return time.Time{}, unavailable(err)
	}
	var state string
	if err := tx.QueryRow(ctx, `SELECT state FROM recordings WHERE id = $1 FOR UPDATE`, rec.id).Scan(&state); err != nil {
		return time.Time{}, unavailable(err)
	}
	if state != "recording" {
		return time.Time{}, status.Error(codes.FailedPrecondition, "recording is closed")
	}
	// The object is written only while this transaction holds the
	// recording row, the recording is open and the sequence is not stored:
	// a stale stream can never overwrite a stored or anchored chunk
	// (FR-REC-03).
	var storedSum []byte
	var storedAt time.Time
	err = tx.QueryRow(ctx, `SELECT plaintext_sha256, stored_at FROM recording_chunks WHERE recording_id = $1 AND sequence = $2`,
		rec.id, int64(seq)).Scan(&storedSum, &storedAt) // #nosec G115 -- bounded by the table check.
	switch {
	case err == nil && bytes.Equal(storedSum, sum):
		rec.nextSeq = max(rec.nextSeq, seq+1)
		return storedAt, nil
	case err == nil:
		return time.Time{}, status.Error(codes.InvalidArgument, "sequence already stored with a different hash")
	case !errors.Is(err, pgx.ErrNoRows):
		return time.Time{}, unavailable(err)
	}
	putCtx, cancel := context.WithTimeout(ctx, objectWriteTimeout)
	err = s.d.Objects.Put(putCtx, chunkKey(rec.id, seq), ct)
	cancel()
	if err != nil {
		return time.Time{}, unavailable(err)
	}
	tag, err := tx.Exec(ctx, `INSERT INTO recording_chunks (recording_id, sequence, plaintext_sha256, plaintext_bytes,
		ciphertext_bytes, first_frame_at, last_frame_at, stored_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT DO NOTHING`, rec.id, int64(seq), sum, len(pt), len(ct), first, last, now) // #nosec G115 -- bounded by the table check.
	if err != nil {
		return time.Time{}, unavailable(err)
	}
	if tag.RowsAffected() == 0 {
		return time.Time{}, status.Error(codes.Aborted, "sequence stored concurrently; resend")
	}
	if _, err := tx.Exec(ctx, `UPDATE recordings SET last_activity_at = $2 WHERE id = $1`, rec.id, now); err != nil {
		return time.Time{}, unavailable(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return time.Time{}, unavailable(err)
	}
	rec.nextSeq = seq + 1
	s.bytes.Add(float64(len(ct)))
	return now, nil
}

// CloseRecording implements IF-10: it finalizes the recording and anchors
// the chunk-hash list in the audit chain with access.recording_end. Missing
// chunks finalize the recording as failed and return FAILED_PRECONDITION.
// Closing a finalized recording again returns the stored result.
func (s *Service) CloseRecording(ctx context.Context, req *edgev1.CloseRecordingRequest) (*edgev1.CloseRecordingResponse, error) {
	id, _, err := canonicalID(req.GetRecordingId())
	if err != nil {
		return nil, err
	}
	reason, ok := closeReasons[req.GetReason()]
	if !ok {
		reason = "error"
	}
	ended := s.now()
	if req.GetEndedAt().IsValid() {
		ended = req.GetEndedAt().AsTime()
	}
	want := int64(req.GetFinalChunkCount()) // #nosec G115 -- validated against stored chunks below.
	if want < 0 {
		return nil, status.Error(codes.InvalidArgument, "final_chunk_count out of range")
	}
	res, err := s.finalize(ctx, id, want, reason, ended)
	if err != nil {
		return nil, err
	}
	resp := &edgev1.CloseRecordingResponse{
		ChunkCount: uint64(res.chunks), TotalBytes: uint64(res.size), AuditEventId: res.auditID, // #nosec G115 -- counts are non-negative.
	}
	if !res.complete {
		return resp, status.Error(codes.FailedPrecondition, "chunks are missing; the recording was finalized as failed")
	}
	return resp, nil
}

type finalized struct {
	chunks, size int64
	auditID      string
	complete     bool
}

// lockTimeout bounds how long a request waits for a recording row lock.
const lockTimeout = "5s"

// objectWriteTimeout bounds one chunk write to object storage, which runs
// while the recording row is locked.
const objectWriteTimeout = 30 * time.Second

// finalize closes a recording: under the row lock it fixes the chunk list
// and the final state, records the ID of the access.recording_end event to
// come and commits; only then, without holding a transaction, it appends
// that event. A transaction is therefore never held across an audit append
// (which needs its own pool connection), so concurrent closes cannot
// exhaust the pool. Append is idempotent per event ID: when it fails, a
// later close of the same recording or the job (ReconcileAnchors) appends
// the same event again. A finalized recording no longer accepts chunks, and
// replay reports an integrity failure until its anchor is in the chain.
func (s *Service) finalize(ctx context.Context, id string, want int64, reason string, ended time.Time) (finalized, error) {
	r, f, fresh, err := s.finalizeRow(ctx, id, want, reason, ended)
	if err != nil {
		return finalized{}, err
	}
	if fresh {
		s.active.Dec()
	}
	if err := s.ensureAnchor(ctx, r); err != nil {
		return finalized{}, unavailable(err)
	}
	return f, nil
}

// finalizeRow commits the final state of an open recording, or reads the
// stored result of a finalized one. fresh reports that this call finalized
// it.
func (s *Service) finalizeRow(ctx context.Context, id string, want int64, reason string, ended time.Time) (indexRow, finalized, bool, error) {
	var r indexRow
	tx, err := s.d.Pool.Begin(ctx)
	if err != nil {
		return r, finalized{}, false, unavailable(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout = '`+lockTimeout+`'`); err != nil {
		return r, finalized{}, false, unavailable(err)
	}
	err = tx.QueryRow(ctx, `SELECT `+rowColumns+` FROM recordings WHERE id = $1 FOR UPDATE`, id).Scan(r.dest()...)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, finalized{}, false, status.Error(codes.NotFound, "unknown recording")
	}
	if err != nil {
		return r, finalized{}, false, unavailable(err)
	}
	if r.State != "recording" {
		f := finalized{chunks: r.ChunkCount, size: r.SizeBytes, complete: r.State == "complete"}
		if r.AuditEventID != nil {
			f.auditID = *r.AuditEventID
		}
		return r, f, false, nil
	}
	rows, err := tx.Query(ctx, `SELECT sequence, plaintext_sha256, ciphertext_bytes FROM recording_chunks
		WHERE recording_id = $1 ORDER BY sequence`, id)
	if err != nil {
		return r, finalized{}, false, unavailable(err)
	}
	var hashes [][]byte
	var size, last int64 = 0, -1
	contiguous := true
	for rows.Next() {
		var seq int64
		var h []byte
		var n int64
		if err := rows.Scan(&seq, &h, &n); err != nil {
			rows.Close()
			return r, finalized{}, false, unavailable(err)
		}
		if seq != last+1 {
			contiguous = false
		}
		last = seq
		hashes = append(hashes, h)
		size += n
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return r, finalized{}, false, unavailable(err)
	}
	count := int64(len(hashes))
	complete := contiguous && want >= 0 && count == want // want < 0: abandoned, never closed by the data plane
	state := "complete"
	if !complete {
		state = "failed"
	}
	list := chunkListSHA256(hashes)
	auditID := audit.NewEventID()
	// The end time comes from the data plane: keep it between the start
	// and the server clock.
	if now := s.now(); ended.After(now) {
		ended = now
	}
	if ended.Before(r.StartedAt) {
		ended = r.StartedAt
	}
	err = tx.QueryRow(ctx, `UPDATE recordings SET state = $2, ended_at = $3::timestamptz, end_reason = $4, chunk_count = $5,
		size_bytes = $6, chunk_list_sha256 = $7, audit_event_id = $8,
		retention_until = $3::timestamptz + make_interval(days => retention_days) WHERE id = $1
		RETURNING `+rowColumns, id, state, ended, reason, count, size, list, auditID).Scan(r.dest()...)
	if err != nil {
		return r, finalized{}, false, unavailable(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return r, finalized{}, false, unavailable(err)
	}
	return r, finalized{chunks: count, size: size, auditID: auditID, complete: complete}, true, nil
}

// endEvent is the access.recording_end event of a finalized recording,
// built from its index row only, so that every retry appends the same
// event under the same ID.
func (s *Service) endEvent(r indexRow) audit.Event {
	outcome := audit.OutcomeSuccess
	if r.State != "complete" {
		outcome = audit.OutcomeFailure
	}
	at := s.now()
	if r.EndedAt != nil && r.EndedAt.Before(at) {
		at = *r.EndedAt
	}
	ev := audit.Event{
		ID: *r.AuditEventID, Time: at, Class: audit.ClassAccess, Action: "recording_end", Outcome: outcome,
		Actor:     userActor(r.user()),
		Target:    &audit.Target{Type: "application", ID: r.ApplicationID, Name: deref(r.ApplicationName)},
		SessionID: r.SessionID,
		Component: audit.ComponentControlPlane,
		Details: map[string]any{
			"recording_id": r.ID, "chunk_count": r.ChunkCount, "chunk_list_sha256": deref(r.ChunkList),
			"size_bytes": r.SizeBytes, "reason": deref(r.EndReason),
		},
	}
	if r.RequestID != nil {
		ev.RequestID = *r.RequestID
	}
	return ev
}

// ensureAnchor appends the access.recording_end event of a finalized
// recording unless the chain already holds it.
func (s *Service) ensureAnchor(ctx context.Context, r indexRow) error {
	if r.State == "recording" || r.AuditEventID == nil {
		return nil
	}
	var exists bool
	if err := s.d.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM audit_events WHERE id = $1)`, *r.AuditEventID).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return nil
	}
	return s.emit(ctx, s.endEvent(r))
}

// ReconcileAnchors appends the missing access.recording_end events of
// recordings finalized while the audit append failed.
func (s *Service) ReconcileAnchors(ctx context.Context) error {
	rows, err := s.d.Pool.Query(ctx, `SELECT `+rowColumns+` FROM recordings r WHERE r.state <> 'recording'
		AND r.audit_event_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM audit_events e WHERE e.id = r.audit_event_id)
		ORDER BY r.ended_at LIMIT 100`)
	if err != nil {
		return err
	}
	var pending []indexRow
	for rows.Next() {
		var r indexRow
		if err := rows.Scan(r.dest()...); err != nil {
			rows.Close()
			return err
		}
		pending = append(pending, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var errs []error
	for _, r := range pending {
		if err := s.emit(ctx, s.endEvent(r)); err != nil {
			errs = append(errs, fmt.Errorf("recording %s: %w", r.ID, err))
			continue
		}
		s.log.WarnContext(ctx, "recording anchor appended late", "recording_id", r.ID)
	}
	return errors.Join(errs...)
}

// FinalizeAbandoned finalizes, as failed with reason error, every open
// recording without a chunk for AbandonAfter, for example after a data
// plane crash (api/spec/recording.md section 5).
func (s *Service) FinalizeAbandoned(ctx context.Context) error {
	rows, err := s.d.Pool.Query(ctx, `SELECT id::text FROM recordings WHERE state = 'recording' AND last_activity_at < $1
		ORDER BY last_activity_at LIMIT 100`, s.now().Add(-s.d.AbandonAfter))
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	var errs []error
	for _, id := range ids {
		if _, err := s.finalize(ctx, id, -1, "error", s.now()); err != nil {
			errs = append(errs, fmt.Errorf("recording %s: %w", id, err))
			continue
		}
		s.log.WarnContext(ctx, "abandoned recording finalized", "recording_id", id)
	}
	return errors.Join(errs...)
}

// emit appends one event. A rejection is a programming error here.
func (s *Service) emit(ctx context.Context, ev audit.Event) error {
	rec, err := ev.Record()
	if err != nil {
		return err
	}
	return s.d.Audit.Append(ctx, []*commonv1.AuditRecord{rec})
}

func userActor(u adminapi.UserRef) audit.Actor {
	a := audit.Actor{Type: "user", ID: u.Id.String(), IdP: u.IdpId.String()}
	switch {
	case u.Email != nil && *u.Email != "":
		a.Name = string(*u.Email)
	case u.DisplayName != nil:
		a.Name = *u.DisplayName
	}
	return a
}

func appTarget(app adminapi.Application, id string) *audit.Target {
	name := app.Name
	if app.Hostname != nil && *app.Hostname != "" {
		name = *app.Hostname
	}
	return &audit.Target{Type: "application", ID: id, Name: name}
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
