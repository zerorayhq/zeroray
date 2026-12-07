package recordings

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
	"github.com/zerorayhq/zeroray/internal/platform/logging"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

const (
	defaultLimit = 50
	maxLimit     = 200
)

// ErrIntegrity reports a recording whose stored chunks, index or audit
// anchor disagree (api/spec/recording.md section 5).
var ErrIntegrity = errors.New("recordings: integrity check failed")

func problemOf(k problem.Kind, detail string) adminapi.Problem {
	code := string(k)
	return adminapi.Problem{
		Type: "urn:zeroray:problem:" + k.TypeName(), Title: k.Title(), Status: k.HTTPStatus(),
		Detail: &detail, Code: &code,
	}
}

func rangeProblem(detail string) adminapi.Problem {
	code := "range_not_satisfiable"
	return adminapi.Problem{
		Type: "urn:zeroray:problem:range-not-satisfiable", Title: "Range not satisfiable", Status: 416,
		Detail: &detail, Code: &code,
	}
}

type listCursor struct {
	StartedAt time.Time `json:"t"`
	ID        string    `json:"id"`
}

// ListRecordings serves GET /recordings (FR-REC-04): newest first, filtered
// by user, application, session and start time.
func (s *Service) ListRecordings(ctx context.Context, req adminapi.ListRecordingsRequestObject) (adminapi.ListRecordingsResponseObject, error) {
	p := req.Params
	limit := defaultLimit
	if p.Limit != nil {
		limit = min(max(*p.Limit, 1), maxLimit)
	}
	var cur *listCursor
	if p.Cursor != nil && *p.Cursor != "" {
		raw, err := base64.RawURLEncoding.DecodeString(*p.Cursor)
		var c listCursor
		if err != nil || json.Unmarshal(raw, &c) != nil || c.ID == "" {
			return adminapi.ListRecordings400ApplicationProblemPlusJSONResponse{
				BadRequestApplicationProblemPlusJSONResponse: adminapi.BadRequestApplicationProblemPlusJSONResponse(
					problemOf(problem.KindInvalidArgument, "Invalid cursor.")),
			}, nil
		}
		cur = &c
	}
	if p.From != nil && p.To != nil && !p.From.Before(*p.To) {
		return adminapi.ListRecordings400ApplicationProblemPlusJSONResponse{
			BadRequestApplicationProblemPlusJSONResponse: adminapi.BadRequestApplicationProblemPlusJSONResponse(
				problemOf(problem.KindInvalidArgument, "from must be before to.")),
		}, nil
	}
	args := []any{nilUUID(p.UserId), nilUUID(p.ApplicationId), nilUUID(p.SessionId), p.From, p.To, limit + 1}
	q := `SELECT ` + rowColumns + ` FROM recordings
		WHERE ($1::uuid IS NULL OR user_id = $1) AND ($2::uuid IS NULL OR application_id = $2)
		  AND ($3::uuid IS NULL OR session_id = $3)
		  AND ($4::timestamptz IS NULL OR started_at >= $4) AND ($5::timestamptz IS NULL OR started_at < $5)`
	if cur != nil {
		q += ` AND (started_at, id) < ($7, $8)`
		args = append(args, cur.StartedAt, cur.ID)
	}
	q += ` ORDER BY started_at DESC, id DESC LIMIT $6`
	rows, err := s.d.Pool.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("recordings: list: %w", err)
	}
	defer rows.Close()
	out := adminapi.ListRecordings200JSONResponse{Items: []adminapi.Recording{}}
	var last *indexRow
	n := 0
	for rows.Next() {
		var r indexRow
		if err := rows.Scan(r.dest()...); err != nil {
			return nil, fmt.Errorf("recordings: list: %w", err)
		}
		n++
		if n > limit {
			c, _ := json.Marshal(listCursor{StartedAt: last.StartedAt, ID: last.ID})
			next := base64.RawURLEncoding.EncodeToString(c)
			out.NextCursor = &next
			break
		}
		out.Items = append(out.Items, r.toAPI())
		last = &r
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("recordings: list: %w", err)
	}
	return out, nil
}

func nilUUID(u *uuid.UUID) *string {
	if u == nil {
		return nil
	}
	s := u.String()
	return &s
}

func (s *Service) get(ctx context.Context, id string) (*indexRow, error) {
	var r indexRow
	err := s.d.Pool.QueryRow(ctx, `SELECT `+rowColumns+` FROM recordings WHERE id = $1`, id).Scan(r.dest()...)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("recordings: get: %w", err)
	}
	return &r, nil
}

// GetRecording serves GET /recordings/{id}.
func (s *Service) GetRecording(ctx context.Context, req adminapi.GetRecordingRequestObject) (adminapi.GetRecordingResponseObject, error) {
	r, err := s.get(ctx, req.Id.String())
	if err != nil {
		return nil, err
	}
	if r == nil {
		return adminapi.GetRecording404ApplicationProblemPlusJSONResponse{
			NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(
				problemOf(problem.KindNotFound, "No such recording.")),
		}, nil
	}
	return adminapi.GetRecording200JSONResponse(r.toAPI()), nil
}

// DeleteRecording serves DELETE /recordings/{id}: it writes admin.delete
// with the recording as before (FR-REC-03), then deletes the chunks and the
// index row with the wrapped key.
func (s *Service) DeleteRecording(ctx context.Context, req adminapi.DeleteRecordingRequestObject) (adminapi.DeleteRecordingResponseObject, error) {
	r, err := s.get(ctx, req.Id.String())
	if err != nil {
		return nil, err
	}
	if r == nil {
		return adminapi.DeleteRecording404ApplicationProblemPlusJSONResponse{
			NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(
				problemOf(problem.KindNotFound, "No such recording.")),
		}, nil
	}
	if r.State == "recording" {
		return adminapi.DeleteRecording409ApplicationProblemPlusJSONResponse{
			ConflictApplicationProblemPlusJSONResponse: adminapi.ConflictApplicationProblemPlusJSONResponse(
				problemOf(problem.KindConflict, "The recording is still being written.")),
		}, nil
	}
	before, err := toMap(r.toAPI())
	if err != nil {
		return nil, err
	}
	claimed, err := s.claimDelete(ctx, r.ID, s.adminEvent(ctx, "delete", r.ID, map[string]any{"before": before}, true), false)
	if err != nil {
		return nil, err
	}
	if claimed == nil {
		// Another deleter (the retention job or another request) claimed it
		// first and audits the deletion; the outcome is the same.
		return adminapi.DeleteRecording204Response{}, nil
	}
	if err := s.finishDelete(ctx, *claimed); err != nil {
		return nil, err
	}
	return adminapi.DeleteRecording204Response{}, nil
}

// pendingDelete is a claimed deletion: the recording and its audit event.
type pendingDelete struct {
	id      string
	eventID string
	event   string
}

// claimDelete records ev as the deletion event of recording id unless
// another deleter claimed it first (nil, nil). With expiredOnly the claim
// also requires the retention to have ended. Only finalized recordings
// can be claimed.
func (s *Service) claimDelete(ctx context.Context, id string, ev audit.Event, expiredOnly bool) (*pendingDelete, error) {
	rec, err := ev.Record()
	if err != nil {
		return nil, err
	}
	q := `UPDATE recordings SET delete_event_id = $2, delete_event = $3
		WHERE id = $1 AND delete_event_id IS NULL AND state <> 'recording'`
	args := []any{id, ev.ID, string(rec.GetEventJson())}
	if expiredOnly {
		q += ` AND retention_until <= $4`
		args = append(args, s.now())
	}
	tag, err := s.d.Pool.Exec(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("recordings: claim deletion: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return nil, nil
	}
	return &pendingDelete{id: id, eventID: ev.ID, event: string(rec.GetEventJson())}, nil
}

// finishDelete appends the claimed deletion event (idempotent per event
// ID), then deletes the chunks and the index row with its wrapped key. It
// can be repeated until it succeeds.
func (s *Service) finishDelete(ctx context.Context, p pendingDelete) error {
	if err := s.d.Audit.Append(ctx, []*commonv1.AuditRecord{{EventId: p.eventID, EventJson: []byte(p.event)}}); err != nil {
		return fmt.Errorf("recordings: audit deletion: %w", err)
	}
	if err := s.d.Objects.DeletePrefix(ctx, recordingPrefix(p.id)); err != nil {
		return err
	}
	if _, err := s.d.Pool.Exec(ctx, `DELETE FROM recordings WHERE id = $1 AND delete_event_id = $2`, p.id, p.eventID); err != nil {
		return fmt.Errorf("recordings: delete: %w", err)
	}
	return nil
}

func toMap(v any) (map[string]any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return m, dec.Decode(&m)
}

// adminEvent builds an admin event about a recording, attributed to the
// Admin API principal.
func (s *Service) adminEvent(ctx context.Context, action, id string, details map[string]any, success bool) audit.Event {
	actor := audit.Actor{Type: "admin", ID: "unknown"}
	if p, ok := contracts.PrincipalFromContext(ctx); ok {
		actor = audit.Actor{Type: "admin", ID: p.ID, Name: p.Name, IdP: p.IdpID}
		if p.Type == adminapi.PrincipalTypeApiToken {
			actor = audit.Actor{Type: "api_token", ID: p.ID, Name: p.Name}
		}
	}
	outcome := audit.OutcomeSuccess
	if !success {
		outcome = audit.OutcomeFailure
	}
	ev := audit.Event{
		ID: audit.NewEventID(), Time: s.now(), Class: audit.ClassAdmin, Action: action, Outcome: outcome,
		Actor: actor, Target: &audit.Target{Type: "recording", ID: id}, Component: audit.ComponentControlPlane,
		Details: details,
	}
	if rid := logging.RequestID(ctx); rid != "" && requestIDRe.MatchString(rid) {
		ev.RequestID = rid
	}
	return ev
}

// chunkMeta is one row of recording_chunks.
type chunkMeta struct {
	seq    uint64
	hash   []byte
	length int64 // plaintext bytes
	offset int64 // plaintext offset in the file
}

// checkAnchor loads the chunk index of a finalized recording and checks it
// against the index row and the access.recording_end event in the audit
// chain. It returns the chunks and the file size.
func (s *Service) checkAnchor(ctx context.Context, r *indexRow) ([]chunkMeta, int64, error) {
	if r.State == "recording" || r.AuditEventID == nil || r.ChunkList == nil {
		return nil, 0, ErrIntegrity
	}
	rows, err := s.d.Pool.Query(ctx, `SELECT sequence, plaintext_sha256, plaintext_bytes FROM recording_chunks
		WHERE recording_id = $1 ORDER BY sequence`, r.ID)
	if err != nil {
		return nil, 0, fmt.Errorf("recordings: chunks: %w", err)
	}
	var chunks []chunkMeta
	var hashes [][]byte
	var off int64
	for rows.Next() {
		var c chunkMeta
		var seq int64
		if err := rows.Scan(&seq, &c.hash, &c.length); err != nil {
			rows.Close()
			return nil, 0, fmt.Errorf("recordings: chunks: %w", err)
		}
		c.seq = uint64(seq) // #nosec G115 -- non-negative by the table check.
		c.offset = off
		off += c.length
		chunks = append(chunks, c)
		hashes = append(hashes, c.hash)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("recordings: chunks: %w", err)
	}
	list := chunkListSHA256(hashes)
	if list != *r.ChunkList || int64(len(chunks)) != r.ChunkCount {
		return nil, 0, ErrIntegrity
	}
	var event string
	err = s.d.Pool.QueryRow(ctx, `SELECT event FROM audit_events WHERE id = $1`, *r.AuditEventID).Scan(&event)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, 0, ErrIntegrity
	}
	if err != nil {
		return nil, 0, fmt.Errorf("recordings: anchor: %w", err)
	}
	var anchor struct {
		Action  string `json:"action"`
		Details struct {
			RecordingID string `json:"recording_id"`
			ChunkCount  int64  `json:"chunk_count"`
			ChunkList   string `json:"chunk_list_sha256"`
		} `json:"details"`
	}
	if err := json.Unmarshal([]byte(event), &anchor); err != nil || anchor.Action != "recording_end" ||
		anchor.Details.RecordingID != r.ID || anchor.Details.ChunkList != list || anchor.Details.ChunkCount != r.ChunkCount {
		return nil, 0, ErrIntegrity
	}
	return chunks, off, nil
}

// readChunk fetches, decrypts and checks one chunk.
func (s *Service) readChunk(ctx context.Context, r *indexRow, key []byte, c chunkMeta) ([]byte, error) {
	ct, err := s.d.Objects.Get(ctx, chunkKey(r.ID, c.seq))
	if errors.Is(err, ErrObjectNotFound) || errors.Is(err, ErrObjectTooLarge) {
		return nil, ErrIntegrity
	}
	if err != nil {
		return nil, err
	}
	pt, err := openChunk(key, uuid.MustParse(r.ID), c.seq, ct)
	if err != nil {
		return nil, ErrIntegrity
	}
	if sum := sha256.Sum256(pt); !bytes.Equal(sum[:], c.hash) || int64(len(pt)) != c.length {
		return nil, ErrIntegrity
	}
	return pt, nil
}

// Verify checks a finalized recording end to end: every chunk decrypts,
// matches its indexed hash, and the hash list matches the audit anchor. It
// returns ErrIntegrity on any mismatch.
func (s *Service) Verify(ctx context.Context, id string) error {
	id, _, err := canonicalID(id)
	if err != nil {
		return contracts.ErrNotFound
	}
	r, err := s.get(ctx, id)
	if err != nil {
		return err
	}
	if r == nil {
		return contracts.ErrNotFound
	}
	started := s.now()
	_, _, _, err = s.prepare(ctx, r, 0, -1)
	switch {
	case err == nil:
		s.storeCheck(ctx, r.ID, true, started)
	case errors.Is(err, ErrIntegrity):
		s.storeCheck(ctx, r.ID, false, started)
	}
	return err
}

// prepare checks the anchor, unwraps the key and verifies the chunks that
// cover [from, to] (to -1 means the end). It returns the key, the chunks
// and the file size.
func (s *Service) prepare(ctx context.Context, r *indexRow, from, to int64) ([]byte, []chunkMeta, int64, error) {
	chunks, size, err := s.checkAnchor(ctx, r)
	if err != nil {
		return nil, nil, 0, err
	}
	key, err := s.d.Keys.Open(ctx, r.WrappedKey, wrapAD(uuid.MustParse(r.ID)))
	if err != nil {
		return nil, nil, 0, fmt.Errorf("recordings: unwrap key: %w", err)
	}
	if to < 0 {
		to = size - 1
	}
	for _, c := range chunks {
		if c.offset+c.length <= from || c.offset > to {
			continue
		}
		if _, err := s.readChunk(ctx, r, key, c); err != nil {
			return nil, nil, 0, err
		}
	}
	return key, chunks, size, nil
}

// fileReader streams the plaintext bytes [from, to] of a recording,
// fetching and re-checking each chunk as it goes.
type fileReader struct {
	ctx      context.Context
	s        *Service
	r        *indexRow
	key      []byte
	chunks   []chunkMeta
	pos, end int64 // next byte, last byte
	buf      []byte
	failed   bool // an integrity failure was audited
}

// streamIntegrityFailed logs and audits an integrity failure found while
// serving GET /recordings/{id}/stream (recording.md section 5): admin.replay
// with outcome failure and details.error integrity_check_failed, without
// replay_id, like a failed start (ADR-0034 item 10).
//
// The entry is written even when the player has gone away and the request
// context is cancelled, which is common once a body has started; a failed
// write is logged as well as returned.
//
// started is when the check that failed began (see storeCheck).
func (s *Service) streamIntegrityFailed(ctx context.Context, id string, started time.Time) error {
	s.integrityFailed(ctx, id, started)
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditWriteTimeout)
	defer cancel()
	err := s.emit(actx, s.adminEvent(actx, "replay", id, map[string]any{"error": "integrity_check_failed"}, false))
	if err != nil {
		s.log.ErrorContext(ctx, "recording integrity failure could not be audited", "recording_id", id, "error", err)
	}
	return err
}

// integrityFailed logs an integrity failure, counts it for WS10's
// dashboard issue (recording.md section 5) and stores it as the result of
// the check that began at started.
func (s *Service) integrityFailed(ctx context.Context, id string, started time.Time) {
	s.log.ErrorContext(ctx, "recording integrity check failed", "recording_id", id)
	s.integrity.Inc()
	s.storeCheck(ctx, id, false, started)
}

// storeCheck stores the result of an integrity check that began at started,
// which GET /recordings and GET /recordings/{id} return as
// integrity.verified (FR-REC-03, #218); integrity_checked_at is the start of
// the check whose result is stored. A passed check is stored only when it
// covered every chunk and the audit anchor (a replay start, an export, a
// stream request without a range, Verify); a mismatch is stored whichever
// check found it, a stream range included.
//
// Results are ordered by the start of their check, not by when they are
// written, so a long check cannot hide a mismatch found while it ran: a
// result never replaces one from a check that began later, and a pass never
// replaces a mismatch from a check that began at the same time or later. A
// mismatch from a check that began at the same time replaces a pass. Start
// times come from the clock of the replica that ran the check, so replicas
// are assumed to keep synchronized clocks (NTP), as audit event times do.
//
// The write outlives a cancelled request, and a failed write is logged, not
// returned: the check has already decided the request.
func (s *Service) storeCheck(ctx context.Context, id string, ok bool, started time.Time) {
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditWriteTimeout)
	defer cancel()
	if _, err := s.d.Pool.Exec(wctx, `UPDATE recordings SET integrity_verified = $2, integrity_checked_at = $3
		WHERE id = $1 AND (integrity_checked_at IS NULL OR integrity_checked_at < $3
			OR (integrity_checked_at = $3 AND (NOT $2 OR integrity_verified)))`, id, ok, started); err != nil {
		s.log.ErrorContext(ctx, "recording integrity check result could not be stored", "recording_id", id, "error", err)
	}
}

// auditWriteTimeout bounds an audit write that outlives its request.
const auditWriteTimeout = 10 * time.Second

func (f *fileReader) Read(p []byte) (int, error) {
	for len(f.buf) == 0 {
		if f.pos > f.end {
			return 0, io.EOF
		}
		var c *chunkMeta
		for i := range f.chunks {
			if f.pos >= f.chunks[i].offset && f.pos < f.chunks[i].offset+f.chunks[i].length {
				c = &f.chunks[i]
				break
			}
		}
		if c == nil {
			return 0, io.ErrUnexpectedEOF
		}
		started := f.s.now()
		pt, err := f.s.readChunk(f.ctx, f.r, f.key, *c)
		if errors.Is(err, ErrIntegrity) && !f.failed {
			// A chunk changed after the request verified it; the
			// response has started, so the failure ends the body.
			f.failed = true
			if aerr := f.s.streamIntegrityFailed(f.ctx, f.r.ID, started); aerr != nil {
				err = errors.Join(err, aerr)
			}
		}
		if err != nil {
			return 0, err
		}
		lo := f.pos - c.offset
		hi := min(int64(len(pt)), f.end-c.offset+1)
		f.buf = pt[lo:hi]
		f.pos = c.offset + hi
	}
	n := copy(p, f.buf)
	f.buf = f.buf[n:]
	return n, nil
}

var rangeRe = regexp.MustCompile(`^bytes=(\d*)-(\d*)$`)

// parseRange resolves a single RFC 9110 byte range against size. ok is
// false when the range cannot be satisfied.
func parseRange(h string, size int64) (from, to int64, ok bool) {
	m := rangeRe.FindStringSubmatch(h)
	if m == nil || (m[1] == "" && m[2] == "") {
		return 0, 0, false
	}
	if m[1] == "" { // suffix range: the last n bytes
		n, err := strconv.ParseInt(m[2], 10, 64)
		if err != nil || n == 0 || size == 0 {
			return 0, 0, false
		}
		return max(size-n, 0), size - 1, true
	}
	from, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil || from >= size {
		return 0, 0, false
	}
	to = size - 1
	if m[2] != "" {
		t, err := strconv.ParseInt(m[2], 10, 64)
		if err != nil || t < from {
			return 0, 0, false
		}
		to = min(t, size-1)
	}
	return from, to, true
}

// ReplayRecording serves GET /recordings/{id}/stream for the player. Every
// request needs a live replay token for this recording and caller: a
// missing or malformed header gets 400, any other refused token 403
// replay_token_invalid. The audited start (admin.replay,
// FR-REC-04) is StartRecordingReplay; stream requests write no audit entry except an integrity failure.
// Each request verifies the chunks it returns; an integrity failure returns
// 409 (or ends a body already started) and is logged and audited.
func (s *Service) ReplayRecording(ctx context.Context, req adminapi.ReplayRecordingRequestObject) (adminapi.ReplayRecordingResponseObject, error) {
	// Every stream request carries a replay token; the audited start is
	// POST /recordings/{id}:replay, so stream requests write no audit entry (integrity failures aside).
	if !replayTokenRe.MatchString(req.Params.ZerorayReplayToken) {
		return replayTokenMalformed(), nil
	}
	ok, err := s.checkReplayToken(ctx, req.Id.String(), req.Params.ZerorayReplayToken)
	if err != nil {
		return nil, err
	}
	if !ok {
		return replayTokenInvalid(), nil
	}
	r, err := s.get(ctx, req.Id.String())
	if err != nil {
		return nil, err
	}
	if r == nil || r.Deleting {
		return adminapi.ReplayRecording404ApplicationProblemPlusJSONResponse{
			NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(
				problemOf(problem.KindNotFound, "No such recording.")),
		}, nil
	}
	conflict := func(detail string) adminapi.ReplayRecordingResponseObject {
		return adminapi.ReplayRecording409ApplicationProblemPlusJSONResponse{
			ConflictApplicationProblemPlusJSONResponse: adminapi.ConflictApplicationProblemPlusJSONResponse(
				problemOf(problem.KindConflict, detail)),
		}
	}
	if r.State == "recording" {
		return conflict("The recording is still being written."), nil
	}
	started := s.now()
	chunks, size, err := s.checkAnchor(ctx, r)
	if err != nil && !errors.Is(err, ErrIntegrity) {
		return nil, err
	}
	rangeHdr := ""
	if req.Params.Range != nil {
		rangeHdr = *req.Params.Range
	}
	from, to := int64(0), size-1
	if err == nil && rangeHdr != "" {
		var ok bool
		if from, to, ok = parseRange(rangeHdr, size); !ok {
			return adminapi.ReplayRecording416ApplicationProblemPlusJSONResponse{
				RangeNotSatisfiableApplicationProblemPlusJSONResponse: adminapi.RangeNotSatisfiableApplicationProblemPlusJSONResponse(
					rangeProblem("The requested range is outside the recording.")),
			}, nil
		}
	}
	var key []byte
	if err == nil {
		key, chunks, size, err = s.prepare(ctx, r, from, to)
	}
	if errors.Is(err, ErrIntegrity) {
		if aerr := s.streamIntegrityFailed(ctx, r.ID, started); aerr != nil {
			return nil, aerr
		}
		return conflict("The recording failed its integrity check."), nil
	}
	if err != nil {
		return nil, err
	}
	body := &fileReader{ctx: ctx, s: s, r: r, key: key, chunks: chunks, pos: from, end: to}
	accept := "bytes"
	if rangeHdr == "" {
		// The whole file was checked before the body starts.
		s.storeCheck(ctx, r.ID, true, started)
		n := int(size)
		return adminapi.ReplayRecording200ApplicationoctetStreamResponse{
			Body: body, ContentLength: size,
			Headers: adminapi.ReplayRecording200ResponseHeaders{AcceptRanges: &accept, ContentLength: &n},
		}, nil
	}
	cr := fmt.Sprintf("bytes %d-%d/%d", from, to, size)
	return adminapi.ReplayRecording206ApplicationoctetStreamResponse{
		Body: body, ContentLength: to - from + 1,
		Headers: adminapi.ReplayRecording206ResponseHeaders{AcceptRanges: &accept, ContentRange: &cr},
	}, nil
}

// ExportRecording serves POST /recordings/{id}:export: the whole verified
// file as a download, audited as admin.export (FR-REC-04).
func (s *Service) ExportRecording(ctx context.Context, req adminapi.ExportRecordingRequestObject) (adminapi.ExportRecordingResponseObject, error) {
	r, err := s.get(ctx, req.Id.String())
	if err != nil {
		return nil, err
	}
	if r == nil {
		return adminapi.ExportRecording404ApplicationProblemPlusJSONResponse{
			NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(
				problemOf(problem.KindNotFound, "No such recording.")),
		}, nil
	}
	conflict := func(detail string) adminapi.ExportRecordingResponseObject {
		return adminapi.ExportRecording409ApplicationProblemPlusJSONResponse{
			ConflictApplicationProblemPlusJSONResponse: adminapi.ConflictApplicationProblemPlusJSONResponse(
				problemOf(problem.KindConflict, detail)),
		}
	}
	if r.State == "recording" {
		return conflict("The recording is still being written."), nil
	}
	started := s.now()
	key, chunks, size, err := s.prepare(ctx, r, 0, -1)
	if errors.Is(err, ErrIntegrity) {
		s.integrityFailed(ctx, r.ID, started) // counted even when the audit write fails
		if aerr := s.emit(ctx, s.adminEvent(ctx, "export", r.ID, map[string]any{"error": "integrity_check_failed"}, false)); aerr != nil {
			return nil, fmt.Errorf("recordings: audit export: %w", aerr)
		}
		return conflict("The recording failed its integrity check."), nil
	}
	if err != nil {
		return nil, err
	}
	s.storeCheck(ctx, r.ID, true, started)
	if err := s.emit(ctx, s.adminEvent(ctx, "export", r.ID, map[string]any{}, true)); err != nil {
		return nil, fmt.Errorf("recordings: audit export: %w", err)
	}
	disp := `attachment; filename="` + r.ID + `.guac"`
	n := int(size)
	return adminapi.ExportRecording200ApplicationoctetStreamResponse{
		Body:          &fileReader{ctx: ctx, s: s, r: r, key: key, chunks: chunks, pos: 0, end: size - 1},
		ContentLength: size,
		Headers:       adminapi.ExportRecording200ResponseHeaders{ContentDisposition: &disp, ContentLength: &n},
	}, nil
}

// DeleteExpired deletes the recordings whose retention ended, writing
// system.recording_delete for each before it removes the chunks, the index
// row and the wrapped key (FR-REC-03). Each recording is claimed with
// FOR UPDATE SKIP LOCKED, so replicas running the job do not delete or
// audit the same recording twice.
func (s *Service) DeleteExpired(ctx context.Context) error {
	var errs []error
	// First finish deletions claimed earlier and interrupted, by this or
	// another replica or by an Admin API request.
	rows, err := s.d.Pool.Query(ctx, `SELECT id::text, delete_event_id::text, delete_event FROM recordings
		WHERE delete_event_id IS NOT NULL ORDER BY retention_until NULLS LAST LIMIT 100`)
	if err != nil {
		return err
	}
	var claimed []pendingDelete
	for rows.Next() {
		var p pendingDelete
		if err := rows.Scan(&p.id, &p.eventID, &p.event); err != nil {
			rows.Close()
			return err
		}
		claimed = append(claimed, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, p := range claimed {
		if err := s.finishDelete(ctx, p); err != nil {
			errs = append(errs, fmt.Errorf("recording %s: %w", p.id, err))
		}
	}
	// Then claim and delete expired recordings one by one. A claimed row is
	// never picked again here, so a failing row does not block the others.
	for range 1000 {
		var id string
		err := s.d.Pool.QueryRow(ctx, `SELECT id::text FROM recordings WHERE retention_until <= $1
			AND delete_event_id IS NULL AND state <> 'recording' ORDER BY retention_until LIMIT 1`, s.now()).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			break
		}
		if err != nil {
			errs = append(errs, err)
			break
		}
		ev := audit.Event{
			ID: audit.NewEventID(), Time: s.now(), Class: audit.ClassSystem, Action: "recording_delete",
			Outcome: audit.OutcomeSuccess, Actor: audit.Actor{Type: "system", ID: "recording-retention-job"},
			Target: &audit.Target{Type: "recording", ID: id}, Component: audit.ComponentControlPlane,
			Details: map[string]any{"reason": "retention"},
		}
		p, err := s.claimDelete(ctx, id, ev, true)
		if err != nil {
			errs = append(errs, err)
			break
		}
		if p == nil {
			continue // another deleter claimed it
		}
		if err := s.finishDelete(ctx, *p); err != nil {
			errs = append(errs, fmt.Errorf("recording %s: %w", id, err))
		}
	}
	return errors.Join(errs...)
}
