package recordings

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

// ReplayTokenTTL is the lifetime of a replay token (IF-1
// startRecordingReplay: at most 1 hour).
const ReplayTokenTTL = time.Hour

var replayTokenRe = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

func replayTokenInvalid() adminapi.ReplayRecording403ApplicationProblemPlusJSONResponse {
	detail := "A valid replay token from POST /recordings/{id}:replay for this recording and caller is required."
	code := "replay_token_invalid"
	return adminapi.ReplayRecording403ApplicationProblemPlusJSONResponse{
		ForbiddenApplicationProblemPlusJSONResponse: adminapi.ForbiddenApplicationProblemPlusJSONResponse(adminapi.Problem{
			Type: "urn:zeroray:problem:" + problem.KindPermissionDenied.TypeName(), Title: problem.KindPermissionDenied.Title(),
			Status: 403, Detail: &detail, Code: &code,
		}),
	}
}

func replayTokenMalformed() adminapi.ReplayRecording400ApplicationProblemPlusJSONResponse {
	return adminapi.ReplayRecording400ApplicationProblemPlusJSONResponse{
		BadRequestApplicationProblemPlusJSONResponse: adminapi.BadRequestApplicationProblemPlusJSONResponse(
			problemOf(problem.KindInvalidArgument, "The Zeroray-Replay-Token header is missing or malformed.")),
	}
}

// StartRecordingReplay serves POST /recordings/{id}:replay (FR-REC-04): it
// checks the recording end to end, writes admin.replay with a new
// replay_id and returns a replay token for GET /recordings/{id}/stream. The
// token is stored only as its SHA-256, bound to the recording and the
// caller (principal and admin session), and valid for ReplayTokenTTL.
func (s *Service) StartRecordingReplay(ctx context.Context, req adminapi.StartRecordingReplayRequestObject) (adminapi.StartRecordingReplayResponseObject, error) {
	p, ok := contracts.PrincipalFromContext(ctx)
	if !ok || p.ID == "" {
		return adminapi.StartRecordingReplay401ApplicationProblemPlusJSONResponse{
			UnauthorizedApplicationProblemPlusJSONResponse: adminapi.UnauthorizedApplicationProblemPlusJSONResponse(
				problemOf(problem.KindUnauthenticated, "Authentication required.")),
		}, nil
	}
	r, err := s.get(ctx, req.Id.String())
	if err != nil {
		return nil, err
	}
	// A failed start issues no token and no replay_id and is audited as
	// admin.replay with outcome failure (api/spec/recording.md section 6).
	failed := func(target, reason string) error {
		if err := s.emit(ctx, s.adminEvent(ctx, "replay", target, map[string]any{"error": reason}, false)); err != nil {
			return fmt.Errorf("recordings: audit replay: %w", err)
		}
		return nil
	}
	if r == nil || r.Deleting {
		// Recording IDs are UUIDv7 (IF-8 resource_id); another UUID cannot
		// name a recording and has no valid audit target.
		if req.Id.Version() == 7 {
			if err := failed(req.Id.String(), "not_found"); err != nil {
				return nil, err
			}
		}
		return adminapi.StartRecordingReplay404ApplicationProblemPlusJSONResponse{
			NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(
				problemOf(problem.KindNotFound, "No such recording.")),
		}, nil
	}
	conflict := func(detail string) adminapi.StartRecordingReplayResponseObject {
		return adminapi.StartRecordingReplay409ApplicationProblemPlusJSONResponse{
			ConflictApplicationProblemPlusJSONResponse: adminapi.ConflictApplicationProblemPlusJSONResponse(
				problemOf(problem.KindConflict, detail)),
		}
	}
	if r.State == "recording" {
		if err := failed(r.ID, "recording_in_progress"); err != nil {
			return nil, err
		}
		return conflict("The recording is still being written."), nil
	}
	// A playback start checks every chunk against the anchored hash list.
	started := s.now()
	if _, _, err = s.checkAnchor(ctx, r); err == nil {
		_, _, _, err = s.prepare(ctx, r, 0, -1)
	}
	if errors.Is(err, ErrIntegrity) {
		// Counted first, so a failure is counted even when the audit write
		// fails.
		s.integrityFailed(ctx, r.ID, started)
		if aerr := failed(r.ID, "integrity_check_failed"); aerr != nil {
			return nil, aerr
		}
		return conflict("The recording failed its integrity check."), nil
	}
	if err != nil {
		return nil, err
	}
	s.storeCheck(ctx, r.ID, true, started)
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, fmt.Errorf("recordings: replay token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	replayID := audit.NewEventID()
	sum := sha256.Sum256([]byte(token))
	now := s.now()
	expires := now.Add(ReplayTokenTTL)
	// Audited first: a token never exists without its admin.replay entry.
	if err := s.emit(ctx, s.adminEvent(ctx, "replay", r.ID, map[string]any{"replay_id": replayID}, true)); err != nil {
		return nil, fmt.Errorf("recordings: audit replay: %w", err)
	}
	if _, err := s.d.Pool.Exec(ctx, `INSERT INTO recording_replay_tokens (token_hash, replay_id, recording_id,
		principal_type, principal_id, session_id, expires_at, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		sum[:], replayID, r.ID, string(p.Type), p.ID, p.SessionID, expires, now); err != nil {
		return nil, fmt.Errorf("recordings: store replay token: %w", err)
	}
	return adminapi.StartRecordingReplay201JSONResponse{ReplayId: uuid.MustParse(replayID), Token: token, ExpiresAt: expires.UTC()}, nil
}

// checkReplayToken reports whether token (already checked against
// replayTokenRe) is a live replay token for recording id and the calling
// principal. It never reveals why a token was
// refused.
func (s *Service) checkReplayToken(ctx context.Context, id, token string) (bool, error) {
	p, ok := contracts.PrincipalFromContext(ctx)
	if !ok || p.ID == "" {
		return false, nil
	}
	sum := sha256.Sum256([]byte(token))
	var recID, ptype, pid, session string
	var expires time.Time
	err := s.d.Pool.QueryRow(ctx, `SELECT recording_id::text, principal_type, principal_id, session_id, expires_at
		FROM recording_replay_tokens WHERE token_hash = $1`, sum[:]).Scan(&recID, &ptype, &pid, &session, &expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("recordings: replay token: %w", err)
	}
	same := func(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
	return recID == id && same(ptype, string(p.Type)) && same(pid, p.ID) && same(session, p.SessionID) &&
		s.now().Before(expires), nil
}

// DeleteExpiredReplayTokens removes replay tokens past their expiry.
func (s *Service) DeleteExpiredReplayTokens(ctx context.Context) error {
	_, err := s.d.Pool.Exec(ctx, `DELETE FROM recording_replay_tokens WHERE expires_at <= $1`, s.now())
	return err
}
