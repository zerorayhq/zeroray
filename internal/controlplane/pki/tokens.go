package pki

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

// Token kinds (ADR-0005 decision 7).
const (
	TokenKindRay       = "ray"
	TokenKindDataPlane = "dataplane"
)

// tokenPrefix marks ZeroRay enrollment tokens so secret scanners can find
// leaked ones; the rest is 256 bits from the OS random source (section 8.2).
const tokenPrefix = "oset_"

// enrollmentToken is a row of enrollment_tokens.
type enrollmentToken struct {
	ID          uuid.UUID
	Kind        string
	RayGroupID  *uuid.UUID
	Description string
	ExpiresAt   time.Time
	UsedAt      *time.Time
	UsedBy      *uuid.UUID
	UseCount    int
	RevokedAt   *time.Time
	CreatedAt   time.Time
	CreatedBy   string
	// CAFingerprints are the IF-1 ca_fingerprints recorded at creation
	// (ADR-0094); nil on tokens created before.
	CAFingerprints []string
}

// state is the IF-1 token state: revoked takes precedence, used applies to
// ray tokens only (a data plane token stays active across joins).
func (t enrollmentToken) state(now time.Time) string {
	switch {
	case t.RevokedAt != nil:
		return "revoked"
	case t.Kind == TokenKindRay && t.UsedAt != nil:
		return "used"
	case !now.Before(t.ExpiresAt):
		return "expired"
	default:
		return "active"
	}
}

// #nosec G101 -- column names, not a credential.
const tokenColumns = `id, kind, ray_group_id, description, expires_at, used_at, used_by, use_count, revoked_at, created_at, created_by, ca_fingerprints`

func scanToken(row pgx.Row) (enrollmentToken, error) {
	var t enrollmentToken
	err := row.Scan(&t.ID, &t.Kind, &t.RayGroupID, &t.Description, &t.ExpiresAt, &t.UsedAt, &t.UsedBy, &t.UseCount, &t.RevokedAt, &t.CreatedAt, &t.CreatedBy, &t.CAFingerprints)
	return t, err
}

func hashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// createToken stores a new token and returns it with its secret, which is
// shown once and never stored (only its SHA-256 is).
func (s *Service) createToken(ctx context.Context, kind string, groupID *uuid.UUID, description string, lifetime time.Duration, createdBy string) (enrollmentToken, string, error) {
	switch kind {
	case TokenKindRay:
		if lifetime < MinTokenLifetime || lifetime > MaxRayTokenLifetime {
			return enrollmentToken{}, "", errTokenLifetime("expires_in_seconds must be between 300 and 86400 for kind ray.")
		}
		if groupID == nil {
			return enrollmentToken{}, "", &problem.Error{Kind: problem.KindInvalidArgument, Type: "validation-failed", Code: "ray_group_required",
				Detail: "ray_group_id is required for kind ray."}
		}
		if s.groups != nil {
			if _, err := s.groups.GetRayGroup(ctx, groupID.String()); errors.Is(err, contracts.ErrNotFound) {
				return enrollmentToken{}, "", &problem.Error{Kind: problem.KindInvalidArgument, Type: "validation-failed", Code: "unknown_ray_group",
					Detail: "ray_group_id names no ray group."}
			} else if err != nil {
				return enrollmentToken{}, "", err
			}
		}
	case TokenKindDataPlane:
		if lifetime < MinTokenLifetime || lifetime > MaxDataPlaneTokenLifetime {
			return enrollmentToken{}, "", errTokenLifetime("expires_in_seconds must be between 300 and 31536000 for kind dataplane.")
		}
		if groupID != nil {
			return enrollmentToken{}, "", &problem.Error{Kind: problem.KindInvalidArgument, Type: "validation-failed", Code: "ray_group_not_allowed",
				Detail: "ray_group_id must be null for kind dataplane."}
		}
	default:
		return enrollmentToken{}, "", problem.New(problem.KindInvalidArgument, "kind must be ray or dataplane")
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return enrollmentToken{}, "", err
	}
	secret := tokenPrefix + base64.RawURLEncoding.EncodeToString(raw)
	// The roots that may issue the token's certificate while it is valid
	// (ADR-0094 decision 1): a ray pins them, a data plane token's first one
	// is the join pin.
	fps, err := s.tokenFingerprints(ctx)
	if err != nil {
		return enrollmentToken{}, "", err
	}
	var fpCol []string
	if len(fps) > 0 {
		fpCol = fps
	}
	id, err := newID()
	if err != nil {
		return enrollmentToken{}, "", err
	}
	now := s.now().UTC().Truncate(time.Millisecond)
	t, err := scanToken(s.db.QueryRow(ctx, `INSERT INTO enrollment_tokens
		(id, kind, ray_group_id, description, token_sha256, expires_at, created_at, created_by, ca_fingerprints)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING `+tokenColumns,
		id, kind, groupID, description, hashToken(secret), now.Add(lifetime), now, createdBy, fpCol))
	if err != nil {
		return enrollmentToken{}, "", err
	}
	return t, secret, nil
}

// tokenRejection explains internally why a token was refused. Callers
// answer every rejection with the same errInvalidToken and put the reason
// only into the audit event.
type tokenRejection struct {
	reason string // unknown, expired, used, revoked, wrong_kind, unknown_ray_group
	token  *enrollmentToken
}

func (r *tokenRejection) Error() string { return "pki: token rejected: " + r.reason }

// checkToken validates a token of kind without consuming it. With tx it
// locks the row for update. Ray tokens are single use; data plane
// tokens are reusable until they expire or are revoked (section 5.13).
func (s *Service) checkToken(ctx context.Context, q pgx.Tx, secret, kind string) (enrollmentToken, error) {
	if !strings.HasPrefix(secret, tokenPrefix) || len(secret) > 256 {
		return enrollmentToken{}, &tokenRejection{reason: "unknown"}
	}
	query := `SELECT ` + tokenColumns + ` FROM enrollment_tokens WHERE token_sha256 = $1`
	var row pgx.Row
	if q != nil {
		row = q.QueryRow(ctx, query+` FOR UPDATE`, hashToken(secret))
	} else {
		row = s.db.QueryRow(ctx, query, hashToken(secret))
	}
	t, err := scanToken(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return enrollmentToken{}, &tokenRejection{reason: "unknown"}
	}
	if err != nil {
		return enrollmentToken{}, err
	}
	switch {
	case t.RevokedAt != nil:
		return t, &tokenRejection{reason: "revoked", token: &t}
	case t.Kind == TokenKindRay && t.UsedAt != nil:
		return t, &tokenRejection{reason: "used", token: &t}
	case !s.now().Before(t.ExpiresAt):
		return t, &tokenRejection{reason: "expired", token: &t}
	case t.Kind != kind:
		return t, &tokenRejection{reason: "wrong_kind", token: &t}
	}
	// The group is looked up only outside a transaction: callers check the
	// token once without one first, and a lookup that needs another pool
	// connection while the row lock is held could exhaust the pool.
	if kind == TokenKindRay && s.groups != nil && q == nil {
		// The group may have been deleted after the token was created.
		if _, err := s.groups.GetRayGroup(ctx, t.RayGroupID.String()); errors.Is(err, contracts.ErrNotFound) {
			return t, &tokenRejection{reason: "unknown_ray_group", token: &t}
		} else if err != nil {
			return t, err
		}
	}
	return t, nil
}

// markTokenUsed consumes a ray token checked with checkToken in the
// same tx.
func markTokenUsed(ctx context.Context, tx pgx.Tx, tokenID, usedBy uuid.UUID, at time.Time) error {
	tag, err := tx.Exec(ctx, `UPDATE enrollment_tokens SET used_at = $2, used_by = $3, use_count = 1
		WHERE id = $1 AND used_at IS NULL AND revoked_at IS NULL`, tokenID, at, usedBy)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return &tokenRejection{reason: "used"}
	}
	return nil
}

// recordJoin counts a join with a reusable data plane token checked with
// checkToken in the same tx; used_at and used_by name the latest join.
func recordJoin(ctx context.Context, tx pgx.Tx, tokenID, replica uuid.UUID, at time.Time) error {
	tag, err := tx.Exec(ctx, `UPDATE enrollment_tokens SET used_at = $2, used_by = $3, use_count = use_count + 1
		WHERE id = $1 AND revoked_at IS NULL`, tokenID, at, replica)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return &tokenRejection{reason: "revoked"}
	}
	return nil
}

func (s *Service) getToken(ctx context.Context, id uuid.UUID) (enrollmentToken, error) {
	t, err := scanToken(s.db.QueryRow(ctx, `SELECT `+tokenColumns+` FROM enrollment_tokens WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return t, problem.New(problem.KindNotFound, "enrollment token not found")
	}
	return t, err
}

// listTokens returns tokens newest first; the cursor is the last ID seen.
func (s *Service) listTokens(ctx context.Context, cursor string, limit int) ([]enrollmentToken, string, error) {
	limit = clampLimit(limit)
	after, err := parseCursor(cursor)
	if err != nil {
		return nil, "", err
	}
	rows, err := s.db.Query(ctx, `SELECT `+tokenColumns+` FROM enrollment_tokens
		WHERE ($1::uuid IS NULL OR id < $1) ORDER BY id DESC LIMIT $2`, after, limit+1)
	if err != nil {
		return nil, "", err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (enrollmentToken, error) { return scanToken(r) })
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(out) > limit {
		out = out[:limit]
		next = out[limit-1].ID.String()
	}
	return out, next, nil
}

// deleteToken revokes a token (IF-1 deleteEnrollmentToken): it is refused
// from then on and stays listed until pruned. Replicas that joined with a
// data plane token keep their certificates. A used ray token cannot
// be revoked (409 token_used); revoking a revoked token succeeds again.
func (s *Service) deleteToken(ctx context.Context, id uuid.UUID) error {
	t, err := s.getToken(ctx, id)
	if err != nil {
		return err
	}
	if t.RevokedAt != nil {
		return nil
	}
	if t.Kind == TokenKindRay && t.UsedAt != nil {
		return errTokenUsed("A used ray token cannot be deleted; it is removed after it expires.")
	}
	tag, err := s.db.Exec(ctx, `UPDATE enrollment_tokens SET revoked_at = $2
		WHERE id = $1 AND revoked_at IS NULL AND NOT (kind = 'ray' AND used_at IS NOT NULL)`, id, s.now())
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		// A concurrent request revoked or used it meanwhile.
		t, err := s.getToken(ctx, id)
		if err != nil {
			return err
		}
		if t.RevokedAt == nil {
			return errTokenUsed("The token was used meanwhile.")
		}
	}
	return nil
}

func errTokenUsed(detail string) error {
	return &problem.Error{Kind: problem.KindConflict, Code: "token_used", Detail: detail}
}

func errTokenLifetime(detail string) error {
	return &problem.Error{Kind: problem.KindInvalidArgument, Code: "invalid_lifetime", Detail: detail}
}

// PruneTokens deletes tokens that expired more than retention ago. Used
// tokens stay listed until they expire (IF-1 deleteEnrollmentToken); the
// retention keeps them visible a little longer for the administrator.
func (s *Service) PruneTokens(ctx context.Context, retention time.Duration) (int64, error) {
	tag, err := s.db.Exec(ctx, `DELETE FROM enrollment_tokens WHERE expires_at < $1`, s.now().Add(-retention))
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

func clampLimit(limit int) int {
	if limit <= 0 {
		return 50
	}
	if limit > 200 {
		return 200
	}
	return limit
}

func parseCursor(cursor string) (*uuid.UUID, error) {
	if cursor == "" {
		return nil, nil
	}
	id, err := uuid.Parse(cursor)
	if err != nil || id.Version() != 7 {
		return nil, &problem.Error{Kind: problem.KindInvalidArgument, Code: "invalid_cursor", Detail: "cursor is not valid"}
	}
	return &id, nil
}
