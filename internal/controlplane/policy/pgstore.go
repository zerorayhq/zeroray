package policy

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/policy/grant"
)

// PGStore is the PostgreSQL Store over the tables of the WS3 migrations
// in db/migrations/ws3 (0004, 0006, 0011, 0015).
type PGStore struct {
	Pool *pgxpool.Pool
}

var _ Store = (*PGStore)(nil)

func notFoundIf(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return contracts.ErrNotFound
	}
	return err
}

// foreignKeyNotFound maps a foreign key violation (a deleted webhook
// endpoint) to contracts.ErrNotFound.
func foreignKeyNotFound(err error) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23503" {
		return contracts.ErrNotFound
	}
	return err
}

func isUnique(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}

const policySelect = `SELECT p.id::text, p.name, p.description, p.kind, p.enabled, p.current_version, p.revision,
	v.document::text, p.created_at, p.updated_at, p.updated_by, p.managed_by_tool, p.managed_by_id
	FROM policies p JOIN policy_versions v ON v.policy_id = p.id AND v.version = p.current_version`

func scanPolicy(row pgx.Row) (PolicyRecord, error) {
	var p PolicyRecord
	var doc string
	var mbTool, mbID *string
	err := row.Scan(&p.ID, &p.Name, &p.Description, &p.Kind, &p.Enabled, &p.Version, &p.Revision, &doc, &p.CreatedAt, &p.UpdatedAt, &p.UpdatedBy,
		&mbTool, &mbID)
	p.Document = []byte(doc)
	if mbTool != nil {
		p.ManagedBy = &ManagedBy{Tool: *mbTool, ID: mbID}
	}
	return p, err
}

// managedByColumns returns the values of managed_by_tool and managed_by_id.
func managedByColumns(m *ManagedBy) (tool, id *string) {
	if m == nil {
		return nil, nil
	}
	return &m.Tool, m.ID
}

// GetPolicy implements Store.
func (s *PGStore) GetPolicy(ctx context.Context, id string) (PolicyRecord, error) {
	if !resourceIDPattern.MatchString(id) {
		return PolicyRecord{}, contracts.ErrNotFound
	}
	p, err := scanPolicy(s.Pool.QueryRow(ctx, policySelect+` WHERE p.id = $1`, id))
	return p, notFoundIf(err)
}

// applicationPolicy reads the policy currently assigned to an application
// (applications.policy_id, WS1's table), so that the PDP can read it
// concurrently with the application itself (ADR-0089 decision 6). The
// caller uses it only when its ID is the one of the application it read;
// ErrNotFound when the application has no policy.
func (s *PGStore) applicationPolicy(ctx context.Context, appID string) (PolicyRecord, error) {
	if !resourceIDPattern.MatchString(appID) {
		return PolicyRecord{}, contracts.ErrNotFound
	}
	p, err := scanPolicy(s.Pool.QueryRow(ctx, policySelect+` JOIN applications a ON a.policy_id = p.id WHERE a.id = $1`, appID))
	return p, notFoundIf(err)
}

// ListPolicies implements Store.
func (s *PGStore) ListPolicies(ctx context.Context, f PolicyFilter, after string, limit int) ([]PolicyRecord, error) {
	rows, err := s.Pool.Query(ctx, policySelect+`
		WHERE ($1 = '' OR p.id::text > $1) AND ($2 = '' OR p.kind = $2)
		  AND ($3 = '' OR strpos(lower(p.name), lower($3)) > 0)
		  AND ($5::text IS NULL OR p.managed_by_tool = $5)
		  AND ($6::text IS NULL OR p.managed_by_id = $6)
		ORDER BY p.id LIMIT $4`, after, f.Kind, f.Query, limit, f.ManagedByTool, f.ManagedByID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PolicyRecord
	for rows.Next() {
		p, err := scanPolicy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// CreatePolicy implements Store.
func (s *PGStore) CreatePolicy(ctx context.Context, p PolicyRecord) error {
	mbTool, mbID := managedByColumns(p.ManagedBy)
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO policies (id, name, description, kind, enabled, current_version, revision, created_at, updated_at, updated_by,
			managed_by_tool, managed_by_id)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
			p.ID, p.Name, p.Description, p.Kind, p.Enabled, p.Version, p.Revision, p.CreatedAt, p.UpdatedAt, p.UpdatedBy, mbTool, mbID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO policy_versions (policy_id, version, document, created_at, created_by) VALUES ($1, $2, $3::jsonb, $4, $5)`,
			p.ID, p.Version, string(p.Document), p.UpdatedAt, p.UpdatedBy); err != nil {
			return err
		}
		return appendAdminAudit(ctx, tx)
	})
	if isUnique(err) {
		return ErrNameTaken
	}
	return err
}

// UpdatePolicy implements Store.
func (s *PGStore) UpdatePolicy(ctx context.Context, p PolicyRecord, newVersion bool, revs []RevocationRecord) error {
	mbTool, mbID := managedByColumns(p.ManagedBy)
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if newVersion {
			if _, err := tx.Exec(ctx, `INSERT INTO policy_versions (policy_id, version, document, created_at, created_by) VALUES ($1, $2, $3::jsonb, $4, $5)`,
				p.ID, p.Version, string(p.Document), p.UpdatedAt, p.UpdatedBy); err != nil {
				var pe *pgconn.PgError
				if errors.As(err, &pe) && pe.Code == "23503" {
					return contracts.ErrNotFound
				}
				if isUnique(err) {
					return ErrRevisionMismatch // a concurrent update took the version
				}
				return err
			}
		}
		tag, err := tx.Exec(ctx, `UPDATE policies SET name = $2, description = $3, enabled = $4, current_version = $5, revision = $6,
			updated_at = $7, updated_by = $8, managed_by_tool = $9, managed_by_id = $10 WHERE id = $1 AND revision = $6 - 1`,
			p.ID, p.Name, p.Description, p.Enabled, p.Version, p.Revision, p.UpdatedAt, p.UpdatedBy, mbTool, mbID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM policies WHERE id = $1)`, p.ID).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return contracts.ErrNotFound
			}
			return ErrRevisionMismatch
		}
		if err := appendAdminAudit(ctx, tx); err != nil {
			return err
		}
		// Last statements before the commit: revoked_at is the database
		// clock rounded up to a whole second plus the replica clock
		// allowance (api/spec/access-grant.md section 3).
		for _, r := range revs {
			if _, err := tx.Exec(ctx, `INSERT INTO revocations (kind, target, session_token_sha256, reason, revoked_at, keep_until)
				SELECT $1, $2, $3, $4, t, t + make_interval(secs => $5)
				FROM (SELECT date_trunc('second', clock_timestamp()) + make_interval(secs => 1 + $6) AS t) n`,
				r.Kind, r.Target, r.SessionTokenSHA256, r.Reason, grant.ScopeRetention.Seconds(), replicaClockAllowance.Seconds()); err != nil {
				return err
			}
		}
		return nil
	})
	if isUnique(err) {
		return ErrNameTaken
	}
	return err
}

// DeletePolicy implements Store.
func (s *PGStore) DeletePolicy(ctx context.Context, id string, revision int) error {
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM policies WHERE id = $1 AND revision = $2`, id, revision)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errNoRow
		}
		return appendAdminAudit(ctx, tx)
	})
	if errors.Is(err, errNoRow) {
		if _, err := s.GetPolicy(ctx, id); err != nil {
			return err
		}
		return ErrRevisionMismatch
	}
	return err
}

// errNoRow ends a conditional write's transaction when no row matched;
// the caller then tells a missing row from a revision mismatch.
var errNoRow = errors.New("policy: no row matched")

// ListPolicyVersions implements Store.
func (s *PGStore) ListPolicyVersions(ctx context.Context, id string, before, limit int) ([]PolicyVersionRecord, error) {
	if _, err := s.GetPolicy(ctx, id); err != nil {
		return nil, err
	}
	rows, err := s.Pool.Query(ctx, `SELECT version, document::text, created_at, created_by FROM policy_versions
		WHERE policy_id = $1 AND ($2 = 0 OR version < $2) ORDER BY version DESC LIMIT $3`, id, before, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PolicyVersionRecord
	for rows.Next() {
		v := PolicyVersionRecord{PolicyID: id}
		var doc string
		if err := rows.Scan(&v.Version, &doc, &v.CreatedAt, &v.CreatedBy); err != nil {
			return nil, err
		}
		v.Document = []byte(doc)
		out = append(out, v)
	}
	return out, rows.Err()
}

// GetPolicyVersion implements Store.
func (s *PGStore) GetPolicyVersion(ctx context.Context, id string, version int) (PolicyVersionRecord, error) {
	if !resourceIDPattern.MatchString(id) {
		return PolicyVersionRecord{}, contracts.ErrNotFound
	}
	v := PolicyVersionRecord{PolicyID: id, Version: version}
	var doc string
	err := s.Pool.QueryRow(ctx, `SELECT document::text, created_at, created_by FROM policy_versions WHERE policy_id = $1 AND version = $2`,
		id, version).Scan(&doc, &v.CreatedAt, &v.CreatedBy)
	v.Document = []byte(doc)
	return v, notFoundIf(err)
}

// PoliciesReferencing implements Store. References are found by parsing
// the current documents, which keeps the store free of a second copy of
// the reference graph; the number of policies is small (section 3.6).
func (s *PGStore) PoliciesReferencing(ctx context.Context, id string) ([]string, error) {
	rows, err := s.Pool.Query(ctx, `SELECT p.id::text, v.document::text FROM policies p
		JOIN policy_versions v ON v.policy_id = p.id AND v.version = p.current_version
		WHERE strpos(v.document::text, $1) > 0 ORDER BY p.id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var pid, doc string
		if err := rows.Scan(&pid, &doc); err != nil {
			return nil, err
		}
		for _, r := range documentRefs([]byte(doc)) {
			if r == id {
				out = append(out, pid)
				break
			}
		}
	}
	return out, rows.Err()
}

// Clock implements Store: the database clock.
func (s *PGStore) Clock(ctx context.Context) (time.Time, error) {
	var t time.Time
	err := s.Pool.QueryRow(ctx, `SELECT now()`).Scan(&t)
	return t, err
}

// InsertGrant implements Store. The recorded issued_at is a database clock
// reading, never g.IssuedAt, so it is comparable with other times the
// database stamps, such as an SSH host key pin reset (ADR-0050 decision
// 5): g.DecidedAt when set, else now() of the inserting transaction.
func (s *PGStore) InsertGrant(ctx context.Context, g GrantRecord) error {
	sql, args := s.insertGrantStatement(g)
	_, err := s.Pool.Exec(ctx, sql, args...)
	return err
}

// insertGrantStatement returns InsertGrant's statement, which the PDP
// runs in the transaction of the decision's audit event (ADR-0089
// decision 5).
func (s *PGStore) insertGrantStatement(g GrantRecord) (string, []any) {
	var idp, subject *string
	if g.IDPID != "" {
		idp, subject = &g.IDPID, &g.Subject
	}
	var decidedAt *time.Time
	if !g.DecidedAt.IsZero() {
		decidedAt = &g.DecidedAt
	}
	return `INSERT INTO access_grants (jti, session_id, user_id, application_id, ray_group_id, ctx, issued_at, expires_at,
		idp_id, subject) VALUES ($1, $2, $3, $4, $5, $6, COALESCE($10, now()), $7, $8, $9)`,
		[]any{g.JTI, g.SessionID, g.UserID, g.ApplicationID, g.RayGroupID, g.Ctx, g.ExpiresAt, idp, subject, decidedAt}
}

// GetGrant implements Store.
func (s *PGStore) GetGrant(ctx context.Context, jti string) (GrantRecord, error) {
	if !resourceIDPattern.MatchString(jti) {
		return GrantRecord{}, contracts.ErrNotFound
	}
	g := GrantRecord{JTI: jti}
	err := s.Pool.QueryRow(ctx, `SELECT session_id::text, user_id::text, application_id::text, ray_group_id::text, ctx, issued_at, expires_at
		FROM access_grants WHERE jti = $1`, jti).Scan(&g.SessionID, &g.UserID, &g.ApplicationID, &g.RayGroupID, &g.Ctx, &g.IssuedAt, &g.ExpiresAt)
	return g, notFoundIf(err)
}

const insertRevocationSQL = `INSERT INTO revocations (kind, target, session_token_sha256, reason, revoked_at, keep_until)
		VALUES ($1, $2, $3, $4, $5, $6)`

// InsertRevocation implements Store.
func (s *PGStore) InsertRevocation(ctx context.Context, r RevocationRecord) (uint64, error) {
	var seq int64
	err := s.Pool.QueryRow(ctx, insertRevocationSQL+` RETURNING sequence`,
		r.Kind, r.Target, r.SessionTokenSHA256, r.Reason, r.RevokedAt, r.KeepUntil).Scan(&seq)
	return sequence(seq), err
}

// ActiveRevocations implements Store.
func (s *PGStore) ActiveRevocations(ctx context.Context, now time.Time) ([]RevocationRecord, error) {
	rows, err := s.Pool.Query(ctx, `SELECT sequence, kind, target, session_token_sha256, reason, revoked_at, keep_until
		FROM revocations WHERE keep_until IS NULL OR keep_until > $1 ORDER BY sequence`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RevocationRecord
	for rows.Next() {
		var r RevocationRecord
		var seq int64
		if err := rows.Scan(&seq, &r.Kind, &r.Target, &r.SessionTokenSHA256, &r.Reason, &r.RevokedAt, &r.KeepUntil); err != nil {
			return nil, err
		}
		r.Sequence = sequence(seq)
		out = append(out, r)
	}
	return out, rows.Err()
}

// Prune implements Store.
func (s *PGStore) Prune(ctx context.Context, now time.Time) error {
	for _, q := range []string{
		`DELETE FROM access_grants WHERE expires_at < $1::timestamptz - interval '30 seconds'`,
		`DELETE FROM revocations WHERE keep_until IS NOT NULL AND keep_until <= $1`,
	} {
		if _, err := s.Pool.Exec(ctx, q, now); err != nil {
			return err
		}
	}
	return nil
}

// sequence converts a bigserial value, which is never negative, to a
// revocation sequence number.
func sequence(v int64) uint64 {
	if v < 0 {
		return 0
	}
	return uint64(v)
}
