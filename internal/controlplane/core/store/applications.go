package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// Application is a row of the applications table.
type Application struct {
	ID          string
	Name        string
	Description *string
	Slug        string
	Protocol    string
	TargetHost  string
	TargetPort  int
	RayGroupID  string
	PolicyID    *string
	Enabled     bool
	// HTTPOptions and RemoteOptions are the non-secret option objects of
	// the Admin API representation as JSON; nil when absent.
	HTTPOptions   []byte
	RemoteOptions []byte
	// CredentialsSealed is the envelope-sealed RemoteCredentials message.
	CredentialsSealed []byte
	PasswordSet       bool
	PrivateKeySet     bool
	// SSHHostKeyResetAt is the last reset of the pinned SSH host key, from
	// the database clock (ADR-0050 decision 5); read only.
	SSHHostKeyResetAt time.Time
	// SSHHostKeyResetRevision is the configuration revision published with
	// the last pin reset or the creation (ADR-0050 decision 12); read only,
	// written by SetSSHHostKeyResetRevision.
	SSHHostKeyResetRevision uint64
	// ResetSSHHostKey makes UpdateApplication record a pin reset at
	// clock_timestamp(); never read back.
	ResetSSHHostKey bool
	// ManagedBy is the ownership marker (ADR-0085); nil when no tool
	// manages the application.
	ManagedBy *ManagedBy
	Version   int64
	CreatedAt time.Time
	UpdatedAt time.Time
}

const applicationColumns = `id::text, name, description, slug, protocol, target_host, target_port,
	ray_group_id::text, policy_id::text, enabled, http_options::text, remote_options::text,
	credentials_sealed, password_set, private_key_set, ssh_host_key_reset_at, ssh_host_key_reset_revision, managed_by_tool, managed_by_id, row_version, created_at, updated_at`

func scanApplication(row pgx.Row) (Application, error) {
	var a Application
	var httpOpts, remoteOpts, mbTool, mbID *string
	err := row.Scan(&a.ID, &a.Name, &a.Description, &a.Slug, &a.Protocol, &a.TargetHost, &a.TargetPort,
		&a.RayGroupID, &a.PolicyID, &a.Enabled, &httpOpts, &remoteOpts,
		&a.CredentialsSealed, &a.PasswordSet, &a.PrivateKeySet, &a.SSHHostKeyResetAt, &a.SSHHostKeyResetRevision,
		&mbTool, &mbID, &a.Version, &a.CreatedAt, &a.UpdatedAt)
	a.ManagedBy = scanManagedBy(mbTool, mbID)
	if httpOpts != nil {
		a.HTTPOptions = []byte(*httpOpts)
	}
	if remoteOpts != nil {
		a.RemoteOptions = []byte(*remoteOpts)
	}
	return a, mapErr(err)
}

func jsonArg(b []byte) any {
	if b == nil {
		return nil
	}
	return string(b)
}

// GetApplication returns one application; forUpdate locks the row.
func GetApplication(ctx context.Context, q Querier, id string, forUpdate bool) (Application, error) {
	if !ValidID(id) {
		return Application{}, ErrNotFound
	}
	sql := `SELECT ` + applicationColumns + ` FROM applications WHERE id = $1`
	if forUpdate {
		sql += ` FOR UPDATE`
	}
	return scanApplication(q.QueryRow(ctx, sql, id))
}

// GetApplicationWithClock is GetApplication (without a row lock) that
// also returns now() of the reading statement: a database clock reading
// taken before the statement reads the application, as a separate
// SELECT now() before it would be, in the same round trip (ADR-0050
// decision 5 as amended by ADR-0089 decision 3).
func GetApplicationWithClock(ctx context.Context, q Querier, id string) (Application, time.Time, error) {
	var at time.Time
	if !ValidID(id) {
		return Application{}, at, ErrNotFound
	}
	a, err := scanApplication(clockRow{Row: q.QueryRow(ctx, `SELECT now(), `+applicationColumns+` FROM applications WHERE id = $1`, id), at: &at})
	return a, at, err
}

// clockRow scans a leading now() column into at.
type clockRow struct {
	pgx.Row
	at *time.Time
}

func (r clockRow) Scan(dest ...any) error {
	return r.Row.Scan(append([]any{r.at}, dest...)...)
}

// ApplicationFilter narrows ListApplications.
type ApplicationFilter struct {
	Protocol   string
	RayGroupID string
	PolicyID   string
	Query      string
	ManagedBy  ManagedByFilter
}

// ListApplications returns one page of applications ordered by ID.
func ListApplications(ctx context.Context, q Querier, p Page, f ApplicationFilter) ([]Application, error) {
	rows, err := q.Query(ctx, `SELECT `+applicationColumns+` FROM applications
		WHERE id > $1
		  AND ($2 = '' OR protocol = $2)
		  AND ($3 = '' OR ray_group_id::text = $3)
		  AND ($4 = '' OR policy_id::text = $4)
		  AND ($5 = '' OR strpos(lower(name), lower($5)) > 0)
		  AND ($7::text IS NULL OR managed_by_tool = $7)
		  AND ($8::text IS NULL OR managed_by_id = $8)
		ORDER BY id LIMIT $6`,
		afterID(p), f.Protocol, f.RayGroupID, f.PolicyID, f.Query, p.Limit, f.ManagedBy.Tool, f.ManagedBy.ID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Application, error) { return scanApplication(r) })
}

// AllApplications returns every application ordered by ID, for the
// configuration snapshot.
func AllApplications(ctx context.Context, q Querier) ([]Application, error) {
	rows, err := q.Query(ctx, `SELECT `+applicationColumns+` FROM applications ORDER BY id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Application, error) { return scanApplication(r) })
}

// InsertApplication inserts a new application with version 1 and returns
// the stored row.
func InsertApplication(ctx context.Context, q Querier, a Application) (Application, error) {
	return scanApplication(q.QueryRow(ctx, `INSERT INTO applications
		(id, name, description, slug, protocol, target_host, target_port, ray_group_id, policy_id, enabled,
		 http_options, remote_options, credentials_sealed, password_set, private_key_set, managed_by_tool, managed_by_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::jsonb, $12::jsonb, $13, $14, $15, $16, $17)
		RETURNING `+applicationColumns,
		a.ID, a.Name, a.Description, a.Slug, a.Protocol, a.TargetHost, a.TargetPort, a.RayGroupID, a.PolicyID,
		a.Enabled, jsonArg(a.HTTPOptions), jsonArg(a.RemoteOptions), a.CredentialsSealed, a.PasswordSet, a.PrivateKeySet,
		a.ManagedBy.tool(), a.ManagedBy.id()))
}

// UpdateApplication writes every mutable column of a, increments the row
// version and returns the stored row. With a.ResetSSHHostKey it records a
// pin reset at clock_timestamp(), the time of the write rather than of the
// transaction's start, which shortens the window in which a grant issued
// during the transaction counts as later (ADR-0050).
func UpdateApplication(ctx context.Context, q Querier, a Application) (Application, error) {
	return scanApplication(q.QueryRow(ctx, `UPDATE applications SET
		name = $2, description = $3, slug = $4, protocol = $5, target_host = $6, target_port = $7,
		ray_group_id = $8, policy_id = $9, enabled = $10, http_options = $11::jsonb, remote_options = $12::jsonb,
		credentials_sealed = $13, password_set = $14, private_key_set = $15,
		ssh_host_key_reset_at = CASE WHEN $16 THEN clock_timestamp() ELSE ssh_host_key_reset_at END,
		managed_by_tool = $17, managed_by_id = $18,
		row_version = row_version + 1, updated_at = now()
		WHERE id = $1
		RETURNING `+applicationColumns,
		a.ID, a.Name, a.Description, a.Slug, a.Protocol, a.TargetHost, a.TargetPort, a.RayGroupID, a.PolicyID,
		a.Enabled, jsonArg(a.HTTPOptions), jsonArg(a.RemoteOptions), a.CredentialsSealed, a.PasswordSet, a.PrivateKeySet,
		a.ResetSSHHostKey, a.ManagedBy.tool(), a.ManagedBy.id()))
}

// DeleteApplication deletes an application.
func DeleteApplication(ctx context.Context, q Querier, id string) error {
	tag, err := q.Exec(ctx, `DELETE FROM applications WHERE id = $1`, id)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// CountApplicationsByGroup returns the number of applications per
// ray group.
func CountApplicationsByGroup(ctx context.Context, q Querier) (map[string]int, error) {
	rows, err := q.Query(ctx, `SELECT ray_group_id::text, count(*) FROM applications GROUP BY ray_group_id`)
	if err != nil {
		return nil, err
	}
	out := map[string]int{}
	for rows.Next() {
		var id string
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}

// SealedCredentials is the sealed credentials value of one application,
// for master key rotation.
type SealedCredentials struct {
	ApplicationID string
	Sealed        []byte
}

// credentialsKeyID extracts the master key ID from the envelope header of
// credentials_sealed (format byte 0x01, key ID length, key ID; see
// internal/platform/envelope), NULL when the value is malformed. The nested
// CASE keeps get_byte from reading past a short value.
const credentialsKeyID = `CASE WHEN length(credentials_sealed) < 2 THEN NULL
	ELSE CASE WHEN get_byte(credentials_sealed, 0) <> 1 OR length(credentials_sealed) < 2 + get_byte(credentials_sealed, 1) THEN NULL
	ELSE substring(credentials_sealed FROM 3 FOR get_byte(credentials_sealed, 1)) END END`

// ListSealedCredentials returns up to limit applications with sealed
// credentials whose ID sorts after after, in ID order (FR-CRT-04, #131).
func ListSealedCredentials(ctx context.Context, q Querier, after string, limit int) ([]SealedCredentials, error) {
	rows, err := q.Query(ctx, `SELECT id::text, credentials_sealed FROM applications
		WHERE credentials_sealed IS NOT NULL AND ($1 = '' OR id > $1::uuid) ORDER BY id LIMIT $2`, after, limit)
	if err != nil {
		return nil, mapErr(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (SealedCredentials, error) {
		var c SealedCredentials
		return c, r.Scan(&c.ApplicationID, &c.Sealed)
	})
	return out, mapErr(err)
}

// ReplaceSealedCredentials stores a re-wrapped credentials value if the
// row still holds old, and reports whether it did. A concurrent edit wins.
// The plaintext is unchanged, so the row version and the ETag stay as they
// are.
func ReplaceSealedCredentials(ctx context.Context, q Querier, applicationID string, old, sealed []byte) (bool, error) {
	tag, err := q.Exec(ctx, `UPDATE applications SET credentials_sealed = $3
		WHERE id = $1::uuid AND credentials_sealed = $2`, applicationID, old, sealed)
	if err != nil {
		return false, mapErr(err)
	}
	return tag.RowsAffected() == 1, nil
}

// CountCredentialsNotUnder counts the applications whose sealed
// credentials are not wrapped under the master key keyID, malformed values
// included.
func CountCredentialsNotUnder(ctx context.Context, q Querier, keyID string) (int, error) {
	var n int
	err := q.QueryRow(ctx, `SELECT count(*) FROM applications
		WHERE credentials_sealed IS NOT NULL AND (`+credentialsKeyID+`) IS DISTINCT FROM $1::bytea`, []byte(keyID)).Scan(&n)
	return n, mapErr(err)
}
