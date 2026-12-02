package store

import (
	"context"

	"github.com/jackc/pgx/v5"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// Revocation is a pending application grant revocation (FR-POL-01,
// ADR-0024).
type Revocation struct {
	Seq           int64
	ApplicationID string
	Reason        edgev1.RevocationReason
}

// QueueRevocation records, in the caller's transaction, that the grants of
// an application must be revoked.
func QueueRevocation(ctx context.Context, q Querier, applicationID string, reason edgev1.RevocationReason) error {
	_, err := q.Exec(ctx, `INSERT INTO application_revocations (application_id, reason) VALUES ($1, $2)`, applicationID, int32(reason))
	return mapErr(err)
}

// PendingRevocations returns up to limit pending revocations with a
// sequence number above after, oldest first.
func PendingRevocations(ctx context.Context, q Querier, after int64, limit int) ([]Revocation, error) {
	rows, err := q.Query(ctx, `SELECT seq, application_id::text, reason FROM application_revocations WHERE seq > $1 ORDER BY seq LIMIT $2`, after, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Revocation, error) {
		var v Revocation
		var reason int32
		err := r.Scan(&v.Seq, &v.ApplicationID, &reason)
		v.Reason = edgev1.RevocationReason(reason)
		return v, err
	})
}

// DeleteRevocations removes exactly the completed revocations, for the
// same reason as DeleteAudit.
func DeleteRevocations(ctx context.Context, q Querier, seqs []int64) error {
	_, err := q.Exec(ctx, `DELETE FROM application_revocations WHERE seq = ANY($1)`, seqs)
	return err
}
