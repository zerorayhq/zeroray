package store

import (
	"context"
	"math"
	"time"
)

// PinSSHHostKey stores pin (the Admin API representation of the key, as
// JSON) as the application's ssh_host_key if, and only if, no key is
// pinned, the application is still an SSH application of group, and its
// last pin reset is before grantIssuedAt (ADR-0050 decision 5) and, when
// configRevision is not 0, was published at or below configRevision
// (decision 12). The write is conditional, so the first valid report wins
// across control plane replicas. It reports whether it pinned.
func PinSSHHostKey(ctx context.Context, q Querier, applicationID, group string, pin []byte, grantIssuedAt time.Time, configRevision uint64) (bool, error) {
	if !ValidID(applicationID) || !ValidID(group) {
		return false, nil
	}
	tag, err := q.Exec(ctx, `UPDATE applications SET
		remote_options = jsonb_set(coalesce(remote_options, '{}'::jsonb), '{ssh_host_key}', $3::jsonb),
		row_version = row_version + 1, updated_at = now()
		WHERE id = $1 AND ray_group_id = $2 AND protocol = 'ssh'
		  AND coalesce(remote_options -> 'ssh_host_key', 'null'::jsonb) = 'null'::jsonb
		  AND ssh_host_key_reset_at < $4
		  AND ($5::bigint = 0 OR ssh_host_key_reset_revision <= $5::bigint)`,
		applicationID, group, string(pin), grantIssuedAt, revisionArg(configRevision))
	if err != nil {
		return false, mapErr(err)
	}
	return tag.RowsAffected() == 1, nil
}

// revisionArg is a configuration revision as a bigint parameter. A value
// above the bigint range (only a forged or broken report carries one) is
// capped, which compares the same against every stored revision.
func revisionArg(rev uint64) int64 {
	if rev > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(rev)
}

// SetSSHHostKeyResetRevision records rev, the configuration revision the
// calling transaction published (BumpRevision), as the application's pin
// reset revision (ADR-0050 decision 12). The transaction that creates an
// application or records a pin reset calls it after BumpRevision. The row
// version stays as it is: the value is not part of the Admin API
// representation.
func SetSSHHostKeyResetRevision(ctx context.Context, q Querier, applicationID string, rev uint64) error {
	if !ValidID(applicationID) {
		return ErrNotFound
	}
	tag, err := q.Exec(ctx, `UPDATE applications SET ssh_host_key_reset_revision = $2 WHERE id = $1`,
		applicationID, revisionArg(rev))
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// SSHHostKeyMismatchInterval is the minimum gap between two
// system.host_key_mismatch events detected by reports for one application
// (ADR-0050 decision 6).
const SSHHostKeyMismatchInterval = 10 * time.Minute

// ClaimSSHHostKeyMismatchAudit reports whether a mismatch detected by a
// report may be audited now for the application, and records it if so: at
// most one per SSHHostKeyMismatchInterval across control plane replicas.
func ClaimSSHHostKeyMismatchAudit(ctx context.Context, q Querier, applicationID string) (bool, error) {
	if !ValidID(applicationID) {
		return false, nil
	}
	tag, err := q.Exec(ctx, `UPDATE applications SET ssh_host_key_mismatch_audited_at = now()
		WHERE id = $1 AND (ssh_host_key_mismatch_audited_at IS NULL
		   OR ssh_host_key_mismatch_audited_at <= now() - make_interval(secs => $2::double precision))`,
		applicationID, SSHHostKeyMismatchInterval.Seconds())
	if err != nil {
		return false, mapErr(err)
	}
	return tag.RowsAffected() == 1, nil
}
