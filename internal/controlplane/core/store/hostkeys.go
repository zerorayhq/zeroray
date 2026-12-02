package store

import (
	"context"
	"time"
)

// PinSSHHostKey stores pin (the Admin API representation of the key, as
// JSON) as the application's ssh_host_key if, and only if, no key is
// pinned, the application is still an SSH application of group, and its
// last pin reset is before grantIssuedAt (ADR-0050 decision 5). The write
// is conditional, so the first valid report wins across control plane
// replicas. It reports whether it pinned.
func PinSSHHostKey(ctx context.Context, q Querier, applicationID, group string, pin []byte, grantIssuedAt time.Time) (bool, error) {
	if !ValidID(applicationID) || !ValidID(group) {
		return false, nil
	}
	tag, err := q.Exec(ctx, `UPDATE applications SET
		remote_options = jsonb_set(coalesce(remote_options, '{}'::jsonb), '{ssh_host_key}', $3::jsonb),
		row_version = row_version + 1, updated_at = now()
		WHERE id = $1 AND ray_group_id = $2 AND protocol = 'ssh'
		  AND coalesce(remote_options -> 'ssh_host_key', 'null'::jsonb) = 'null'::jsonb
		  AND ssh_host_key_reset_at < $4`,
		applicationID, group, string(pin), grantIssuedAt)
	if err != nil {
		return false, mapErr(err)
	}
	return tag.RowsAffected() == 1, nil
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
