package store

import (
	"context"
	"slices"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
)

// AcmeChallenge is a pending ACME challenge that every data plane replica
// answers (table acme_challenges, ADR-0053).
type AcmeChallenge struct {
	Host             string
	Token            string
	Type             int16 // IF-2 AcmeChallengeType number
	KeyAuthorization string
	ExpiresAt        time.Time
}

// PutAcmeChallenge creates or replaces the challenge keyed by host and
// token. It removes challenges that expired before now and the other
// challenges of the same host, so a leftover of an order that never
// cleaned up (a crashed replica) cannot win over the new one.
func PutAcmeChallenge(ctx context.Context, q Querier, c AcmeChallenge, now time.Time) error {
	if _, err := q.Exec(ctx, `DELETE FROM acme_challenges WHERE expires_at <= $1 OR (host = $2 AND token <> $3)`,
		now, c.Host, c.Token); err != nil {
		return mapErr(err)
	}
	_, err := q.Exec(ctx, `INSERT INTO acme_challenges (host, token, type, key_authorization, expires_at)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (host, token) DO UPDATE SET type = EXCLUDED.type,
			key_authorization = EXCLUDED.key_authorization, expires_at = EXCLUDED.expires_at`,
		c.Host, c.Token, c.Type, c.KeyAuthorization, c.ExpiresAt)
	return mapErr(err)
}

// DeleteAcmeChallenge removes the challenge keyed by host and token and
// reports whether it existed.
func DeleteAcmeChallenge(ctx context.Context, q Querier, host, token string) (bool, error) {
	tag, err := q.Exec(ctx, `DELETE FROM acme_challenges WHERE host = $1 AND token = $2`, host, token)
	if err != nil {
		return false, mapErr(err)
	}
	return tag.RowsAffected() > 0, nil
}

// ActiveAcmeChallenges returns the challenges that have not expired at
// now, ordered by host and token.
func ActiveAcmeChallenges(ctx context.Context, q Querier, now time.Time) ([]AcmeChallenge, error) {
	rows, err := q.Query(ctx, `SELECT host, token, type, key_authorization, expires_at
		FROM acme_challenges WHERE expires_at > $1 ORDER BY host, token`, now)
	if err != nil {
		return nil, mapErr(err)
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (AcmeChallenge, error) {
		var c AcmeChallenge
		err := r.Scan(&c.Host, &c.Token, &c.Type, &c.KeyAuthorization, &c.ExpiresAt)
		return c, err
	})
}

// ConfigStream is a data plane replica with at least one WatchConfig
// stream, and the capabilities it advertised (table config_streams,
// ADR-0076).
type ConfigStream struct {
	DataPlaneReplica string
	Capabilities     []string
}

// ReportConfigStreams records that controlPlane holds WatchConfig streams
// of exactly the data plane replicas in streams (replica name to its
// advertised capabilities) now: their rows get updated_at from the database
// clock, and the replica's other rows are removed.
func ReportConfigStreams(ctx context.Context, q Querier, controlPlane string, streams map[string][]string) error {
	dps := make([]string, 0, len(streams))
	for dp := range streams {
		dps = append(dps, dp)
	}
	sort.Strings(dps)
	for _, dp := range dps {
		caps := slices.Clone(streams[dp])
		if caps == nil {
			caps = []string{}
		}
		if _, err := q.Exec(ctx, `INSERT INTO config_streams (dataplane_replica, controlplane_replica, capabilities, updated_at)
			VALUES ($1, $2, $3, now())
			ON CONFLICT (dataplane_replica, controlplane_replica) DO UPDATE
				SET capabilities = EXCLUDED.capabilities, updated_at = EXCLUDED.updated_at`,
			dp, controlPlane, caps); err != nil {
			return mapErr(err)
		}
	}
	// Rows of replicas that stopped without removing them are pruned after
	// configStreamRetention.
	_, err := q.Exec(ctx, `DELETE FROM config_streams WHERE (controlplane_replica = $1 AND NOT (dataplane_replica = ANY($2::text[])))
		OR updated_at < now() - make_interval(secs => $3::float8)`,
		controlPlane, dps, configStreamRetention.Seconds())
	return mapErr(err)
}

// configStreamRetention is how long the config_streams row of a stopped
// control plane replica is kept; it stopped counting as connected long
// before.
const configStreamRetention = time.Hour

// ConnectedConfigStreams returns the data plane replicas whose WatchConfig
// stream any control plane replica reported at most freshness ago by the
// database clock, ordered by name. A replica with streams on several
// control plane replicas has only the capabilities that all of them
// advertise.
func ConnectedConfigStreams(ctx context.Context, q Querier, freshness time.Duration) ([]ConfigStream, error) {
	rows, err := q.Query(ctx, `SELECT dataplane_replica, capabilities FROM config_streams
		WHERE updated_at >= now() - make_interval(secs => $1::float8)
		ORDER BY dataplane_replica, controlplane_replica`, freshness.Seconds())
	if err != nil {
		return nil, mapErr(err)
	}
	type row struct {
		dp   string
		caps []string
	}
	all, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (row, error) {
		var x row
		err := r.Scan(&x.dp, &x.caps)
		return x, err
	})
	if err != nil {
		return nil, mapErr(err)
	}
	var out []ConfigStream
	for _, x := range all {
		if n := len(out); n > 0 && out[n-1].DataPlaneReplica == x.dp {
			out[n-1].Capabilities = slices.DeleteFunc(out[n-1].Capabilities, func(c string) bool { return !slices.Contains(x.caps, c) })
			continue
		}
		out = append(out, ConfigStream{DataPlaneReplica: x.dp, Capabilities: slices.Clone(x.caps)})
	}
	return out, nil
}

// ReportedRevisions returns the configuration revision of the latest
// tunnel report of each named data plane replica; a replica without a
// report is missing.
func ReportedRevisions(ctx context.Context, q Querier, replicas []string) (map[string]uint64, error) {
	rows, err := q.Query(ctx, `SELECT replica_id, config_revision FROM dataplane_tunnel_reports WHERE replica_id = ANY($1::text[])`, replicas)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := make(map[string]uint64, len(replicas))
	for rows.Next() {
		var (
			id  string
			rev int64
		)
		if err := rows.Scan(&id, &rev); err != nil {
			return nil, mapErr(err)
		}
		out[id] = nonNegative(rev)
	}
	return out, mapErr(rows.Err())
}

// LockRevisions takes the transaction lock that serializes revisions
// (BumpRevision takes it too), so checks made after it see every change
// that committed with an earlier revision.
func LockRevisions(ctx context.Context, tx Querier) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, revisionLockKey)
	return mapErr(err)
}
