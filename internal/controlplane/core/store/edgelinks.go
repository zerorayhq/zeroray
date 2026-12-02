package store

import (
	"context"
	"sort"
	"time"
)

// EdgeLink is an edge link a control plane replica holds to a data plane
// replica.
type EdgeLink struct {
	DataPlaneReplica    string
	ControlPlaneReplica string
	ConnectedSince      time.Time
}

// EdgeLinkRetention is how long the reports of a data plane replica are
// kept; the newest row of each data plane replica is kept regardless, so
// its last_seen_at stays known (ADR-0063 decision 4).
const EdgeLinkRetention = 30 * 24 * time.Hour

// ReportEdgeLinks records that controlPlane holds exactly links now
// (ADR-0063): their rows are up with updated_at set from the database
// clock, and the replica's other rows are marked down and keep the last
// time they were held. Several links to the same data plane replica (two
// addresses reaching one pod) count as one, connected since the earliest.
// Rows older than EdgeLinkRetention are pruned, except the newest row of
// each data plane replica.
func ReportEdgeLinks(ctx context.Context, q Querier, controlPlane string, links []EdgeLink) error {
	earliest := make(map[string]time.Time, len(links))
	for _, l := range links {
		if t, ok := earliest[l.DataPlaneReplica]; !ok || l.ConnectedSince.Before(t) {
			earliest[l.DataPlaneReplica] = l.ConnectedSince
		}
	}
	dps := make([]string, 0, len(earliest))
	for dp := range earliest {
		dps = append(dps, dp)
	}
	sort.Strings(dps)
	since := make([]time.Time, 0, len(dps))
	for _, dp := range dps {
		since = append(since, earliest[dp])
	}
	if _, err := q.Exec(ctx, `WITH cur AS (
			SELECT * FROM unnest($2::text[], $3::timestamptz[]) AS c(dp, since)
		), held AS (
			INSERT INTO edge_links (dataplane_replica, controlplane_replica, up, connected_since, updated_at)
			SELECT dp, $1, true, since, now() FROM cur
			ON CONFLICT (dataplane_replica, controlplane_replica) DO UPDATE
				SET up = true, connected_since = EXCLUDED.connected_since, updated_at = EXCLUDED.updated_at
			RETURNING 1
		)
		UPDATE edge_links SET up = false
		WHERE controlplane_replica = $1 AND up AND NOT (dataplane_replica = ANY($2::text[]))`,
		controlPlane, dps, since); err != nil {
		return mapErr(err)
	}
	if _, err := q.Exec(ctx, `DELETE FROM edge_links e
		WHERE e.updated_at < now() - make_interval(secs => $1::float8)
		AND EXISTS (SELECT 1 FROM edge_links n
			WHERE n.dataplane_replica = e.dataplane_replica
			AND (n.updated_at, n.controlplane_replica) > (e.updated_at, e.controlplane_replica))`,
		EdgeLinkRetention.Seconds()); err != nil {
		return mapErr(err)
	}
	return nil
}

// MarkEdgeLinksDown marks every link of controlPlane down, for a replica
// that stops.
func MarkEdgeLinksDown(ctx context.Context, q Querier, controlPlane string) error {
	_, err := q.Exec(ctx, `UPDATE edge_links SET up = false WHERE controlplane_replica = $1 AND up`, controlPlane)
	return mapErr(err)
}

// EdgeLinkState is what the edge links know about a data plane replica.
type EdgeLinkState struct {
	// LastSeen is the last time any control plane replica held a link to
	// it; zero when none ever did.
	LastSeen time.Time
	// Links are the links held now: up and reported within the
	// freshness bound.
	Links []EdgeLink
}

// EdgeLinkStates returns the edge link state of the data plane replicas
// named, keyed by name; replicas without any row are missing. A link
// counts as held when it is up and was reported at most freshness ago by
// the database clock, the clock ReportEdgeLinks writes with, so clock skew
// between control plane replicas does not matter.
func EdgeLinkStates(ctx context.Context, q Querier, dataPlanes []string, freshness time.Duration) (map[string]EdgeLinkState, error) {
	rows, err := q.Query(ctx, `SELECT dataplane_replica, controlplane_replica,
			up AND updated_at >= now() - make_interval(secs => $2::float8), connected_since, updated_at
		FROM edge_links WHERE dataplane_replica = ANY($1::text[])
		ORDER BY dataplane_replica, controlplane_replica`, dataPlanes, freshness.Seconds())
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := map[string]EdgeLinkState{}
	for rows.Next() {
		var l EdgeLink
		var held bool
		var updated time.Time
		if err := rows.Scan(&l.DataPlaneReplica, &l.ControlPlaneReplica, &held, &l.ConnectedSince, &updated); err != nil {
			return nil, mapErr(err)
		}
		st := out[l.DataPlaneReplica]
		if updated.After(st.LastSeen) {
			st.LastSeen = updated
		}
		if held {
			st.Links = append(st.Links, l)
		}
		out[l.DataPlaneReplica] = st
	}
	return out, mapErr(rows.Err())
}
