package audit

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
)

// TestListIndex_FR_AUD_01_FR_ADM_04 checks that a time-windowed list of one
// class and action, as WS1's active remote session count reads
// access.session_start and access.session_end (FR-ADM-04, ADR-0067
// decision 7), reads only the matching events of the window through
// audit_events_class_action_time_idx, on every page and on every refresh
// (FR-AUD-01, issue #127).
func TestListIndex_FR_AUD_01_FR_ADM_04(t *testing.T) {
	c := startCluster(t)
	d := c.newDB(t)
	ctx := t.Context()

	// 300,000 events over 300 hours ending now: 2% session_start, 2%
	// session_end, the rest other access, auth, admin and system events.
	// The 10-hour window holds about 10,000 events and 200 starts.
	const seed = `
INSERT INTO audit_events (id, time, class, action, outcome, actor_type, actor_id, target_id, session_id,
                          component, prev_hash, hash, event)
SELECT gen_random_uuid(), now() - interval '300 hours' + g * interval '300 hours' / 300000,
       CASE WHEN g % 50 < 38 THEN 'access' WHEN g % 50 < 43 THEN 'auth'
            WHEN g % 50 < 48 THEN 'admin' ELSE 'system' END,
       CASE g % 50 WHEN 0 THEN 'session_start' WHEN 1 THEN 'session_end' ELSE
            CASE WHEN g % 50 < 38 THEN 'allow' WHEN g % 50 < 43 THEN 'login'
                 WHEN g % 50 < 48 THEN 'update' ELSE 'checkpoint' END END,
       'success', 'user', 'u' || g % 500, 'app' || g % 50, gen_random_uuid(), 'dataplane',
       repeat('a', 64), repeat('b', 64), '{"seed":' || g || '}'
FROM generate_series(1, 300000) g`
	if _, err := d.owner.Exec(ctx, seed); err != nil {
		t.Fatal(err)
	}
	if _, err := d.owner.Exec(ctx, "ANALYZE audit_events"); err != nil {
		t.Fatal(err)
	}

	from := time.Now().Add(-10*time.Hour - 6*time.Minute)
	class := adminapi.ListAuditEventsParamsClass(ClassAccess)
	limit := maxLimit

	// matching counts the events a page may read: the class and action in
	// the window, below the cursor.
	matching := func(action string, before int64) int64 {
		var n int64
		if err := d.owner.QueryRow(ctx,
			`SELECT count(*) FROM audit_events WHERE class = 'access' AND action = $1 AND time >= $2 AND seq < $3`,
			action, from, before).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// Three refreshes of both actions run each statement far more than the
	// five executions after which a cached statement may get a generic plan.
	for refresh := range 3 {
		for _, action := range []string{"session_start", "session_end"} {
			params := adminapi.ListAuditEventsParams{Class: &class, Action: &action, From: &from, Limit: &limit}
			pages, total := 0, int64(0)
			for {
				q, args, _, bad := listQuery(params)
				if bad != nil {
					t.Fatalf("listQuery: %v", bad)
				}
				before := int64(1 << 62)
				if params.Cursor != nil {
					before, _ = decodeCursor(*params.Cursor)
				}
				scan := explainScan(t, d, q, args)
				if scan.NodeType != "Index Scan" || scan.IndexName != "audit_events_class_action_time_idx" {
					t.Fatalf("refresh %d %s page %d: scan is %s on %q, want Index Scan on audit_events_class_action_time_idx",
						refresh, action, pages, scan.NodeType, scan.IndexName)
				}
				if scan.RowsRemovedByFilter != 0 {
					t.Fatalf("refresh %d %s page %d: %d rows removed by filter, want 0",
						refresh, action, pages, scan.RowsRemovedByFilter)
				}
				if want := matching(action, before); scan.ActualRows != want {
					t.Fatalf("refresh %d %s page %d: index scan read %d rows, want only the %d matching rows",
						refresh, action, pages, scan.ActualRows, want)
				}

				resp, err := d.store.ListAuditEvents(ctx, adminapi.ListAuditEventsRequestObject{Params: params})
				if err != nil {
					t.Fatal(err)
				}
				var body struct {
					Items      []json.RawMessage `json:"items"`
					NextCursor *string           `json:"next_cursor"`
				}
				if err := json.Unmarshal(resp.(rawJSON), &body); err != nil {
					t.Fatal(err)
				}
				total += int64(len(body.Items))
				pages++
				if body.NextCursor == nil {
					break
				}
				params.Cursor = body.NextCursor
			}
			if want := matching(action, 1<<62); total != want || pages < 2 {
				t.Fatalf("refresh %d %s: listed %d events on %d pages, want %d on at least 2", refresh, action, total, pages, want)
			}
		}
	}

	t.Run("handler does not cache the statement", func(t *testing.T) {
		// A cached prepared statement would switch to a generic plan, which
		// walks the primary key and filters by time (ADR-0067 decision 7).
		one := newPool(t, d.app.Config().ConnString()+"&pool_max_conns=1")
		s, err := New(one, Options{Metrics: prometheus.NewRegistry(), TrustAnchors: vectorAnchors(t)})
		if err != nil {
			t.Fatal(err)
		}
		action := "session_start"
		for range 8 {
			if _, err := s.ListAuditEvents(ctx, adminapi.ListAuditEventsRequestObject{Params: adminapi.ListAuditEventsParams{
				Class: &class, Action: &action, From: &from, Limit: &limit,
			}}); err != nil {
				t.Fatal(err)
			}
		}
		var n int
		if err := one.QueryRow(ctx, `SELECT count(*) FROM pg_prepared_statements
			WHERE statement LIKE '%FROM audit_events WHERE%' AND statement NOT LIKE '%pg_prepared_statements%'`).
			Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Fatalf("%d prepared list statements on the connection, want 0", n)
		}
	})
}

// planNode is the part of an EXPLAIN (FORMAT JSON) node the test reads.
type planNode struct {
	NodeType            string     `json:"Node Type"`
	RelationName        string     `json:"Relation Name"`
	IndexName           string     `json:"Index Name"`
	ActualRows          int64      `json:"Actual Rows"`
	RowsRemovedByFilter int64      `json:"Rows Removed by Filter"`
	Plans               []planNode `json:"Plans"`
}

// explainScan runs EXPLAIN ANALYZE of the list query the way the handler
// runs it (runtime role, QueryExecModeExec) and returns its only scan of
// audit_events.
func explainScan(t *testing.T, d *testDB, q string, args []any) planNode {
	t.Helper()
	var raw []byte
	if err := d.app.QueryRow(t.Context(), "EXPLAIN (ANALYZE, FORMAT JSON) "+q,
		append([]any{pgx.QueryExecModeExec}, args...)...).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var out []struct {
		Plan planNode `json:"Plan"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || len(out) != 1 {
		t.Fatalf("EXPLAIN output: %v: %s", err, raw)
	}
	var scans []planNode
	var walk func(n planNode)
	walk = func(n planNode) {
		if n.RelationName == "audit_events" {
			scans = append(scans, n)
		}
		for _, c := range n.Plans {
			walk(c)
		}
	}
	walk(out[0].Plan)
	if len(scans) != 1 {
		t.Fatalf("want exactly one scan of audit_events, got %d: %s", len(scans), raw)
	}
	return scans[0]
}
