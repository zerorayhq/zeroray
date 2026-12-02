package audit

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	"github.com/zerorayhq/zeroray/internal/platform/migrate"
	"github.com/zerorayhq/zeroray/internal/platform/pgtest"
)

// cluster is one PostgreSQL container shared by the subtests of a test;
// each subtest gets its own database with all repository migrations.
type cluster struct {
	dsn string
	n   atomic.Int32
}

const appPassword = "test-only-app"

func startCluster(t *testing.T) *cluster {
	t.Helper()
	dsn := pgtest.Start(t)
	pool := newPool(t, dsn)
	// The runtime role exists before migrations run, as in deployment
	// (ADR-0006 item 9).
	if _, err := pool.Exec(t.Context(), "CREATE ROLE zeroray_app LOGIN PASSWORD '"+appPassword+"' NOSUPERUSER NOCREATEDB NOCREATEROLE"); err != nil {
		t.Fatal(err)
	}
	return &cluster{dsn: dsn}
}

// testDB is one migrated database.
type testDB struct {
	owner *pgxpool.Pool // the migrating (owning) role
	app   *pgxpool.Pool // zeroray_app, the runtime role
	store *Store
	reg   *prometheus.Registry
}

func (c *cluster) newDB(t *testing.T) *testDB {
	t.Helper()
	return c.newDBWith(t, nil)
}

// newDBWith is newDB with options adjusted by opt. Stores trust the test
// component CA of the checkpoint vectors by default.
func (c *cluster) newDBWith(t *testing.T, opt func(*Options)) *testDB {
	t.Helper()
	ctx := t.Context()
	name := fmt.Sprintf("audit_%d", c.n.Add(1))
	root := newPool(t, c.dsn)
	if _, err := root.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(c.dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	owner := newPool(t, u.String())
	if _, err := owner.Exec(ctx, "GRANT USAGE ON SCHEMA public TO zeroray_app"); err != nil {
		t.Fatal(err)
	}
	migs, err := migrate.Load(os.DirFS("../../../db/migrations"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&migrate.Runner{Pool: owner}).Up(ctx, migs); err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword("zeroray_app", appPassword)
	app := newPool(t, u.String())
	reg := prometheus.NewRegistry()
	opts := Options{Metrics: reg, TrustAnchors: vectorAnchors(t)}
	if opt != nil {
		opt(&opts)
	}
	s, err := New(app, opts)
	if err != nil {
		t.Fatal(err)
	}
	return &testDB{owner: owner, app: app, store: s, reg: reg}
}

func newPool(t *testing.T, dsn string) *pgxpool.Pool {
	t.Helper()
	p, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

func record(t *testing.T, raw []byte) *commonv1.AuditRecord {
	t.Helper()
	ev, err := decodeObject(raw)
	if err != nil {
		t.Fatal(err)
	}
	return &commonv1.AuditRecord{EventId: ev["id"].(string), EventJson: raw}
}

// accessEvent builds a valid event of the given access action.
func accessEvent(t *testing.T, action string, at time.Time, actor string) *commonv1.AuditRecord {
	t.Helper()
	e := Event{
		ID: NewEventID(), Time: at, Class: ClassAccess, Action: action, Outcome: OutcomeSuccess,
		Actor:     Actor{Type: "user", ID: actor},
		Target:    &Target{Type: "application", ID: "0193a6f0-0000-7000-8000-00000000a001", Name: "crm.example.test"},
		SessionID: "0193a6f0-0000-7000-8000-00000000d001",
		Component: ComponentDataPlane,
	}
	switch action {
	case "allow":
		e.Details = map[string]any{"decision_id": NewEventID(), "grant_jti": NewEventID()}
	case "deny":
		e.Outcome = OutcomeFailure
		e.Details = map[string]any{"decision_id": NewEventID(), "reason": "policy_denied"}
	case "session_end":
		e.Details = map[string]any{"reason": "user_disconnect", "duration_ms": 1234, "bytes_in": 10, "bytes_out": 20}
	default:
		t.Fatalf("no builder for %s", action)
	}
	r, err := e.Record()
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (d *testDB) storedEvents(t *testing.T) []string {
	t.Helper()
	rows, err := d.app.Query(t.Context(), "SELECT event FROM audit_events ORDER BY seq")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	return out
}

func (d *testDB) verify(t *testing.T) adminapi.ChainVerification {
	t.Helper()
	res, err := d.store.Verify(t.Context(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestStore(t *testing.T) {
	c := startCluster(t)

	// FR-AUD-01, FR-AUD-03: the IF-8 vectors appended to an empty store
	// are stored exactly as the vectors, with the same chain.
	t.Run("vectors", func(t *testing.T) {
		d := c.newDB(t)
		exs := chainExamples(t)
		var recs []*commonv1.AuditRecord
		for _, ex := range exs {
			recs = append(recs, record(t, ex.emitted(t)))
		}
		// Example 12 is a checkpoint, which only the store itself may
		// write through Append's internal form.
		if err := d.store.appendRecords(t.Context(), recs, true); err != nil {
			t.Fatal(err)
		}
		got := d.storedEvents(t)
		if len(got) != len(exs) {
			t.Fatalf("stored %d events, want %d", len(got), len(exs))
		}
		for i, ex := range exs {
			want, _ := canonicalJSON(ex.ev)
			if got[i] != string(want) {
				t.Errorf("%s: stored\n%s\nwant\n%s", ex.name, got[i], want)
			}
		}
		if res := d.verify(t); !res.Valid || res.CheckedEvents != len(exs) {
			t.Fatalf("verify: %+v", res)
		}
		if v := counter(t, d.reg, OutcomeSuccess); v != float64(len(exs)) {
			t.Fatalf("appended counter %v", v)
		}
	})

	// FR-AUD-01: Append is idempotent per event ID (at-least-once).
	t.Run("idempotent", func(t *testing.T) {
		d := c.newDB(t)
		now := time.Now()
		a := accessEvent(t, "allow", now, "u1")
		b := accessEvent(t, "deny", now, "u1")
		if err := d.store.Append(t.Context(), []*commonv1.AuditRecord{a, a, b}); err != nil {
			t.Fatal(err)
		}
		if err := d.store.Append(t.Context(), []*commonv1.AuditRecord{b, a}); err != nil {
			t.Fatal(err)
		}
		if n := len(d.storedEvents(t)); n != 2 {
			t.Fatalf("stored %d events, want 2", n)
		}
		if res := d.verify(t); !res.Valid {
			t.Fatalf("verify: %+v", res)
		}
	})

	// FR-AUD-01: invalid events are rejected, counted and do not block the
	// valid events of the same batch.
	t.Run("rejects invalid events", func(t *testing.T) {
		d := c.newDB(t)
		good := accessEvent(t, "allow", time.Now(), "u1")
		raw, _ := os.ReadFile(examplesDir + "/invalid-deny-without-reason.json")
		ev, _ := decodeObject(raw)
		bad := record(t, example{ev: ev}.emitted(t))
		mismatch := &commonv1.AuditRecord{EventId: NewEventID(), EventJson: accessEvent(t, "allow", time.Now(), "u1").GetEventJson()}
		err := d.store.Append(t.Context(), []*commonv1.AuditRecord{bad, good, mismatch, nil})
		var re *RejectedError
		if !errors.As(err, &re) || len(re.Rejected) != 3 {
			t.Fatalf("got %v", err)
		}
		if n := len(d.storedEvents(t)); n != 1 {
			t.Fatalf("stored %d events, want 1", n)
		}
		if v := counter(t, d.reg, OutcomeFailure); v != 3 {
			t.Fatalf("rejected counter %v", v)
		}
	})

	// FR-AUD-03: concurrent appenders (several replicas) still produce one
	// unbroken chain.
	t.Run("concurrent appends", func(t *testing.T) {
		d := c.newDB(t)
		other, err := New(d.app, Options{})
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		errs := make(chan error, 20)
		for i := range 20 {
			s := d.store
			if i%2 == 1 {
				s = other
			}
			wg.Go(func() {
				var recs []*commonv1.AuditRecord
				for range 10 {
					recs = append(recs, accessEvent(t, "session_end", time.Now(), fmt.Sprintf("u%d", i)))
				}
				errs <- s.Append(context.Background(), recs)
			})
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatal(err)
			}
		}
		if res := d.verify(t); !res.Valid || res.CheckedEvents != 200 {
			t.Fatalf("verify: %+v", res)
		}
	})

	// FR-AUD-03 and the WS9 acceptance criterion: the runtime role cannot
	// UPDATE, DELETE or TRUNCATE the audit table, and the trigger refuses
	// the owner too.
	t.Run("append only", func(t *testing.T) {
		d := c.newDB(t)
		if err := d.store.Append(t.Context(), []*commonv1.AuditRecord{accessEvent(t, "allow", time.Now(), "u1")}); err != nil {
			t.Fatal(err)
		}
		for _, stmt := range []string{
			"UPDATE audit_events SET action = 'deny'",
			"DELETE FROM audit_events",
			"TRUNCATE audit_events",
			"ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update_delete",
			"DROP TRIGGER audit_events_no_update_delete ON audit_events",
		} {
			_, err := d.app.Exec(t.Context(), stmt)
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
				t.Errorf("runtime role %q: got %v, want insufficient_privilege", stmt, err)
			}
		}
		for _, stmt := range []string{"UPDATE audit_events SET action = 'deny'", "DELETE FROM audit_events", "TRUNCATE audit_events"} {
			_, err := d.owner.Exec(t.Context(), stmt)
			if err == nil || !strings.Contains(err.Error(), "append-only") {
				t.Errorf("owner %q: got %v, want the append-only trigger", stmt, err)
			}
		}
		if n := len(d.storedEvents(t)); n != 1 {
			t.Fatalf("stored %d events, want 1", n)
		}
	})

	// FR-AUD-03: modifying or deleting a stored event makes verification
	// fail and names the first broken entry.
	t.Run("verify detects tampering", func(t *testing.T) {
		cases := map[string]struct {
			stmt   string
			broken int // index of the event verification must name
			reason adminapi.ChainVerificationBrokenAtReason
		}{
			"event text": {
				stmt:   "UPDATE audit_events SET event = replace(event, '\"policy_denied\"', '\"no_policy\"') WHERE seq = (SELECT seq FROM audit_events ORDER BY seq OFFSET 2 LIMIT 1)",
				broken: 2, reason: adminapi.HashMismatch,
			},
			"deleted event": {
				// Removing an event breaks the link of its successor.
				stmt:   "DELETE FROM audit_events WHERE seq = (SELECT seq FROM audit_events ORDER BY seq OFFSET 2 LIMIT 1)",
				broken: 3, reason: adminapi.PrevHashMismatch,
			},
			"hash column": {
				stmt:   "UPDATE audit_events SET hash = repeat('a', 64) WHERE seq = (SELECT seq FROM audit_events ORDER BY seq OFFSET 1 LIMIT 1)",
				broken: 1, reason: adminapi.HashMismatch,
			},
		}
		for name, tc := range cases {
			t.Run(name, func(t *testing.T) {
				d := c.newDB(t)
				var recs []*commonv1.AuditRecord
				for range 5 {
					recs = append(recs, accessEvent(t, "deny", time.Now(), "u1"))
				}
				if err := d.store.Append(t.Context(), recs); err != nil {
					t.Fatal(err)
				}
				// Tampering needs the owner with the trigger disabled.
				ctx := t.Context()
				tx, err := d.owner.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				for _, s := range []string{"ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update_delete", tc.stmt, "ALTER TABLE audit_events ENABLE TRIGGER audit_events_no_update_delete"} {
					if _, err := tx.Exec(ctx, s); err != nil {
						t.Fatalf("%s: %v", s, err)
					}
				}
				if err := tx.Commit(ctx); err != nil {
					t.Fatal(err)
				}
				res := d.verify(t)
				if res.Valid || res.BrokenAt == nil {
					t.Fatalf("tampering not detected: %+v", res)
				}
				if res.BrokenAt.EventId.String() != recs[tc.broken].GetEventId() || res.BrokenAt.Reason != tc.reason {
					t.Fatalf("broken at %s (%s), want %s (%s)", res.BrokenAt.EventId, res.BrokenAt.Reason, recs[tc.broken].GetEventId(), tc.reason)
				}
			})
		}
	})

	// FR-AUD-01: an event that passes the schema but cannot be stored
	// unchanged (leap second, U+0000) is rejected without blocking the
	// valid events of its batch, so a retry loop cannot start.
	t.Run("unstorable events do not block the batch", func(t *testing.T) {
		d := c.newDB(t)
		good := accessEvent(t, "allow", time.Now(), "u1")
		leap := accessEvent(t, "deny", time.Now(), "u1")
		ev, err := decodeObject(leap.GetEventJson())
		if err != nil {
			t.Fatal(err)
		}
		ev["time"] = "2026-12-31T23:59:60.000Z" // valid date-time, not a Go time
		leap.EventJson, _ = canonicalJSON(ev)
		nul := accessEvent(t, "deny", time.Now(), "u1")
		nul.EventJson = []byte(strings.Replace(string(nul.GetEventJson()), `"id":"u1"`, `"id":"u\u00001"`, 1))
		err = d.store.Append(t.Context(), []*commonv1.AuditRecord{leap, good, nul})
		var re *RejectedError
		if !errors.As(err, &re) || len(re.Rejected) != 2 {
			t.Fatalf("got %v", err)
		}
		if n := len(d.storedEvents(t)); n != 1 {
			t.Fatalf("stored %d events, want 1", n)
		}
	})

	// FR-AUD-03: verification over a time range checks the contiguous part
	// of the chain that covers it.
	t.Run("verify time range", func(t *testing.T) {
		d := c.newDB(t)
		base := time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC)
		var recs []*commonv1.AuditRecord
		for i := range 6 {
			recs = append(recs, accessEvent(t, "allow", base.Add(time.Duration(i)*time.Minute), "u1"))
		}
		if err := d.store.Append(t.Context(), recs); err != nil {
			t.Fatal(err)
		}
		from, to := base.Add(2*time.Minute), base.Add(4*time.Minute)
		res, err := d.store.Verify(t.Context(), &from, &to)
		if err != nil {
			t.Fatal(err)
		}
		if !res.Valid || res.CheckedEvents != 2 || res.FirstEventId.String() != recs[2].GetEventId() || res.LastEventId.String() != recs[3].GetEventId() {
			t.Fatalf("verify: %+v", res)
		}
		empty := base.Add(time.Hour)
		res, err = d.store.Verify(t.Context(), &empty, nil)
		if err != nil || !res.Valid || res.CheckedEvents != 0 || res.FirstEventId != nil {
			t.Fatalf("empty range: %+v %v", res, err)
		}
	})
}

// counter reads zeroray_controlplane_audit_events_total{outcome}.
func counter(t *testing.T, reg *prometheus.Registry, outcome string) float64 {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() != "zeroray_controlplane_audit_events_total" {
			continue
		}
		for _, m := range mf.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "outcome" && l.GetValue() == outcome {
					return m.GetCounter().GetValue()
				}
			}
		}
	}
	t.Fatalf("no series for outcome %q", outcome)
	return 0
}
