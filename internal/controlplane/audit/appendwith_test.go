package audit

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
)

// TestAppendWith covers AppendWith (ADR-0089 decision 5, FR-AUD-01,
// NFR-PERF-03): a caller's statements commit in the transaction of its
// audit events, so a recorded change never exists without its event and
// one decision pays one commit; grouped callers share the transaction; a
// failing statement with the caller's own error (SQLSTATE class 22 or 23)
// fails only its own caller, with nothing of that call stored; the
// per-caller retry skips callers that stopped waiting; any other database
// error fails the group once, without serial retries; a rejected record
// stops the statements; and the chain stays valid.
func TestAppendWith(t *testing.T) {
	c := startCluster(t)
	db := c.newDB(t)
	ctx := t.Context()
	if _, err := db.owner.Exec(ctx, `CREATE TABLE side_writes (id text PRIMARY KEY);
		GRANT INSERT, SELECT ON side_writes TO zeroray_app`); err != nil {
		t.Fatal(err)
	}
	writes := func(id string) *pgx.Batch {
		b := &pgx.Batch{}
		b.Queue(`INSERT INTO side_writes (id) VALUES ($1)`, id)
		return b
	}
	stored := func(table, column, id string) bool {
		t.Helper()
		var n int
		if err := db.owner.QueryRow(ctx, `SELECT count(*) FROM `+table+` WHERE `+column+` = $1`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 1
	}

	t.Run("statement and event commit together", func(t *testing.T) {
		r := accessEvent(t, "allow", time.Now(), "user-a")
		if err := db.store.AppendWith(ctx, []*commonv1.AuditRecord{r}, writes("w-1")); err != nil {
			t.Fatal(err)
		}
		if !stored("side_writes", "id", "w-1") || !stored("audit_events", "id::text", r.EventId) {
			t.Fatal("statement or event not stored when AppendWith returned")
		}
	})

	t.Run("failing statement fails only its caller", func(t *testing.T) {
		var groups atomic.Int32
		db.store.insertStep = func(int) {
			if groups.Add(1) == 1 {
				time.Sleep(200 * time.Millisecond) // let the others queue
			}
		}
		defer func() { db.store.insertStep = nil }()
		const callers = 8
		records := make([]*commonv1.AuditRecord, callers)
		errs := make([]error, callers)
		var wg sync.WaitGroup
		for i := range callers {
			records[i] = accessEvent(t, "allow", time.Now(), "user-b")
			id := "g-" + string(rune('a'+i))
			if i == 3 {
				id = "w-1" // duplicate key: this caller's statement fails
			}
			wg.Go(func() { errs[i] = db.store.AppendWith(ctx, []*commonv1.AuditRecord{records[i]}, writes(id)) })
			if i == 0 {
				time.Sleep(50 * time.Millisecond) // the first holds the writer
			}
		}
		wg.Wait()
		for i := range callers {
			if i == 3 {
				if errs[i] == nil {
					t.Error("caller with the failing statement succeeded")
				}
				if stored("audit_events", "id::text", records[i].EventId) {
					t.Error("event of the failed call was stored")
				}
				continue
			}
			if errs[i] != nil {
				t.Errorf("caller %d failed with another caller's statement: %v", i, errs[i])
			}
			if !stored("side_writes", "id", "g-"+string(rune('a'+i))) || !stored("audit_events", "id::text", records[i].EventId) {
				t.Errorf("caller %d: statement or event missing", i)
			}
		}
		if res := db.verify(t); !res.Valid {
			t.Errorf("chain not valid: %+v", res)
		}
	})

	t.Run("rejected record stops the statements", func(t *testing.T) {
		bad := accessEvent(t, "allow", time.Now(), "user-c")
		bad.EventJson = []byte(`{"id":"` + bad.EventId + `"}`)
		err := db.store.AppendWith(ctx, []*commonv1.AuditRecord{bad}, writes("w-rejected"))
		var rej *RejectedError
		if !errors.As(err, &rej) {
			t.Fatalf("invalid record: %v, want RejectedError", err)
		}
		if stored("side_writes", "id", "w-rejected") {
			t.Error("statement ran although the record was rejected")
		}
	})

	// request builds a group request as commitGrouped does.
	request := func(ctx context.Context, sql string, args ...any) (*groupRequest, *commonv1.AuditRecord) {
		t.Helper()
		r := accessEvent(t, "allow", time.Now(), "user-d")
		ev, err := parseRecord(r)
		if err != nil {
			t.Fatal(err)
		}
		return &groupRequest{ctx: ctx, batch: []pending{{id: ev["id"].(string), ev: ev}},
			writes: []write{{sql: sql, args: args}}, done: make(chan struct{})}, r
	}

	t.Run("fallback skips an abandoned caller", func(t *testing.T) {
		gone, cancel := context.WithCancel(ctx)
		failing, rf := request(ctx, `INSERT INTO side_writes (id) VALUES ($1)`, "w-1") // duplicate key, class 23
		abandoned, ra := request(gone, `INSERT INTO side_writes (id) VALUES ($1)`, "f-abandoned")
		live, rl := request(ctx, `INSERT INTO side_writes (id) VALUES ($1)`, "f-live")
		var groups atomic.Int32
		db.store.insertStep = func(int) {
			if groups.Add(1) == 1 {
				cancel() // the caller stops waiting while its group fails
			}
		}
		defer func() { db.store.insertStep = nil }()
		db.store.writeGroup([]*groupRequest{failing, abandoned, live})
		if failing.err == nil {
			t.Error("caller with the failing statement succeeded")
		}
		if !errors.Is(abandoned.err, context.Canceled) {
			t.Errorf("abandoned caller: %v, want context.Canceled", abandoned.err)
		}
		if live.err != nil {
			t.Errorf("live caller: %v", live.err)
		}
		if stored("side_writes", "id", "f-abandoned") || stored("audit_events", "id::text", ra.EventId) {
			t.Error("abandoned caller's statement or event was written by the fallback")
		}
		if stored("audit_events", "id::text", rf.EventId) {
			t.Error("event of the failed call was stored")
		}
		if !stored("side_writes", "id", "f-live") || !stored("audit_events", "id::text", rl.EventId) {
			t.Error("live caller's statement or event missing")
		}
		if n := groups.Load(); n != 3 {
			t.Errorf("%d group transactions, want 3 (the group, then the failing and the live caller)", n)
		}
	})

	t.Run("database error fails the group without serial retries", func(t *testing.T) {
		var groups atomic.Int32
		db.store.insertStep = func(int) { groups.Add(1) }
		defer func() { db.store.insertStep = nil }()
		// A statement that fails as a deadlock does (SQLSTATE 40P01): not
		// the caller's own fault, so no caller is retried alone.
		const deadlock = `DO $$ BEGIN RAISE EXCEPTION 'test deadlock' USING ERRCODE = '40P01'; END $$`
		var reqs []*groupRequest
		var recs []*commonv1.AuditRecord
		for i := range 4 {
			sql, args := `INSERT INTO side_writes (id) VALUES ($1)`, []any{"d-" + string(rune('a'+i))}
			if i == 1 {
				sql, args = deadlock, nil
			}
			r, rec := request(ctx, sql, args...)
			reqs, recs = append(reqs, r), append(recs, rec)
		}
		db.store.writeGroup(reqs)
		if n := groups.Load(); n != 1 {
			t.Errorf("%d group transactions, want 1", n)
		}
		for i, r := range reqs {
			var pgErr *pgconn.PgError
			if !errors.As(r.err, &pgErr) || pgErr.Code != "40P01" {
				t.Errorf("caller %d: %v, want the group's 40P01", i, r.err)
			}
			if stored("audit_events", "id::text", recs[i].EventId) {
				t.Errorf("caller %d: event stored although the group failed", i)
			}
		}
	})
}
