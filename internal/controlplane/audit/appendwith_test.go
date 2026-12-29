package audit

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
)

// TestAppendWith covers AppendWith (ADR-0089 decision 5, FR-AUD-01,
// NFR-PERF-03): a caller's statements commit in the transaction of its
// audit events, so a recorded change never exists without its event and
// one decision pays one commit; grouped callers share the transaction; a
// failing statement fails only its own caller, with nothing of that call
// stored; a rejected record stops the statements; and the chain stays
// valid.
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
}
