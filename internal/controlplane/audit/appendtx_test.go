package audit

import (
	"testing"
	"time"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
)

// TestAppendTx_FR_AUD_02: events appended in a caller's transaction commit
// and roll back with it, chain correctly with other appends, and stay
// idempotent per event ID.
func TestAppendTx_FR_AUD_02(t *testing.T) {
	c := startCluster(t)
	d := c.newDB(t)
	ctx := t.Context()
	at := time.Date(2026, 11, 25, 6, 0, 0, 0, time.UTC)

	tx, err := d.app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rolled := accessEvent(t, "deny", at, "0193a6f0-0000-7000-8000-00000000e001")
	if err := d.store.AppendTx(ctx, tx, []*commonv1.AuditRecord{rolled}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if n := len(d.storedEvents(t)); n != 0 {
		t.Fatalf("%d events after rollback", n)
	}

	if err := d.store.Append(ctx, []*commonv1.AuditRecord{accessEvent(t, "deny", at, "0193a6f0-0000-7000-8000-00000000e001")}); err != nil {
		t.Fatal(err)
	}
	tx, err = d.app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	kept := accessEvent(t, "deny", at, "0193a6f0-0000-7000-8000-00000000e002")
	if err := d.store.AppendTx(ctx, tx, []*commonv1.AuditRecord{kept, kept}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := d.store.Append(ctx, []*commonv1.AuditRecord{kept}); err != nil {
		t.Fatal(err)
	}
	if n := len(d.storedEvents(t)); n != 2 {
		t.Fatalf("%d events, want 2", n)
	}
	if res := d.verify(t); !res.Valid {
		t.Fatalf("verify: %+v", res)
	}
	if err := d.store.AppendTx(ctx, nil, []*commonv1.AuditRecord{kept}); err == nil {
		t.Fatal("AppendTx without a transaction accepted")
	}
}
