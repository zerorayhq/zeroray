package contracts_test

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
)

// fakeTx stands in for the caller's transaction; the fake never uses it.
type fakeTx struct{ pgx.Tx }

// TestAdminAuditAppender_FR_AUD_02 checks the behaviour the contract of
// #141 promises, through fakes.AdminAudit: an event is refused without an
// authenticated principal (IF-8 allows only admin and api_token actors for
// class admin), without a transaction, or with an unknown action or an
// empty target; an accepted event keeps the caller's transaction and the
// principal as its actor.
func TestAdminAuditAppender_FR_AUD_02(t *testing.T) {
	var a contracts.AdminAuditAppender = &fakes.AdminAudit{}
	tx := &fakeTx{}
	ev := contracts.AdminAuditEvent{
		Action: contracts.AdminAuditDelete,
		Target: contracts.AdminAuditTarget{Type: "dataplane", ID: "dp-1", Name: "edge-a"},
	}
	authed := contracts.WithPrincipal(context.Background(), contracts.Principal{Type: "admin_user", ID: "u1", Name: "admin@example.test"})

	if _, err := a.AppendAdminAudit(context.Background(), tx, ev); !errors.Is(err, contracts.ErrNoAdminPrincipal) {
		t.Fatalf("no principal: got %v, want ErrNoAdminPrincipal", err)
	}
	if _, err := a.AppendAdminAudit(authed, nil, ev); err == nil {
		t.Fatal("nil transaction accepted")
	}
	bad := ev
	bad.Action = "rename"
	if _, err := a.AppendAdminAudit(authed, tx, bad); err == nil {
		t.Fatal("unknown action accepted")
	}
	bad = ev
	bad.Target.ID = ""
	if _, err := a.AppendAdminAudit(authed, tx, bad); err == nil {
		t.Fatal("empty target ID accepted")
	}

	id, err := a.AppendAdminAudit(authed, tx, ev)
	if err != nil || id == "" {
		t.Fatalf("valid event: id %q, err %v", id, err)
	}
	got := a.(*fakes.AdminAudit).Events()
	if len(got) != 1 || got[0].ID != id || got[0].Tx != pgx.Tx(tx) || got[0].Actor.ID != "u1" || got[0].Event.Target.ID != "dp-1" {
		t.Fatalf("recorded %+v", got)
	}

	failing := &fakes.AdminAudit{Err: errors.New("outbox down")}
	if _, err := failing.AppendAdminAudit(authed, tx, ev); err == nil || len(failing.Events()) != 0 {
		t.Fatal("Err not returned")
	}
}

func TestValidAdminAuditAction_FR_AUD_02(t *testing.T) {
	for _, a := range []string{"create", "update", "delete", "invoke"} {
		if !contracts.ValidAdminAuditAction(a) {
			t.Errorf("%q refused", a)
		}
	}
	for _, a := range []string{"", "Create", "read"} {
		if contracts.ValidAdminAuditAction(a) {
			t.Errorf("%q accepted", a)
		}
	}
}
