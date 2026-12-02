package fakes

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/jackc/pgx/v5"

	"github.com/zerorayhq/zeroray/internal/contracts"
)

// AdminAudit is an in-memory contracts.AdminAuditAppender for tests of
// workstreams that audit Admin API changes (#141). It applies the checks of
// the contract (a principal in ctx, a known action, a target type and ID, a
// transaction) and records each accepted event with its actor and
// transaction, so a test can check that the event was appended in the same
// transaction as the change. It writes nothing to the transaction.
type AdminAudit struct {
	mu     sync.Mutex
	events []AdminAuditRecord
	// Err, when set, is returned by every call instead of appending, to
	// test the caller's rollback.
	Err error
}

// AdminAuditRecord is one event accepted by AdminAudit.
type AdminAuditRecord struct {
	ID    string
	Actor contracts.Principal
	Tx    pgx.Tx
	Event contracts.AdminAuditEvent
}

var _ contracts.AdminAuditAppender = (*AdminAudit)(nil)

// AppendAdminAudit implements contracts.AdminAuditAppender.
func (a *AdminAudit) AppendAdminAudit(ctx context.Context, tx pgx.Tx, ev contracts.AdminAuditEvent) (string, error) {
	if a.Err != nil {
		return "", a.Err
	}
	p, ok := contracts.PrincipalFromContext(ctx)
	if !ok {
		return "", contracts.ErrNoAdminPrincipal
	}
	if tx == nil {
		return "", errors.New("fakes: admin audit event without a transaction")
	}
	if !contracts.ValidAdminAuditAction(ev.Action) {
		return "", fmt.Errorf("fakes: unknown admin audit action %q", ev.Action)
	}
	if ev.Target.Type == "" || ev.Target.ID == "" {
		return "", errors.New("fakes: admin audit event without target type or ID")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	id := fmt.Sprintf("fake-admin-audit-%d", len(a.events)+1)
	a.events = append(a.events, AdminAuditRecord{ID: id, Actor: p, Tx: tx, Event: ev})
	return id, nil
}

// Events returns a copy of the accepted events in order.
func (a *AdminAudit) Events() []AdminAuditRecord {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]AdminAuditRecord(nil), a.events...)
}
