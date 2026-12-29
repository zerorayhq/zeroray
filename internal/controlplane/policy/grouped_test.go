package policy

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// groupedRecorder is an audit sink with AppendWith, as WS9's store: it
// runs the queued statements and records the events in one transaction.
type groupedRecorder struct {
	*auditRecorder
	pool  *pgxpool.Pool
	calls atomic.Int32
	fail  error
}

func (g *groupedRecorder) AppendWith(ctx context.Context, records []*commonv1.AuditRecord, writes *pgx.Batch) error {
	g.calls.Add(1)
	if g.fail != nil {
		return g.fail
	}
	tx, err := g.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if err := tx.SendBatch(ctx, writes).Close(); err != nil {
		return err
	}
	if err := g.Append(ctx, records); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// clockApps is an application reader that also returns the database clock
// with the application (adminapi.Reader.GetApplicationAt).
type clockApps struct {
	*fakeApps
	at    time.Time
	calls atomic.Int32
}

func (c *clockApps) GetApplicationAt(ctx context.Context, id string) (adminapi.Application, time.Time, error) {
	c.calls.Add(1)
	a, err := c.GetApplication(ctx, id)
	return a, c.at, err
}

// TestGrantRecordedWithAudit covers ADR-0089 decisions 3, 5 and 6
// (NFR-PERF-03, FR-AUD-01, FR-POL-04): with WS9's AppendWith the grant
// record commits in the transaction of the decision's audit event, so an
// allow commits once and its grant never exists without its event; when
// that transaction fails the decision fails as unavailable and no grant
// is recorded; the issue time recorded is the database clock that the
// application reader returned with the application; and the policy read
// by application ID falls back to the policy the application names.
func TestGrantRecordedWithAudit(t *testing.T) {
	pgMu.Lock()
	defer pgMu.Unlock()
	st, owner := pgStoreWithOwner(t)
	at := time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond)
	var sink *groupedRecorder
	var apps *clockApps
	h := newHarnessWith(t, st, func(c *Config) {
		sink = &groupedRecorder{auditRecorder: c.Audit.(*auditRecorder), pool: st.Pool}
		apps = &clockApps{fakeApps: c.Applications.(*fakeApps), at: at}
		c.Audit, c.Applications = sink, apps
	})
	if !h.svc.pdp.grouped.ok() || h.svc.pdp.appPolicies == nil {
		t.Fatal("grouped grant recording or the policy read by application is off with PGStore and AppendWith")
	}
	h.sessions.put(exToken, exampleSession(t))
	pid := h.createPolicy(t, "Ops", KindPolicy, groupRule("grp-ops"))
	h.apps.put(app(exApp, "crm", pid))
	c := edgev1.NewAccessServiceClient(serve(t, h))
	ctx := context.Background()
	grants := func() int {
		t.Helper()
		var n int
		if err := owner.QueryRow(ctx, `SELECT count(*) FROM access_grants`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	r, err := c.Authorize(ctx, &edgev1.AuthorizeRequest{SessionToken: exToken, ApplicationId: exApp, Context: reqCtx()})
	if err != nil || r.GetDecision().GetGrant() == nil {
		t.Fatalf("Authorize: %v %v", r, err)
	}
	jti := r.GetDecision().GetGrant().GetJti()
	var issued time.Time
	if err := owner.QueryRow(ctx, `SELECT issued_at FROM access_grants WHERE jti = $1`, jti).Scan(&issued); err != nil {
		t.Fatalf("grant not recorded: %v", err)
	}
	if !issued.Equal(at) {
		t.Errorf("recorded issue time %v, want the clock read with the application %v", issued, at)
	}
	if sink.calls.Load() != 1 || apps.calls.Load() != 1 {
		t.Errorf("AppendWith called %d times, GetApplicationAt %d times, want 1 and 1", sink.calls.Load(), apps.calls.Load())
	}
	found := false
	for _, ev := range sink.events {
		if d, ok := ev["details"].(map[string]any); ok && d["grant_jti"] == jti {
			found = true
		}
	}
	if !found {
		t.Error("audit event of the allow does not name the grant")
	}

	before := grants()
	sink.fail = errors.New("audit store down")
	_, err = c.Authorize(ctx, &edgev1.AuthorizeRequest{SessionToken: exToken, ApplicationId: exApp, Context: reqCtx()})
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("Authorize with a failing audit transaction: %v, want Unavailable", err)
	}
	if grants() != before {
		t.Error("grant recorded although its audit transaction failed")
	}
}
