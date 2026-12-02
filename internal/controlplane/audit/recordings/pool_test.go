package recordings

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/types/known/timestamppb"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
)

type failingSink struct{}

func (failingSink) Append(context.Context, []*commonv1.AuditRecord) error {
	return errors.New("audit store unavailable")
}

// smallService is the env's service on a pool of n connections, with its
// own audit store on that pool unless sink replaces it.
func (e *env) smallService(t *testing.T, n int32, sink contracts.AuditSink) *Service {
	t.Helper()
	cfg := e.app.Config().Copy()
	cfg.MaxConns = n
	pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	store, err := audit.New(pool, audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	d := e.svc.d
	d.Pool, d.Audit, d.Metrics, d.Active, d.Bytes = pool, store, nil, nil, nil
	if sink != nil {
		d.Audit = sink
	}
	svc, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func (e *env) openMany(t *testing.T, n int) []string {
	t.Helper()
	ids := make([]string, n)
	for i := range ids {
		ids[i] = uuid.Must(uuid.NewV7()).String()
		e.open(t, ids[i], make([]byte, 32))
	}
	return ids
}

func closeReq(id string) *edgev1.CloseRecordingRequest {
	return &edgev1.CloseRecordingRequest{
		RecordingId: id, Reason: edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_USER_DISCONNECT,
		FinalChunkCount: 0, EndedAt: timestamppb.New(baseTime.Add(time.Minute)),
	}
}

func TestRecordingPool(t *testing.T) {
	c := startCluster(t)

	// FR-REC-03, FR-AUD-02 (review of !115): more concurrent closes than
	// pool connections finish, because no transaction is held across the
	// audit append; every recording is anchored.
	t.Run("concurrent closes on a small pool", func(t *testing.T) {
		e := c.newEnv(t)
		ids := e.openMany(t, 8)
		svc := e.smallService(t, 2, nil)
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		var wg sync.WaitGroup
		errs := make([]error, len(ids))
		for i, id := range ids {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, errs[i] = svc.CloseRecording(ctx, closeReq(id))
			}()
		}
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				t.Fatalf("close %d: %v", i, err)
			}
		}
		if n := len(e.events(t, "recording_end")); n != len(ids) {
			t.Fatalf("%d recording_end events, want %d", n, len(ids))
		}
		for _, id := range ids {
			if err := e.svc.Verify(t.Context(), id); err != nil {
				t.Fatalf("verify %s: %v", id, err)
			}
		}
	})

	// FR-REC-03: when the anchor append fails after the state is committed,
	// a repeated close or the job appends the same event; replay reports an
	// integrity failure until then and the recording accepts no chunks.
	t.Run("anchor appended after a failed append", func(t *testing.T) {
		e := c.newEnv(t)
		ids := e.openMany(t, 2)
		broken := e.smallService(t, 4, failingSink{})
		for _, id := range ids {
			if _, err := broken.CloseRecording(t.Context(), closeReq(id)); err == nil {
				t.Fatal("close succeeded without an anchor")
			}
		}
		if n := len(e.events(t, "recording_end")); n != 0 {
			t.Fatalf("%d anchors before reconciling", n)
		}
		if err := e.svc.Verify(t.Context(), ids[0]); !errors.Is(err, ErrIntegrity) {
			t.Fatalf("verify without anchor: %v", err)
		}
		// A repeated close by the data plane appends it.
		res, err := e.svc.CloseRecording(t.Context(), closeReq(ids[0]))
		if err != nil {
			t.Fatal(err)
		}
		// The job appends the other one.
		if err := e.svc.ReconcileAnchors(t.Context()); err != nil {
			t.Fatal(err)
		}
		evs := e.events(t, "recording_end")
		if len(evs) != 2 {
			t.Fatalf("%d anchors, want 2", len(evs))
		}
		if evs[0]["id"] != res.GetAuditEventId() && evs[1]["id"] != res.GetAuditEventId() {
			t.Fatalf("anchor IDs %v %v, close returned %s", evs[0]["id"], evs[1]["id"], res.GetAuditEventId())
		}
		for _, id := range ids {
			if err := e.svc.Verify(t.Context(), id); err != nil {
				t.Fatalf("verify %s: %v", id, err)
			}
		}
		if err := e.svc.ReconcileAnchors(t.Context()); err != nil {
			t.Fatal(err)
		}
		if n := len(e.events(t, "recording_end")); n != 2 {
			t.Fatalf("%d anchors after a second reconcile", n)
		}
	})

	// FR-REC-03 (review of !115): every deletion is claimed before it is
	// audited, so replicas running retention together audit each recording
	// once; a failing audit store neither duplicates events nor blocks the
	// other rows; an interrupted deletion is finished with the same event;
	// an Admin API deletion of a recording another deleter claimed is 204
	// without a second event.
	t.Run("deletions audited once", func(t *testing.T) {
		e := c.newEnv(t)
		ids := e.openMany(t, 4)
		for _, id := range ids {
			if _, err := e.svc.CloseRecording(t.Context(), closeReq(id)); err != nil {
				t.Fatal(err)
			}
		}
		e.advance(31 * 24 * time.Hour)

		// A replica whose audit store fails claims rows but deletes nothing.
		broken := e.smallService(t, 4, failingSink{})
		if err := broken.DeleteExpired(t.Context()); err == nil {
			t.Fatal("retention with a failing audit store reported no error")
		}
		if err := broken.DeleteExpired(t.Context()); err == nil {
			t.Fatal("second run reported no error")
		}
		if n := len(e.events(t, "recording_delete")); n != 0 {
			t.Fatalf("%d events from the failing replica", n)
		}
		var claimed int
		_ = e.app.QueryRow(t.Context(), "SELECT count(*) FROM recordings WHERE delete_event_id IS NOT NULL").Scan(&claimed)
		if claimed != len(ids) {
			t.Fatalf("%d rows claimed, want %d", claimed, len(ids))
		}

		// An administrator deletes one of the claimed recordings: 204, and
		// the deletion stays audited by the claim.
		resp, err := e.svc.DeleteRecording(adminCtx(t), adminapi.DeleteRecordingRequestObject{Id: uuid.MustParse(ids[0])})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := resp.(adminapi.DeleteRecording204Response); !ok {
			t.Fatalf("admin delete of a claimed recording: %T", resp)
		}
		if n := len(e.events(t, "delete")); n != 0 {
			t.Fatalf("%d admin.delete events for a claimed recording", n)
		}

		// Two healthy replicas finish the claimed deletions together.
		other := e.smallService(t, 4, nil)
		var wg sync.WaitGroup
		for _, svc := range []*Service{e.svc, other} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_ = svc.DeleteExpired(t.Context())
			}()
		}
		wg.Wait()
		if err := e.svc.DeleteExpired(t.Context()); err != nil {
			t.Fatal(err)
		}
		dels := e.events(t, "recording_delete")
		if len(dels) != len(ids) {
			t.Fatalf("%d recording_delete events for %d recordings", len(dels), len(ids))
		}
		seen := map[any]bool{}
		for _, ev := range dels {
			tid := ev["target"].(map[string]any)["id"]
			if seen[tid] {
				t.Fatalf("recording %v audited twice", tid)
			}
			seen[tid] = true
		}
		var left int
		_ = e.app.QueryRow(t.Context(), "SELECT count(*) FROM recordings").Scan(&left)
		if left != 0 || len(e.objects.Keys()) != 0 {
			t.Fatalf("%d rows and %d objects left", left, len(e.objects.Keys()))
		}
	})

	// Concurrent retention on fresh expired rows also audits each once.
	t.Run("concurrent retention", func(t *testing.T) {
		e := c.newEnv(t)
		ids := e.openMany(t, 6)
		for _, id := range ids {
			if _, err := e.svc.CloseRecording(t.Context(), closeReq(id)); err != nil {
				t.Fatal(err)
			}
		}
		e.advance(31 * 24 * time.Hour)
		svcs := []*Service{e.svc, e.smallService(t, 2, nil), e.smallService(t, 2, nil)}
		var wg sync.WaitGroup
		for _, svc := range svcs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := svc.DeleteExpired(t.Context()); err != nil {
					t.Error(err)
				}
			}()
		}
		wg.Wait()
		if n := len(e.events(t, "recording_delete")); n != len(ids) {
			t.Fatalf("%d recording_delete events for %d recordings", n, len(ids))
		}
	})

	// The recording_end time and ended_at never pass the server clock.
	t.Run("end time clamped to the server clock", func(t *testing.T) {
		e := c.newEnv(t)
		ids := e.openMany(t, 1)
		req := closeReq(ids[0])
		req.EndedAt = timestamppb.New(baseTime.Add(48 * time.Hour))
		if _, err := e.svc.CloseRecording(t.Context(), req); err != nil {
			t.Fatal(err)
		}
		var ended time.Time
		if err := e.app.QueryRow(t.Context(), "SELECT ended_at FROM recordings WHERE id = $1", ids[0]).Scan(&ended); err != nil {
			t.Fatal(err)
		}
		if now := *e.clock.Load(); !ended.Equal(now) {
			t.Fatalf("ended_at %v, want the server clock %v", ended, now)
		}
		if got := e.events(t, "recording_end")[0]["time"]; got != e.clock.Load().UTC().Format("2006-01-02T15:04:05.000Z") {
			t.Fatalf("recording_end time %v", got)
		}
	})
}
