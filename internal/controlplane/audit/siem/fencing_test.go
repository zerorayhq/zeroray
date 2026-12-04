package siem

import (
	"context"
	"crypto/tls"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/oapi-codegen/nullable"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
)

// TestSIEMFencing covers ADR-0037 item 5 (one writer per destination,
// order kept): delivery runs only while its lock session holds the export
// lock, and a cursor compare-and-set that matches no row stops it.
func TestSIEMFencing(t *testing.T) {
	c := startCluster(t)

	t.Run("NoSendWithoutLock_FR_AUD_04", func(t *testing.T) {
		e := c.newEnv(t, nil)
		r := newReceiver(t)
		dest := e.create(t, tlsDest("fence", r, "kv"))
		e.appendAccess(t, 20)
		d, err := e.svc.load(t.Context(), e.app, dest.Id.String(), false)
		if err != nil || d == nil {
			t.Fatal(err)
		}
		conn, err := e.app.Acquire(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Release()
		if held, err := holdsLock(t.Context(), conn, d.ID); err != nil || held {
			t.Fatalf("lock held before taking it: %v %v", held, err)
		}
		done := make(chan struct{})
		go func() { defer close(done); e.svc.deliver(t.Context(), *d, conn, false) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("delivery without the lock did not stop")
		}
		if n := len(r.messages()); n != 0 {
			t.Fatalf("%d messages sent without the lock", n)
		}
		var got bool
		if err := conn.QueryRow(t.Context(), `SELECT pg_try_advisory_lock($1, $2)`, exportLockKey, lockKey(d.ID)).Scan(&got); err != nil || !got {
			t.Fatal(err)
		}
		if held, err := holdsLock(t.Context(), conn, d.ID); err != nil || !held {
			t.Fatalf("lock not seen: %v %v", held, err)
		}
		// Another session does not see this session's lock as its own.
		other, err := e.app.Acquire(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer other.Release()
		if held, _ := holdsLock(t.Context(), other, d.ID); held {
			t.Fatal("lock seen from another session")
		}
	})

	t.Run("CursorCompareAndSet_FR_AUD_04", func(t *testing.T) {
		e := c.newEnv(t, nil)
		r := newReceiver(t)
		dest := e.create(t, tlsDest("cas", r, "kv"))
		e.appendAccess(t, 3)
		cur, err := e.svc.cursor(t.Context(), e.app, dest.Id.String())
		if err != nil {
			t.Fatal(err)
		}
		if moved, err := e.svc.advance(t.Context(), e.app, dest.Id.String(), cur-1, cur+1, "0193a6f0-0000-7000-8000-00000000e0f1", false); err != nil || moved {
			t.Fatalf("stale compare-and-set moved the cursor: %v %v", moved, err)
		}
		if moved, err := e.svc.advance(t.Context(), e.app, dest.Id.String(), cur, cur+1, "0193a6f0-0000-7000-8000-00000000e0f1", false); err != nil || !moved {
			t.Fatalf("compare-and-set: %v %v", moved, err)
		}
		if now, _ := e.svc.cursor(t.Context(), e.app, dest.Id.String()); now != cur+1 {
			t.Fatalf("cursor %d, want %d", now, cur+1)
		}
	})

	// NFR-SEC-01: TLS 1.3 by default; TLS 1.2 (AEAD suites) only with the
	// legacy opt-in.
	t.Run("TLS13Default_NFR_SEC_01", func(t *testing.T) {
		e := c.newEnv(t, nil)
		r := newReceiverMax(t, tls.VersionTLS12)
		dest := e.create(t, tlsDest("legacy", r, "kv"))
		e.run(t)
		e.appendAccess(t, 5)
		waitFor(t, 10*time.Second, "a delivery error", func() bool {
			g, _ := e.svc.GetSiemDestination(t.Context(), adminapi.GetSiemDestinationRequestObject{Id: *dest.Id})
			b := g.(adminapi.GetSiemDestination200JSONResponse).Body
			return b.Delivery != nil && b.Delivery.LastError != nil
		})
		if n := len(r.messages()); n != 0 {
			t.Fatalf("%d messages over TLS 1.2 without the opt-in", n)
		}

		e2 := c.newEnv(t, func(d *Deps) { d.AllowTLS12 = true })
		r2 := newReceiverMax(t, tls.VersionTLS12)
		e2.create(t, tlsDest("legacy", r2, "kv"))
		e2.run(t)
		want := e2.appendAccess(t, 5)
		waitFor(t, 10*time.Second, "delivery over TLS 1.2", func() bool { return len(ids(r2.messages())) >= len(want) })
		for _, s := range tls12AEADSuites {
			if n := tls.CipherSuiteName(s); !strings.Contains(n, "GCM") && !strings.Contains(n, "CHACHA20_POLY1305") {
				t.Fatalf("non-AEAD suite %s", n)
			}
		}
	})

	// FR-AUD-04: an event that cannot be read or rendered stops delivery at
	// the cursor, is recorded on the destination and audited as a failing
	// siem_delivery.
	t.Run("RenderFailureRecorded_FR_AUD_04", func(t *testing.T) {
		e := c.newEnv(t, nil)
		r := newReceiver(t)
		dest := e.create(t, tlsDest("render", r, "kv"))
		if _, err := e.owner.Exec(t.Context(), `INSERT INTO audit_events (id, time, class, action, outcome, actor_type,
			actor_id, component, prev_hash, hash, event) VALUES (gen_random_uuid(), now(), 'access', 'allow', 'success',
			'user', 'u', 'data_plane', repeat('0', 64), repeat('0', 64), '{"broken": true}')`); err != nil {
			t.Fatal(err)
		}
		e.run(t)
		waitFor(t, 10*time.Second, "the render failure", func() bool {
			return len(e.events(t, "system", "siem_delivery")) > 0
		})
		ev := e.events(t, "system", "siem_delivery")[0]
		if ev["outcome"] != "failure" || ev["target"].(map[string]any)["id"] != dest.Id.String() {
			t.Fatalf("siem_delivery %v", ev)
		}
		g, _ := e.svc.GetSiemDestination(t.Context(), adminapi.GetSiemDestinationRequestObject{Id: *dest.Id})
		if b := g.(adminapi.GetSiemDestination200JSONResponse).Body; b.Delivery == nil || b.Delivery.LastError == nil ||
			!strings.Contains(*b.Delivery.LastError, "rendering") {
			t.Fatalf("delivery %+v", b.Delivery)
		}
	})

	// FR-AUD-02: a destination change whose audit entry cannot be written
	// is rolled back.
	t.Run("ChangeRolledBackWithAudit_FR_AUD_02", func(t *testing.T) {
		e := c.newEnv(t, nil)
		failing, err := New(Deps{Pool: e.app, Audit: failingSink{e.store}, Version: "1.0.0", Hostname: "cp-test"})
		if err != nil {
			t.Fatal(err)
		}
		r := newReceiver(t)
		body := tlsDest("rolled", r, "kv")
		if _, err := failing.CreateSiemDestination(t.Context(), adminapi.CreateSiemDestinationRequestObject{Body: &body}); err == nil {
			t.Fatal("create succeeded without its audit entry")
		}
		var n int
		if err := e.app.QueryRow(t.Context(), `SELECT count(*) FROM siem_destinations`).Scan(&n); err != nil || n != 0 {
			t.Fatalf("%d destinations after a failed audit append: %v", n, err)
		}
	})

	t.Run("PatchClearsTLS_FR_AUD_04_FR_ADM_06", func(t *testing.T) {
		e := c.newEnv(t, nil)
		r := newReceiver(t)
		dest := e.create(t, tlsDest("clear", r, "kv"))
		patch := func(etag string, b adminapi.SiemDestinationUpdate) adminapi.SiemDestination {
			t.Helper()
			resp, err := e.svc.UpdateSiemDestination(t.Context(), adminapi.UpdateSiemDestinationRequestObject{
				Id: *dest.Id, Params: adminapi.UpdateSiemDestinationParams{IfMatch: etag}, Body: &b})
			if err != nil {
				t.Fatal(err)
			}
			ok, isOK := resp.(adminapi.UpdateSiemDestination200JSONResponse)
			if !isOK {
				t.Fatalf("update: %#v", resp)
			}
			return ok.Body
		}
		var b adminapi.SiemDestinationUpdate
		b.Tls = nullable.NewNullableWithValue(adminapi.SiemDestinationTlsUpdate{ServerName: nullable.NewNullableWithValue("")})
		got := patch(*dest.Etag, b)
		if got.Tls == nil || got.Tls.ServerName != nil || got.Tls.CaBundlePem == nil {
			t.Fatalf("empty server_name: %+v", got.Tls)
		}
		b.Tls = nullable.NewNullableWithValue(adminapi.SiemDestinationTlsUpdate{})
		got = patch(*got.Etag, b)
		if got.Tls != nil {
			t.Fatalf("empty tls object: %+v", got.Tls)
		}
		// RFC 7396 null semantics (issue #190, FR-ADM-06): null clears one
		// setting, "tls": null both, and null classes export all classes.
		set := adminapi.SiemDestinationUpdate{Classes: nullable.NewNullableWithValue([]string{"admin"})}
		set.Tls = nullable.NewNullableWithValue(adminapi.SiemDestinationTlsUpdate{
			ServerName: nullable.NewNullableWithValue("siem.test"), CaBundlePem: nullable.NewNullableWithValue(r.pem)})
		got = patch(*got.Etag, set)
		if got.Tls == nil || got.Tls.ServerName == nil || got.Tls.CaBundlePem == nil || got.Classes == nil || len(*got.Classes) != 1 {
			t.Fatalf("set: %+v %v", got.Tls, got.Classes)
		}
		var one adminapi.SiemDestinationUpdate
		one.Tls = nullable.NewNullableWithValue(adminapi.SiemDestinationTlsUpdate{ServerName: nullable.NewNullNullable[string]()})
		got = patch(*got.Etag, one)
		if got.Tls == nil || got.Tls.ServerName != nil || got.Tls.CaBundlePem == nil {
			t.Fatalf("null server_name: %+v", got.Tls)
		}
		var both adminapi.SiemDestinationUpdate
		both.Tls.SetNull()
		both.Classes.SetNull()
		got = patch(*got.Etag, both)
		if got.Tls != nil || got.Classes != nil && len(*got.Classes) != 0 {
			t.Fatalf("null tls and classes: %+v %v", got.Tls, got.Classes)
		}
		long := adminapi.SiemDestinationUpdate{Name: ptr(strings.Repeat("é", 101))}
		resp, err := e.svc.UpdateSiemDestination(t.Context(), adminapi.UpdateSiemDestinationRequestObject{
			Id: *dest.Id, Params: adminapi.UpdateSiemDestinationParams{IfMatch: *got.Etag}, Body: &long})
		if _, ok := resp.(adminapi.UpdateSiemDestination422ApplicationProblemPlusJSONResponse); err != nil || !ok {
			t.Fatalf("101-character name: %T %v", resp, err)
		}
		ok100 := adminapi.SiemDestinationUpdate{Name: ptr(strings.Repeat("é", 100))}
		_ = patch(*got.Etag, ok100)
	})
}

// failingSink fails every transactional append.
type failingSink struct{ AuditSink }

func (failingSink) AppendTx(context.Context, pgx.Tx, []*commonv1.AuditRecord) error {
	return errors.New("audit store unavailable")
}

func TestTruncateUTF8_FR_AUD_04(t *testing.T) {
	m := []byte(strings.Repeat("a", 9) + "€€")
	for n := range len(m) + 2 {
		got := truncateUTF8(m, n)
		if len(got) > max(n, 0) && len(got) != len(m) || !utf8.Valid(got) {
			t.Fatalf("n=%d: %q", n, got)
		}
	}
	if got := truncateUTF8(m, 10); string(got) != strings.Repeat("a", 9) {
		t.Fatalf("cut inside a character: %q", got)
	}
}

// TestLockBackendTerminated_FR_AUD_04: when the database ends the lock
// session during delivery, the exporter stops, takes the lock again and
// delivers every event in order (ADR-0037 item 7).
func TestLockBackendTerminated_FR_AUD_04(t *testing.T) {
	c := startCluster(t)
	e := c.newEnv(t, nil)
	r := newReceiver(t)
	e.create(t, tlsDest("crash", r, "kv"))
	e.run(t)
	want := e.appendAccess(t, 100)
	waitFor(t, 10*time.Second, "first events", func() bool { return len(ids(r.messages())) >= 50 })
	var killed int
	if err := e.owner.QueryRow(t.Context(), `SELECT count(pg_terminate_backend(pid)) FROM pg_locks
		WHERE locktype = 'advisory' AND classid = $1::oid`, int64(exportLockKey)).Scan(&killed); err != nil || killed != 1 {
		t.Fatalf("terminated %d lock sessions: %v", killed, err)
	}
	want = append(want, e.appendAccess(t, 100)...)
	waitFor(t, 15*time.Second, "all events", func() bool { return len(ids(r.messages())) >= len(want) })
	got := ids(r.messages())
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("event %d out of order after the lock session ended", i)
		}
	}
}

// TestExportWaitsAfterLostLockSession_FR_AUD_04: when delivery returns
// because its cursor or lock session is gone, the export loop waits
// PollInterval before taking the lock again instead of spinning.
func TestExportWaitsAfterLostLockSession_FR_AUD_04(t *testing.T) {
	c := startCluster(t)
	e := c.newEnv(t, nil)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var mu sync.Mutex
	var waits []time.Duration
	e.svc.pause = func(_ context.Context, d time.Duration) {
		mu.Lock()
		defer mu.Unlock()
		waits = append(waits, d)
		if len(waits) == 3 {
			cancel()
		}
	}
	locks, err := e.svc.newLockPool()
	if err != nil {
		t.Fatal(err)
	}
	defer locks.Close()
	// No cursor row: every delivery attempt returns at once.
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.svc.export(ctx, destination{ID: uuid.NewString()}, locks)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		cancel()
		t.Fatal("export loop did not pause after delivery returned")
	}
	mu.Lock()
	defer mu.Unlock()
	for i, d := range waits {
		if d != e.svc.d.PollInterval {
			t.Fatalf("wait %d: %v, want PollInterval %v", i, d, e.svc.d.PollInterval)
		}
	}
}
