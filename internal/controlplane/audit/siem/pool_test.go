package siem

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
)

// smallPoolEnv is a SIEM service on a shared pool of poolSize connections
// with destinations that point at a port nothing listens on, so every
// delivery attempt is refused and retried.
type smallPoolEnv struct {
	*env
	pool *pgxpool.Pool
	svc  *Service
	ids  []string
}

// smallPoolApp is the application name of the small pool's sessions.
const smallPoolApp = "siem-small-pool"

func newSmallPoolEnv(t *testing.T, poolSize int32, destinations int, tune func(*pgxpool.Config, *Deps)) *smallPoolEnv {
	t.Helper()
	e := startCluster(t).newEnv(t, nil)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	cfg := e.app.Config().Copy()
	cfg.MaxConns = poolSize
	// The lock pool copies the setting, so appSessions counts both pools.
	cfg.ConnConfig.RuntimeParams["application_name"] = smallPoolApp
	d := Deps{Version: "1.0.0", Hostname: "cp-small",
		PollInterval: 20 * time.Millisecond, MaxBackoff: 200 * time.Millisecond}
	if tune != nil {
		tune(cfg, &d)
	}
	small, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Registered before the service runs, so it closes after the exporters
	// stopped.
	t.Cleanup(small.Close)
	store, err := audit.New(small, audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	d.Pool, d.Audit = small, store
	svc, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	se := &smallPoolEnv{env: e, pool: small, svc: svc}
	for i := range destinations {
		b := adminapi.SiemDestinationCreate{Name: fmt.Sprintf("down-%d", i), Host: "127.0.0.1", Port: &port, Format: "kv"}
		resp, err := svc.CreateSiemDestination(t.Context(), adminapi.CreateSiemDestinationRequestObject{Body: &b})
		if err != nil {
			t.Fatal(err)
		}
		ok, isOK := resp.(adminapi.CreateSiemDestination201JSONResponse)
		if !isOK {
			t.Fatalf("create %d: %#v", i, resp)
		}
		se.ids = append(se.ids, ok.Body.Id.String())
	}
	return se
}

// exportLocks counts the export locks granted in this database.
func (se *smallPoolEnv) exportLocks(t *testing.T) int {
	t.Helper()
	var n int
	if err := se.owner.QueryRow(t.Context(), `SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND granted
		AND classid = $1::oid AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`,
		int64(exportLockKey)).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// failing counts the destinations with a recorded delivery error.
func (se *smallPoolEnv) failing(t *testing.T) int {
	t.Helper()
	var n int
	if err := se.owner.QueryRow(t.Context(), `SELECT count(*) FROM siem_cursors WHERE last_error IS NOT NULL`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// appSessions counts the database sessions of the small pool and its lock
// sessions in this database.
func (se *smallPoolEnv) appSessions(t *testing.T) int {
	t.Helper()
	var n int
	if err := se.owner.QueryRow(t.Context(), `SELECT count(*) FROM pg_stat_activity
		WHERE application_name = $1 AND datname = current_database()`, smallPoolApp).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// assertPoolFree shows that the Admin API answers from the shared pool and
// that every connection of it can be taken while the exporters run.
func (se *smallPoolEnv) assertPoolFree(t *testing.T) {
	t.Helper()
	for i := range 20 {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		resp, err := se.svc.ListSiemDestinations(ctx, adminapi.ListSiemDestinationsRequestObject{})
		cancel()
		if err != nil {
			t.Fatalf("list %d while destinations retry: %v", i, err)
		}
		ok, isOK := resp.(adminapi.ListSiemDestinations200JSONResponse)
		if !isOK || len(ok.Items) != len(se.ids) {
			t.Fatalf("list %d: %#v", i, resp)
		}
		time.Sleep(50 * time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	size := int(se.pool.Config().MaxConns)
	held := make([]*pgxpool.Conn, 0, size)
	defer func() {
		for _, c := range held {
			c.Release()
		}
	}()
	for i := range size {
		conn, err := se.pool.Acquire(ctx)
		if err != nil {
			t.Fatalf("acquire pool connection %d of %d while destinations retry: %v", i+1, size, err)
		}
		held = append(held, conn)
	}
}

// TestRetryingDestinationsKeepPoolFree_FR_AUD_04: many enabled destinations
// whose receiver is unreachable keep retrying, yet hold no connection of the
// shared pool: each export lock lives on a session of the separate lock
// pool, so the Admin API and other pool users still get connections.
func TestRetryingDestinationsKeepPoolFree_FR_AUD_04(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	const poolSize, destinations = 3, 12
	se := newSmallPoolEnv(t, poolSize, destinations, func(_ *pgxpool.Config, d *Deps) { d.LockSessions = destinations })
	(&env{svc: se.svc}).run(t)
	se.appendAccess(t, 10)

	waitFor(t, 20*time.Second, "every destination locked and failing", func() bool {
		return se.exportLocks(t) == destinations && se.failing(t) == destinations
	})
	se.assertPoolFree(t)
	if n := se.appSessions(t); n > poolSize+destinations {
		t.Fatalf("%d database sessions, want at most %d (pool) + %d (lock sessions)", n, poolSize, destinations)
	}
}

// TestLockSessionsCapped_FR_AUD_04: with more destinations than lock
// sessions, the replica exports only as many destinations as it has lock
// sessions and opens no more database connections; the others wait without
// touching the shared pool and take over a session once one comes free.
func TestLockSessionsCapped_FR_AUD_04(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	const poolSize, lockSessions, destinations = 3, 2, 6
	se := newSmallPoolEnv(t, poolSize, destinations, func(_ *pgxpool.Config, d *Deps) { d.LockSessions = lockSessions })
	se.svc.slotWait = 100 * time.Millisecond
	(&env{svc: se.svc}).run(t)
	se.appendAccess(t, 10)

	waitFor(t, 20*time.Second, "the lock sessions in use", func() bool { return se.exportLocks(t) == lockSessions })
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if n := se.exportLocks(t); n > lockSessions {
			t.Fatalf("%d export locks with %d lock sessions", n, lockSessions)
		}
		if n := se.appSessions(t); n > poolSize+lockSessions {
			t.Fatalf("%d database sessions, want at most %d (pool) + %d (lock sessions)", n, poolSize, lockSessions)
		}
		time.Sleep(50 * time.Millisecond)
	}
	se.assertPoolFree(t)
	// Destinations that wait are not recorded as failing: another replica
	// may export them.
	if n := se.failing(t); n != lockSessions {
		t.Fatalf("%d destinations with an error, want the %d that hold a lock session", n, lockSessions)
	}

	// Disabling the exported destinations frees their sessions for the
	// destinations that waited.
	var exported []string
	for _, id := range se.ids {
		var held bool
		if err := se.owner.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory'
			AND granted AND classid = $1::oid AND objid = $2::oid
			AND database = (SELECT oid FROM pg_database WHERE datname = current_database()))`,
			int64(uint32(exportLockKey)), int64(uint32(lockKey(id)))).Scan(&held); err != nil { // #nosec G115 -- oids are the unsigned keys.
			t.Fatal(err)
		}
		if held {
			exported = append(exported, id)
		}
	}
	if len(exported) != lockSessions {
		t.Fatalf("exported destinations %v, want %d", exported, lockSessions)
	}
	if _, err := se.owner.Exec(t.Context(), `UPDATE siem_destinations SET enabled = false WHERE id = ANY($1::uuid[])`, exported); err != nil {
		t.Fatal(err)
	}
	se.svc.kick()
	waitFor(t, 20*time.Second, "waiting destinations take over the lock sessions", func() bool {
		return se.exportLocks(t) == lockSessions && se.failing(t) == 2*lockSessions
	})
}

// TestSlowLockSessionNotWaiterError_FR_AUD_04: while the lock sessions of
// other destinations are still being opened, a destination that finds no
// free session within the slot wait is waiting, not failing. Opening a lock
// session here takes longer than the slot wait, so every waiter's wait ends
// while the sessions it waits for are still connecting (issue #219).
func TestSlowLockSessionNotWaiterError_FR_AUD_04(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	const poolSize, lockSessions, destinations = 3, 2, 6
	var slow atomic.Bool
	se := newSmallPoolEnv(t, poolSize, destinations, func(cfg *pgxpool.Config, d *Deps) {
		d.LockSessions = lockSessions
		cfg.MinConns = poolSize
		cfg.BeforeConnect = func(ctx context.Context, _ *pgx.ConnConfig) error {
			if slow.Load() {
				select {
				case <-time.After(300 * time.Millisecond):
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			return nil
		}
	})
	// Open every connection of the shared pool before connects slow down,
	// so only the lock sessions are slow to open.
	waitFor(t, 10*time.Second, "the shared pool warm", func() bool { return se.pool.Stat().TotalConns() == poolSize })
	slow.Store(true)
	se.svc.slotWait = 50 * time.Millisecond
	(&env{svc: se.svc}).run(t)
	se.appendAccess(t, 10)

	waitFor(t, 20*time.Second, "the lock sessions in use and failing", func() bool {
		return se.exportLocks(t) == lockSessions && se.failing(t) >= lockSessions
	})
	time.Sleep(500 * time.Millisecond) // many more slot waits end
	rows, err := se.owner.Query(t.Context(), `SELECT destination_id::text, last_error FROM siem_cursors WHERE last_error IS NOT NULL`)
	if err != nil {
		t.Fatal(err)
	}
	errs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (string, error) {
		var id, msg string
		err := r.Scan(&id, &msg)
		return id + ": " + msg, err
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(errs) != lockSessions {
		t.Fatalf("destinations with an error %q, want the %d that hold a lock session", errs, lockSessions)
	}
	for _, e := range errs {
		if strings.Contains(e, "export lock session") {
			t.Fatalf("waiting destination recorded as failing: %s", e)
		}
	}
}

// TestLockSessionFailureVisible_FR_AUD_04: when the lock session cannot be
// opened, the failure is recorded in the destination's last error and
// audited once, not retried silently. The lock pool runs the shared pool's
// connection hooks.
func TestLockSessionFailureVisible_FR_AUD_04(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	const poolSize = 3
	var refuse atomic.Bool
	se := newSmallPoolEnv(t, poolSize, 1, func(cfg *pgxpool.Config, _ *Deps) {
		cfg.MinConns = poolSize
		cfg.BeforeConnect = func(context.Context, *pgx.ConnConfig) error {
			if refuse.Load() {
				return errors.New("test: connection refused by hook")
			}
			return nil
		}
	})
	// Open every connection of the shared pool before connects fail.
	waitFor(t, 10*time.Second, "the shared pool warm", func() bool { return se.pool.Stat().TotalConns() == poolSize })
	refuse.Store(true)
	(&env{svc: se.svc}).run(t)

	waitFor(t, 20*time.Second, "the lock session error recorded", func() bool {
		var msg *string
		err := se.owner.QueryRow(t.Context(), `SELECT last_error FROM siem_cursors WHERE destination_id = $1`, se.ids[0]).Scan(&msg)
		return err == nil && msg != nil && strings.Contains(*msg, "opening the export lock session") &&
			strings.Contains(*msg, "refused by hook") && strings.Contains(*msg, "cp-small")
	})
	time.Sleep(500 * time.Millisecond) // several more attempts
	var n int
	for _, ev := range se.events(t, "system", "siem_delivery") {
		if tg, _ := ev["target"].(map[string]any); tg["id"] == se.ids[0] {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d system.siem_delivery events for repeated lock session failures, want 1", n)
	}
	if se.exportLocks(t) != 0 {
		t.Fatal("export lock taken although lock sessions cannot be opened")
	}
}
