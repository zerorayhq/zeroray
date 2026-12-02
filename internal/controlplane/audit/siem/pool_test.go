package siem

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
)

// TestRetryingDestinationsKeepPoolFree_FR_AUD_04: many enabled destinations
// whose receiver is unreachable keep retrying, yet hold no connection of the
// shared pool: each export lock lives on its own session outside the pool,
// so the Admin API and other pool users still get connections (#65).
func TestRetryingDestinationsKeepPoolFree_FR_AUD_04(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	c := startCluster(t)
	e := c.newEnv(t, nil)

	// A port with nothing listening: every dial is refused.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	const poolSize, destinations = 3, 4 * 3
	cfg := e.app.Config().Copy()
	cfg.MaxConns = poolSize
	small, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Registered before run, so it closes after the exporters stopped.
	t.Cleanup(small.Close)
	store, err := audit.New(small, audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := New(Deps{Pool: small, Audit: store, Version: "1.0.0", Hostname: "cp-small",
		PollInterval: 20 * time.Millisecond, MaxBackoff: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	for i := range destinations {
		b := adminapi.SiemDestinationCreate{Name: fmt.Sprintf("down-%d", i), Host: "127.0.0.1", Port: &port, Format: "kv"}
		resp, err := svc.CreateSiemDestination(t.Context(), adminapi.CreateSiemDestinationRequestObject{Body: &b})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := resp.(adminapi.CreateSiemDestination201JSONResponse); !ok {
			t.Fatalf("create %d: %#v", i, resp)
		}
	}
	(&env{svc: svc}).run(t)
	e.appendAccess(t, 10)

	// Every destination holds its export lock and is failing.
	waitFor(t, 20*time.Second, "every destination locked and failing", func() bool {
		var locks, failing int
		err := e.owner.QueryRow(t.Context(), `SELECT
			(SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND granted AND classid = $1::oid),
			(SELECT count(*) FROM siem_cursors WHERE last_error IS NOT NULL)`,
			int64(exportLockKey)).Scan(&locks, &failing)
		return err == nil && locks == destinations && failing == destinations
	})

	// While they retry, the Admin API answers from the small pool and the
	// exporters hold none of its connections between statements.
	for i := range 20 {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		resp, err := svc.ListSiemDestinations(ctx, adminapi.ListSiemDestinationsRequestObject{})
		cancel()
		if err != nil {
			t.Fatalf("list %d while destinations retry: %v", i, err)
		}
		ok, isOK := resp.(adminapi.ListSiemDestinations200JSONResponse)
		if !isOK || len(ok.Items) != destinations {
			t.Fatalf("list %d: %#v", i, resp)
		}
		time.Sleep(50 * time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	held := make([]*pgxpool.Conn, 0, poolSize)
	defer func() {
		for _, c := range held {
			c.Release()
		}
	}()
	for i := range poolSize {
		conn, err := small.Acquire(ctx)
		if err != nil {
			t.Fatalf("acquire pool connection %d of %d while destinations retry: %v", i+1, poolSize, err)
		}
		held = append(held, conn)
	}
}
