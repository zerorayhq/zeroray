package identity

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// storedTouch returns the stored last use and idle expiry of a session and
// the last use of its user.
func (h *harness) storedTouch(sessionID string) (lastSeen, idleExp, userSeen time.Time) {
	h.t.Helper()
	if err := h.db.QueryRow(context.Background(), `SELECT s.last_seen_at, s.idle_expires_at, u.last_seen_at
		FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = $1`, sessionID).Scan(&lastSeen, &idleExp, &userSeen); err != nil {
		h.t.Fatal(err)
	}
	return lastSeen, idleExp, userSeen
}

// TestDeferredSessionTouch covers the deferred touch of ADR-0089 decision 2
// (FR-IDN-06, NFR-PERF-03): while Run writes touches, a due plain touch
// answers with the extended idle expiry at once and is stored by the next
// write, for the session and its user; a touch near the idle expiry, a
// changed request context and a touch without a running writer are
// stored synchronously; the expiry sweep writes the queued touches first,
// and a queued touch never revives or extends an ended session.
func TestDeferredSessionTouch(t *testing.T) {
	h := newHarness(t, nil)
	h.settings.idleSecs, h.settings.absoluteSec = 600, 7200
	f := newFakeIdP(t, "zeroray-portal", "test-client-secret-t", h.clock.Now)
	f.addUser(&fakeUser{sub: "sub-alice", username: "alice"})
	h.seedIdP(idpA, f, providerKeycloak)
	ctx := context.Background()
	a := h.login(f, idpA, "alice", "")
	id := a.Session.SessionId
	touch := func(rc *edgev1.RequestContext) *edgev1.GetSessionResponse {
		t.Helper()
		r, err := h.client.GetSession(ctx, &edgev1.GetSessionRequest{SessionToken: a.SessionToken, Context: rc, Touch: true})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	// Without a running writer the touch is synchronous, as before.
	h.clock.Add(10 * time.Second)
	touch(testContext)
	if seen, _, _ := h.storedTouch(id); !seen.Equal(h.clock.Now()) {
		t.Fatalf("touch without writer: stored last use %v, want %v", seen, h.clock.Now())
	}

	h.s.setTouchWriter(true)
	h.clock.Add(10 * time.Second)
	before, beforeIdle, _ := h.storedTouch(id)
	r := touch(testContext)
	want := h.clock.Now().Add(600 * time.Second)
	if got := r.GetSession().GetIdleExpiresAt().AsTime(); !got.Equal(want) {
		t.Errorf("deferred touch answers idle expiry %v, want %v", got, want)
	}
	if seen, idle, _ := h.storedTouch(id); !seen.Equal(before) || !idle.Equal(beforeIdle) {
		t.Errorf("deferred touch stored at once: %v %v", seen, idle)
	}
	if err := h.s.flushTouches(ctx); err != nil {
		t.Fatal(err)
	}
	if seen, idle, user := h.storedTouch(id); !seen.Equal(h.clock.Now()) || !idle.Equal(want) || !user.Equal(h.clock.Now()) {
		t.Errorf("after the write: session %v idle %v user %v, want %v, %v, %v", seen, idle, user, h.clock.Now(), want, h.clock.Now())
	}

	// A changed request context is stored synchronously and reported.
	h.clock.Add(time.Second)
	moved := &edgev1.RequestContext{ClientIp: "203.0.113.9", UserAgent: testContext.UserAgent}
	if r := touch(moved); !r.GetContextChanged() {
		t.Error("context change not reported")
	}
	if seen, _, _ := h.storedTouch(id); !seen.Equal(h.clock.Now()) {
		t.Errorf("context change: stored last use %v, want %v", seen, h.clock.Now())
	}

	// Less than touchSyncMargin before the idle expiry: synchronous.
	h.clock.Add(600*time.Second - touchSyncMargin + time.Second)
	touch(moved)
	if seen, _, _ := h.storedTouch(id); !seen.Equal(h.clock.Now()) {
		t.Errorf("touch near the idle expiry: stored last use %v, want %v", seen, h.clock.Now())
	}

	// The sweep writes queued touches before it looks for idle sessions.
	h.clock.Add(10 * time.Second)
	touch(moved)
	h.clock.Add(595 * time.Second) // past the stored idle expiry, not past the queued one
	if _, err := h.s.SweepExpired(ctx); err != nil {
		t.Fatal(err)
	}
	if r, err := h.client.GetSession(ctx, &edgev1.GetSessionRequest{SessionToken: a.SessionToken, Context: moved}); err != nil {
		t.Fatalf("session ended by the sweep despite its queued touch: %v %v", r, err)
	}

	// A queued touch does not change an ended session.
	b := h.login(f, idpA, "alice", "")
	h.clock.Add(10 * time.Second)
	if _, err := h.client.GetSession(ctx, &edgev1.GetSessionRequest{SessionToken: b.SessionToken, Context: testContext, Touch: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.client.Logout(ctx, &edgev1.LogoutRequest{SessionToken: b.SessionToken, Context: testContext}); err != nil {
		t.Fatal(err)
	}
	endedSeen, endedIdle, _ := h.storedTouch(b.Session.SessionId)
	if err := h.s.flushTouches(ctx); err != nil {
		t.Fatal(err)
	}
	if seen, idle, _ := h.storedTouch(b.Session.SessionId); !seen.Equal(endedSeen) || !idle.Equal(endedIdle) {
		t.Errorf("queued touch changed an ended session: %v %v", seen, idle)
	}
}

// TestConcurrentTouchWritesDoNotDeadlock covers the lock order of
// writeTouches (FR-IDN-06, ADR-0089 decision 2): two replicas writing
// touches of overlapping sessions and users at the same time lock the rows
// in the same order and never deadlock (SQLSTATE 40P01).
func TestConcurrentTouchWritesDoNotDeadlock(t *testing.T) {
	h := newHarness(t, nil)
	h.settings.idleSecs, h.settings.absoluteSec = 600, 7200
	f := newFakeIdP(t, "zeroray-portal", "test-client-secret-t", h.clock.Now)
	h.seedIdP(idpA, f, providerKeycloak)
	var ids []string
	for _, name := range []string{"alice", "bob", "carol", "dave"} {
		f.addUser(&fakeUser{sub: "sub-" + name, username: name})
		for range 3 {
			r := h.login(f, idpA, name, "")
			ids = append(ids, r.Session.SessionId)
		}
	}
	ctx := context.Background()
	for i := range 40 {
		h.clock.Add(time.Second)
		now := h.clock.Now()
		// Two overlapping halves plus the whole set, in separate maps.
		sets := [][]string{ids[:len(ids)*2/3], ids[len(ids)/3:], ids}
		errs := make(chan error, len(sets))
		var wg sync.WaitGroup
		for k, set := range sets {
			pending := map[string]pendingTouch{}
			for _, id := range set {
				pending[id] = pendingTouch{lastSeen: now.Add(time.Duration(k) * time.Millisecond), idleExp: now.Add(600 * time.Second)}
			}
			wg.Go(func() { errs <- h.s.writeTouches(ctx, pending) })
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("round %d: concurrent touch writes failed: %v", i, err)
			}
		}
	}
	for _, id := range ids {
		if seen, _, user := h.storedTouch(id); seen.Before(h.clock.Now()) || user.Before(seen) {
			t.Errorf("session %s: stored last use %v, user %v, want at least %v", id, seen, user, h.clock.Now())
		}
	}
}

// TestFailedTouchWriteDoesNotStopSweep covers FR-IDN-06 with ADR-0089
// decision 2: when the touch write before the expiry sweep fails, the
// failure is logged and the sweep still ends expired sessions. The touch
// fails with a data error (22P02), which would repeat, so it is dropped
// rather than queued again.
func TestFailedTouchWriteDoesNotStopSweep(t *testing.T) {
	h := newHarness(t, nil)
	h.settings.idleSecs, h.settings.absoluteSec = 600, 7200
	f := newFakeIdP(t, "zeroray-portal", "test-client-secret-t", h.clock.Now)
	f.addUser(&fakeUser{sub: "sub-alice", username: "alice"})
	h.seedIdP(idpA, f, providerKeycloak)
	ctx := context.Background()
	a := h.login(f, idpA, "alice", "")

	h.s.setTouchWriter(true)
	defer h.s.setTouchWriter(false)
	// A touch that PostgreSQL rejects (not a UUID) makes the write fail.
	h.s.touches.mu.Lock()
	h.s.touches.pending = map[string]pendingTouch{"not-a-uuid": {lastSeen: h.clock.Now(), idleExp: h.clock.Now()}}
	h.s.touches.mu.Unlock()

	h.clock.Add(601 * time.Second)
	n, err := h.s.SweepExpired(ctx)
	if err != nil {
		t.Fatalf("sweep failed with the touch write: %v", err)
	}
	if n != 1 {
		t.Errorf("sweep ended %d sessions, want 1", n)
	}
	if _, err := h.client.GetSession(ctx, &edgev1.GetSessionRequest{SessionToken: a.SessionToken, Context: testContext}); status.Code(err) != codes.Unauthenticated {
		t.Errorf("expired session after the sweep: %v, want Unauthenticated", err)
	}
	if !strings.Contains(h.logs.String(), "session touch write before the sweep failed") {
		t.Errorf("failed touch write not logged: %s", h.logs.String())
	}
	h.s.touches.mu.Lock()
	_, queued := h.s.touches.pending["not-a-uuid"]
	h.s.touches.mu.Unlock()
	if queued {
		t.Error("touch with a data error queued again; it would block every later touch write")
	}
	if !strings.Contains(h.logs.String(), "session touches dropped") {
		t.Errorf("dropped touches not logged: %s", h.logs.String())
	}
}

// TestRunTouchesFinalWrite covers runTouches (FR-IDN-06, ADR-0089
// decision 2): while it runs, a due plain touch is deferred; when its
// context ends it stops deferring and writes the queued touches.
func TestRunTouchesFinalWrite(t *testing.T) {
	h := newHarness(t, nil)
	h.settings.idleSecs, h.settings.absoluteSec = 600, 7200
	f := newFakeIdP(t, "zeroray-portal", "test-client-secret-t", h.clock.Now)
	f.addUser(&fakeUser{sub: "sub-alice", username: "alice"})
	h.seedIdP(idpA, f, providerKeycloak)
	a := h.login(f, idpA, "alice", "")
	id := a.Session.SessionId

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.s.runTouches(ctx); close(done) }()
	active := func() bool { h.s.touches.mu.Lock(); defer h.s.touches.mu.Unlock(); return h.s.touches.active }
	for deadline := time.Now().Add(5 * time.Second); !active(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("runTouches did not start")
		}
	}
	h.clock.Add(10 * time.Second)
	if _, err := h.client.GetSession(context.Background(), &edgev1.GetSessionRequest{SessionToken: a.SessionToken, Context: testContext, Touch: true}); err != nil {
		t.Fatal(err)
	}
	h.s.touches.mu.Lock()
	_, queued := h.s.touches.pending[id]
	h.s.touches.mu.Unlock()
	if seen, _, _ := h.storedTouch(id); !queued && !seen.Equal(h.clock.Now()) {
		t.Fatal("touch neither queued nor written")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("runTouches did not stop")
	}
	if active() {
		t.Error("touches still deferred after runTouches stopped")
	}
	if seen, idle, user := h.storedTouch(id); !seen.Equal(h.clock.Now()) || !idle.Equal(h.clock.Now().Add(600*time.Second)) || !user.Equal(h.clock.Now()) {
		t.Errorf("final write: session %v idle %v user %v, want %v", seen, idle, user, h.clock.Now())
	}
}

// TestPermanentTouchError covers FR-IDN-06 (ADR-0089 decision 2): touches
// that fail with a data or integrity error are dropped instead of queued
// again, so one bad touch cannot block every later touch write; other
// errors keep them queued.
func TestPermanentTouchError(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{&pgconn.PgError{Code: "23505"}, true},
		{&pgconn.PgError{Code: "22P02"}, true},
		{fmt.Errorf("write: %w", &pgconn.PgError{Code: "23514"}), true},
		{&pgconn.PgError{Code: "40P01"}, false},
		{&pgconn.PgError{Code: "57014"}, false},
		{context.DeadlineExceeded, false},
	} {
		if got := permanentTouchError(tc.err); got != tc.want {
			t.Errorf("permanentTouchError(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}
