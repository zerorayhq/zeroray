package identity

import (
	"context"
	"testing"
	"time"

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
