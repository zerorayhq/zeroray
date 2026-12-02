package identity

import (
	"context"
	"testing"
	"time"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// TestActiveSessions covers FR-MON-02 (zeroray_controlplane_sessions_active,
// #139): only portal sessions that are not ended, idle or past their
// lifetime count, also before the sweep has ended them.
func TestActiveSessions(t *testing.T) {
	h := newHarness(t, nil)
	h.settings.idleSecs, h.settings.absoluteSec = 600, 1800
	f := newFakeIdP(t, "zeroray-portal", "test-client-secret-m", h.clock.Now)
	f.addUser(&fakeUser{sub: "sub-alice", username: "alice"})
	h.seedIdP(idpA, f, providerKeycloak)
	ctx := context.Background()
	count := func(want int) {
		t.Helper()
		n, err := h.s.ActiveSessions(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if n != want {
			t.Errorf("ActiveSessions = %d, want %d", n, want)
		}
	}
	count(0)
	a := h.login(f, idpA, "alice", "")
	b := h.login(f, idpA, "alice", "")
	c := h.login(f, idpA, "alice", "")
	count(3)

	if _, err := h.client.Logout(ctx, &edgev1.LogoutRequest{SessionToken: a.SessionToken, Context: testContext}); err != nil {
		t.Fatal(err)
	}
	count(2)

	// b is used, c is not: after the idle timeout only b counts, without a sweep.
	h.clock.Add(6 * time.Minute)
	if _, err := h.client.GetSession(ctx, &edgev1.GetSessionRequest{SessionToken: b.SessionToken, Touch: true}); err != nil {
		t.Fatal(err)
	}
	h.clock.Add(5 * time.Minute)
	count(1)
	_ = c

	// Past the absolute lifetime b no longer counts, although its idle
	// expiry is still ahead.
	if _, err := h.db.Exec(ctx, `UPDATE sessions SET idle_expires_at = $2, expires_at = $3 WHERE id = $1`,
		b.Session.SessionId, h.clock.Now().Add(5*time.Minute), h.clock.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	count(0)

	// Admin sessions are not user sessions.
	if _, err := h.db.Exec(ctx, `UPDATE sessions SET kind = 'admin', ended_at = NULL, ended_reason = NULL,
		idle_expires_at = $1, expires_at = $1`, h.clock.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	count(0)
}
