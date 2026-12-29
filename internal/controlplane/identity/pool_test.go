package identity

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// TestSessionPathsNeedOneConnection covers NFR-PERF-01 and NFR-PERF-03
// (#409): login and GetSession with a due touch read the session limits
// from the settings reader, which takes its own pool connection. Read
// inside the session transaction, every concurrent touch held one
// connection while it waited for a second, and under load the pool stayed
// exhausted until the data plane's deadline (GetSession canceled,
// "settings unavailable, using default session limits"). With a pool of a
// single connection each path must still finish (the old code blocks until the deadline, whatever it is).
func TestSessionPathsNeedOneConnection(t *testing.T) {
	h := newHarnessPool(t, nil, 1)
	f := newFakeIdP(t, "zeroray-portal", "test-client-secret-1", h.clock.Now)
	f.addUser(&fakeUser{sub: "sub-alice", username: "alice", email: "alice@example.org", name: "Alice Example", groups: []string{"engineering"}})
	h.seedIdP(idpA, f, providerKeycloak, "example.org")
	h.settings.mu.Lock()
	h.settings.idleSecs = 1200
	h.settings.mu.Unlock()

	// Bounded calls: on the old code they block until the deadline.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	start, err := h.client.StartLogin(ctx, &edgev1.StartLoginRequest{IdpId: idpA, ReturnUrl: "https://crm.example.org/", Context: testContext})
	if err != nil {
		t.Fatalf("StartLogin: %v", err)
	}
	code, state := f.authorize(start.AuthorizationUrl, "alice")
	res, err := h.client.CompleteLogin(ctx, &edgev1.CompleteLoginRequest{
		Code: code, State: state, BrowserBinding: start.BrowserBinding, Context: testContext,
	})
	if err != nil {
		t.Fatalf("CompleteLogin on a one-connection pool: %v", err)
	}
	if got := res.Session.IdleExpiresAt.AsTime().Sub(res.Session.CreatedAt.AsTime()); got != 20*time.Minute {
		t.Errorf("idle timeout of the new session = %v, want the configured 20m", got)
	}

	// A due touch takes the transaction path, also from several callers.
	h.clock.Add(time.Minute)
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			got, err := h.client.GetSession(ctx, &edgev1.GetSessionRequest{SessionToken: res.SessionToken, Context: testContext, Touch: true})
			if err == nil && !got.Session.IdleExpiresAt.AsTime().Equal(h.clock.Now().Add(20*time.Minute)) {
				t.Errorf("idle expiry after touch = %v", got.Session.IdleExpiresAt.AsTime())
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("GetSession with a due touch on a one-connection pool: %v", err)
		}
	}
	if logs := h.logs.String(); strings.Contains(logs, "settings unavailable") {
		t.Errorf("settings read failed during the test: %s", logs)
	}
}
