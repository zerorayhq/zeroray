package adminapi

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/coretest"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
)

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *testClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func idleTimeout(t *testing.T, s adminapi.Settings) int {
	t.Helper()
	if s.Session.IdleTimeoutSeconds == nil {
		t.Fatal("idle_timeout_seconds not set")
	}
	return *s.Session.IdleTimeoutSeconds
}

func setIdleTimeout(t *testing.T, s *Server, seconds int) {
	t.Helper()
	var body adminapi.SettingsUpdate
	if err := json.Unmarshal([]byte(`{"session":{"idle_timeout_seconds":`+itoa(seconds)+`}}`), &body); err != nil {
		t.Fatal(err)
	}
	resp, err := s.UpdateSettings(context.Background(), adminapi.UpdateSettingsRequestObject{Body: &body})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := resp.(adminapi.UpdateSettings200JSONResponse); !ok {
		t.Fatalf("update settings: %#v", resp)
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

// TestReaderSettingsCache covers the settings cache of the WS1 reader
// (NFR-PERF-03, ADR-0089 decision 1): within SettingsCacheTTL
// GetCachedSettings serves its copy without reading the database, so a change made through
// another replica's server is seen at the latest SettingsCacheTTL later; a
// change through the same server is seen at once; callers cannot change
// the cached copy; the Admin API read is never cached.
func TestReaderSettingsCache(t *testing.T) {
	ctx := context.Background()
	pool := coretest.StartDB(t)
	clock := &testClock{t: time.Now()}
	local := &Server{Store: store.New(pool), clock: clock.now}
	other := &Server{Store: store.New(pool)} // another control plane replica
	r := Reader{S: local}

	setIdleTimeout(t, local, 900)
	got, err := r.GetCachedSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if idleTimeout(t, got) != 900 {
		t.Fatalf("idle timeout %d, want 900", idleTimeout(t, got))
	}
	// A caller writing through its copy does not change the cache.
	*got.Session.IdleTimeoutSeconds = 1

	setIdleTimeout(t, other, 1200)
	clock.add(SettingsCacheTTL - time.Millisecond)
	if got, err = r.GetCachedSettings(ctx); err != nil || idleTimeout(t, got) != 900 {
		t.Fatalf("within the TTL: %v %v, want the cached 900", got.Session.IdleTimeoutSeconds, err)
	}
	if v, err := local.GetSettingsValue(ctx); err != nil || idleTimeout(t, v) != 1200 {
		t.Fatalf("GET /settings value: %v %v, want 1200 from the database", v.Session.IdleTimeoutSeconds, err)
	}
	clock.add(time.Millisecond)
	if got, err = r.GetCachedSettings(ctx); err != nil || idleTimeout(t, got) != 1200 {
		t.Fatalf("after the TTL: %v %v, want 1200", got.Session.IdleTimeoutSeconds, err)
	}

	// A local update invalidates at once.
	setIdleTimeout(t, local, 600)
	if got, err = r.GetCachedSettings(ctx); err != nil || idleTimeout(t, got) != 600 {
		t.Fatalf("after a local update: %v %v, want 600", got.Session.IdleTimeoutSeconds, err)
	}
}

func setBreakGlass(t *testing.T, s *Server, enabled bool) {
	t.Helper()
	var body adminapi.SettingsUpdate
	b, _ := json.Marshal(enabled)
	if err := json.Unmarshal([]byte(`{"break_glass":{"enabled":`+string(b)+`}}`), &body); err != nil {
		t.Fatal(err)
	}
	resp, err := s.UpdateSettings(context.Background(), adminapi.UpdateSettingsRequestObject{Body: &body})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := resp.(adminapi.UpdateSettings200JSONResponse); !ok {
		t.Fatalf("update settings: %#v", resp)
	}
}

// TestReaderSettingsUncached covers ADR-0089 decision 1 for security
// settings (section 5.2 break-glass login, FR-ADM-05 approver identity
// provider): the contracts.SettingsReader that WS2 and WS3 use reads the
// database every time, so disabling break-glass login on another control
// plane replica applies to the next read at once, also while the cached
// session-limit copy is still young.
func TestReaderSettingsUncached(t *testing.T) {
	ctx := context.Background()
	pool := coretest.StartDB(t)
	clock := &testClock{t: time.Now()}
	local := &Server{Store: store.New(pool), clock: clock.now}
	other := &Server{Store: store.New(pool)}
	r := Reader{S: local}
	var sr contracts.SettingsReader = r // the path identity's breakGlassEnabled reads

	setBreakGlass(t, local, true)
	if _, err := r.GetCachedSettings(ctx); err != nil { // warm the cache
		t.Fatal(err)
	}
	st, err := sr.GetSettings(ctx)
	if err != nil || st.BreakGlass.Enabled == nil || !*st.BreakGlass.Enabled {
		t.Fatalf("break-glass before disabling: %v %v, want enabled", st.BreakGlass.Enabled, err)
	}
	setBreakGlass(t, other, false)
	st, err = sr.GetSettings(ctx)
	if err != nil || st.BreakGlass.Enabled == nil || *st.BreakGlass.Enabled {
		t.Fatalf("break-glass right after disabling on another replica: %v %v, want disabled", st.BreakGlass.Enabled, err)
	}
	// The cache still holds the old copy; only session limits read it.
	if c, err := r.GetCachedSettings(ctx); err != nil || c.BreakGlass.Enabled == nil || !*c.BreakGlass.Enabled {
		t.Fatalf("cached copy within the TTL: %v %v", c.BreakGlass.Enabled, err)
	}
}
