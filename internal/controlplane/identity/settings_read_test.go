package identity

import (
	"context"
	"testing"
	"time"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
)

// splitSettings answers GetSettings with the stored settings and
// GetCachedSettings with an older copy, as WS1's reader does within its
// cache TTL after a change on another replica.
type splitSettings struct{ fresh, cached adminapi.Settings }

func (f splitSettings) GetSettings(context.Context) (adminapi.Settings, error) { return f.fresh, nil }
func (f splitSettings) GetCachedSettings(context.Context) (adminapi.Settings, error) {
	return f.cached, nil
}

// TestSecuritySettingsReadUncached covers ADR-0089 decision 1 (section 5.2
// break-glass login, FR-IDN-06 session limits): disabling break-glass
// login applies at once, because breakGlassEnabled reads the uncached
// GetSettings; only the session limits read the cached copy.
func TestSecuritySettingsReadUncached(t *testing.T) {
	h := newHarness(t, nil)
	h.s.breakGlassPassword = &argon2idHash{}
	var fresh, cached adminapi.Settings
	fresh.BreakGlass.Enabled, cached.BreakGlass.Enabled = ptr(false), ptr(true)
	fresh.Session.IdleTimeoutSeconds, cached.Session.IdleTimeoutSeconds = ptr(300), ptr(900)
	h.s.settings = splitSettings{fresh: fresh, cached: cached}
	ctx := context.Background()
	if h.s.breakGlassEnabled(ctx) {
		t.Error("break-glass login enabled from the cached copy after it was disabled")
	}
	if idle, _ := h.s.sessionLimits(ctx); idle != 900*time.Second {
		t.Errorf("session limits read %v, want the cached 15m", idle)
	}
}
