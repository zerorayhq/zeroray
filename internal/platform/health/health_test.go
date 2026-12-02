package health

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func get(t *testing.T, h http.Handler) (int, Result) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	var res Result
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("body is not JSON: %v", err)
	}
	return rec.Code, res
}

// TestLivenessIgnoresChecks covers the liveness endpoint (FR-MON-02).
func TestLivenessIgnoresChecks(t *testing.T) {
	c := New(0)
	c.Register("db", func(context.Context) error { return errors.New("down") })
	if code, _ := get(t, c.LiveHandler()); code != http.StatusOK {
		t.Fatalf("liveness = %d, want 200", code)
	}
}

// TestReadiness covers the readiness endpoint and its check results
// (FR-MON-02).
func TestReadiness(t *testing.T) {
	c := New(50 * time.Millisecond)
	if code, _ := get(t, c.ReadyHandler()); code != http.StatusOK {
		t.Fatalf("readiness without checks = %d", code)
	}
	c.Register("ok", func(context.Context) error { return nil })
	c.Register("slow", func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() })
	code, res := get(t, c.ReadyHandler())
	if code != http.StatusServiceUnavailable || res.Checks["ok"] != "ok" || res.Checks["slow"] == "ok" {
		t.Fatalf("got %d %+v", code, res)
	}
	c.Register("slow", func(context.Context) error { return nil })
	if code, _ := get(t, c.ReadyHandler()); code != http.StatusOK {
		t.Fatalf("readiness after fix = %d", code)
	}
	c.SetDraining()
	if code, res := get(t, c.ReadyHandler()); code != http.StatusServiceUnavailable || res.Checks["shutdown"] == "" {
		t.Fatalf("draining readiness = %d %+v", code, res)
	}
}

// TestCachedCheckLimitsDependencyCalls covers ADR-0008: a cached check queries
// its dependency at most once per ttl, however often readiness is probed.
func TestCachedCheckLimitsDependencyCalls(t *testing.T) {
	// A fake clock: the cache window does not depend on how fast a loaded CI
	// runner serves the ten requests.
	clock := time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC)
	orig := now
	now = func() time.Time { return clock }
	t.Cleanup(func() { now = orig })

	calls := 0
	fail := false
	check := Cached(func(context.Context) error {
		calls++
		if fail {
			return errors.New("token gone")
		}
		return nil
	}, 50*time.Millisecond)
	c := New(0)
	c.Register("pkcs11", check)
	for range 10 {
		if code, _ := get(t, c.ReadyHandler()); code != http.StatusOK {
			t.Fatalf("readiness = %d", code)
		}
	}
	if calls != 1 {
		t.Fatalf("dependency queried %d times within ttl, want 1", calls)
	}
	fail = true
	clock = clock.Add(49 * time.Millisecond)
	if code, _ := get(t, c.ReadyHandler()); code != http.StatusOK || calls != 1 {
		t.Fatalf("just before ttl: %d, %d calls", code, calls)
	}
	clock = clock.Add(time.Millisecond)
	if code, res := get(t, c.ReadyHandler()); code != http.StatusServiceUnavailable || res.Checks["pkcs11"] != "token gone" {
		t.Fatalf("after ttl: %d %+v", code, res)
	}
	if calls != 2 {
		t.Fatalf("dependency queried %d times, want 2", calls)
	}
}

// TestCachedCheckIgnoresCallerCancellation covers ADR-0008: a probe that gives
// up early does not make readiness fail for the whole ttl.
func TestCachedCheckIgnoresCallerCancellation(t *testing.T) {
	check := Cached(func(ctx context.Context) error {
		select {
		case <-time.After(20 * time.Millisecond):
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}, time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	_ = check(ctx)
	if err := check(context.Background()); err != nil {
		t.Fatalf("cached result after a cancelled caller: %v", err)
	}
}
