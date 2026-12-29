package main

import (
	"strings"
	"testing"
	"time"
)

// The default run (500 sessions) with the single allowed test user would
// spend hours logging in, so it is refused up front; 50 users take 5
// minutes.
//
//reqtrace:ignore
func TestLoginTimeGuard(t *testing.T) {
	if got := loginTime(500, 1, 0); got <= maxLoginTime {
		t.Errorf("500 sessions from 1 user: %s, want more than %s", got, maxLoginTime)
	}
	if got := loginTime(500, 50, 0); got != 5*time.Minute {
		t.Errorf("500 sessions from 50 users: %s, want 5m", got)
	}
	// Paced logins: 500 starts 1.3 s apart take longer than the TOTP waits.
	if got := loginTime(500, 100, 1300*time.Millisecond); got != 650*time.Second {
		t.Errorf("500 sessions from 100 users at 1.3 s: %s, want 10m50s", got)
	}
	if code, err := run([]string{"-duration", "1s"}); code != 2 || err == nil || !strings.Contains(err.Error(), "-disposable") {
		t.Errorf("without -disposable: code %d, err %v", code, err)
	}
}
