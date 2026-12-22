package main

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/zerorayhq/zeroray/test/e2e/harness"
)

// TestCheckStart_NFR_HA_02: a login start counts only when the control plane
// answered with a redirect to the identity provider.
func TestCheckStart_NFR_HA_02(t *testing.T) {
	page := func(status int, location string) *harness.Page {
		h := http.Header{}
		if location != "" {
			h.Set("Location", location)
		}
		return &harness.Page{Status: status, Header: h}
	}
	for name, c := range map[string]struct {
		page *harness.Page
		ok   bool
	}{
		"redirect to the identity provider": {page(http.StatusFound, "http://keycloak.zeroray.localhost:8080/realms/x/protocol/openid-connect/auth?state=s"), true},
		"see other":                         {page(http.StatusSeeOther, "https://idp.example.com/authorize"), true},
		"error page":                        {page(http.StatusBadGateway, ""), false},
		"rate limited":                      {page(http.StatusTooManyRequests, ""), false},
		"back to the portal":                {page(http.StatusFound, "https://portal.zeroray.localhost/login?error=x"), false},
		"relative redirect":                 {page(http.StatusFound, "/login"), false},
	} {
		t.Run(name, func(t *testing.T) {
			if err := checkStart(c.page, "portal.zeroray.localhost"); (err == nil) != c.ok {
				t.Errorf("checkStart = %v, want ok=%v", err, c.ok)
			}
		})
	}
}

// TestRunNeedsCommand_NFR_HA_02: without a command or a live installation
// the check refuses instead of passing.
func TestRunNeedsCommand_NFR_HA_02(t *testing.T) {
	if err := run(nil, io.Discard); err == nil || !strings.Contains(err.Error(), "-cmd is required") {
		t.Errorf("run without -cmd = %v", err)
	}
	t.Setenv("ZERORAY_E2E_TARGET", "")
	if err := run([]string{"-cmd", "true"}, io.Discard); err == nil {
		t.Error("run without a live installation passed")
	}
}

// TestTallyDuring_NFR_HA_02 (issue #307): only successful logins that were
// under way while the command ran count toward -min-logins-during.
func TestTallyDuring_NFR_HA_02(t *testing.T) {
	base := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	at := func(s int) time.Time { return base.Add(time.Duration(s) * time.Second) }
	res := &tally{counts: map[string]int{}, logins: [][2]time.Time{
		{at(0), at(5)},   // before
		{at(8), at(12)},  // overlaps the start
		{at(12), at(18)}, // inside
		{at(18), at(25)}, // overlaps the end
		{at(21), at(30)}, // after
	}}
	if got := res.during(at(10), at(20)); got != 3 {
		t.Errorf("during = %d, want 3", got)
	}
	res.addSince("login", at(11), errors.New("boom"))
	if got := res.during(at(10), at(20)); got != 3 {
		t.Errorf("a failed login counted: during = %d, want 3", got)
	}
	if len(res.failures) != 1 || res.counts["login"] != 1 {
		t.Errorf("failure not recorded: %+v %v", res.failures, res.counts)
	}
}
