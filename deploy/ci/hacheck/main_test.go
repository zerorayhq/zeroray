package main

import (
	"io"
	"net/http"
	"strings"
	"testing"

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
