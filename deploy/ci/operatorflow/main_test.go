package main

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/zerorayhq/zeroray/test/e2e/harness"
)

// TestDeniedPage_FR_ADM_08_FR_CON_01: only the data plane's denied page on
// the application host with reason policy_denied counts as denied.
func TestDeniedPage_FR_ADM_08_FR_CON_01(t *testing.T) {
	const app = "https://op-e2e-rays.zeroray.localhost/"
	page := func(status int, raw, body string) *harness.Page {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return &harness.Page{Status: status, URL: u, Body: body}
	}
	for name, tc := range map[string]struct {
		p    *harness.Page
		want bool
	}{
		"denied page":    {page(http.StatusForbidden, "https://op-e2e-rays.zeroray.localhost/.zeroray/denied?reason=policy_denied", "denied"), true},
		"target reached": {page(http.StatusOK, app, `{"headers":{"X-Zeroray-User":["carol"]}}`), false},
		"other reason":   {page(http.StatusForbidden, "https://op-e2e-rays.zeroray.localhost/.zeroray/denied?reason=no_policy", ""), false},
		"other host":     {page(http.StatusForbidden, "https://portal.zeroray.localhost/.zeroray/denied?reason=policy_denied", ""), false},
		"wrong status":   {page(http.StatusOK, "https://op-e2e-rays.zeroray.localhost/.zeroray/denied?reason=policy_denied", ""), false},
	} {
		if got := deniedPage(tc.p, app, "X-Zeroray-User") == nil; got != tc.want {
			t.Errorf("%s: denied = %v, want %v", name, got, tc.want)
		}
	}
	if !reachedTarget(page(http.StatusOK, app, `{"headers":{"X-Zeroray-User":["bob"]}}`), "X-Zeroray-User") {
		t.Error("the target's answer does not count as reached")
	}
	if hostOf("https://a.zeroray.localhost:8443/x") != "a.zeroray.localhost" {
		t.Error("hostOf keeps the port or path")
	}
}
