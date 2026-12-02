package policy

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// writeCountryDB writes a MaxMind DB format country database with the
// GeoLite2-Country record layout (ADR-0032).
func writeCountryDB(t testing.TB, path string, networks map[string]string) {
	t.Helper()
	tree, err := mmdbwriter.New(mmdbwriter.Options{DatabaseType: "Test-Country", IncludeReservedNetworks: true, RecordSize: 24})
	if err != nil {
		t.Fatal(err)
	}
	for cidr, iso := range networks {
		_, n, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		rec := mmdbtype.Map{"country": mmdbtype.Map{"iso_code": mmdbtype.String(iso)}}
		if err := tree.Insert(n, rec); err != nil {
			t.Fatal(err)
		}
	}
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tree.WriteTo(f); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

// TestGeoIP covers the local country database of section 5.3 (FR-POL-02
// country rule, ADR-0032): lookups, IPv4-mapped addresses, unknown
// locations, malformed codes, reload of a replaced file and start-up errors.
func TestGeoIP(t *testing.T) {
	path := filepath.Join(t.TempDir(), "country.mmdb")
	writeCountryDB(t, path, map[string]string{
		"198.51.100.0/24": "CZ", "203.0.113.0/24": "DE", "2001:db8::/32": "AT", "192.0.2.0/24": "xx",
	})
	g, err := OpenGeoIP(path)
	if err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]string{
		"198.51.100.23": "CZ", "203.0.113.9": "DE", "2001:db8::1": "AT", "::ffff:198.51.100.23": "CZ",
		"10.1.2.3": "", "192.0.2.1": "", "2001:db9::1": "",
	} {
		if got := g.Country(netip.MustParseAddr(ip)); got != want {
			t.Errorf("Country(%s) = %q, want %q", ip, got, want)
		}
	}
	if g.Country(netip.Addr{}) != "" {
		t.Error("invalid address located")
	}
	var nilGeo *GeoIP
	if nilGeo.Country(netip.MustParseAddr("198.51.100.23")) != "" {
		t.Error("nil database located")
	}

	if loaded, err := g.Reload(); err != nil || loaded {
		t.Fatalf("unchanged file reloaded: %v %v", loaded, err)
	}
	writeCountryDB(t, path, map[string]string{"198.51.100.0/24": "SK"})
	future := time.Now().Add(time.Hour)
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatal(err)
	}
	if loaded, err := g.Reload(); err != nil || !loaded {
		t.Fatalf("replaced file not reloaded: %v %v", loaded, err)
	}
	if got := g.Country(netip.MustParseAddr("198.51.100.23")); got != "SK" {
		t.Errorf("after reload %q, want SK", got)
	}
	// A broken replacement keeps the previous database.
	if err := os.WriteFile(path, []byte("not a database"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Reload(); err == nil {
		t.Error("broken file loaded")
	}
	if got := g.Country(netip.MustParseAddr("198.51.100.23")); got != "SK" {
		t.Errorf("after failed reload %q, want SK", got)
	}

	if _, err := OpenGeoIP(filepath.Join(t.TempDir(), "missing.mmdb")); err == nil {
		t.Error("missing database opened")
	}
	h := newHarness(t, nil)
	if _, err := New(Config{Store: h.store, Signer: h.signer, Applications: h.apps, Sessions: h.sessions, SessionStore: h.tokens,
		Audit: h.audit, GeoIPDatabase: filepath.Join(t.TempDir(), "missing.mmdb")}); err == nil {
		t.Error("control plane starts with a configured but missing GeoIP database")
	}
}

type countryMap map[string]string

func (m countryMap) Country(ip netip.Addr) string { return m[ip.String()] }

func (h *harness) setCountries(c CountryLookup) {
	h.svc.enrich = enricher{countries: c}
	h.svc.pdp.enrich = h.svc.enrich
}

const (
	uaChromeWin  = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
	uaSafariMac  = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15"
	uaFirefoxOld = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:115.0) Gecko/20100101 Firefox/115.0"
)

// TestSaveAcceptsContextRuleTypes: every rule type except webhook can be
// saved now that the control plane enriches the context (FR-POL-02).
func TestSaveAcceptsContextRuleTypes(t *testing.T) {
	h := newHarness(t, nil)
	for name, root := range map[string]string{
		"user":                userRule("a"),
		"group":               groupRule("g"),
		"browser":             `{"rule":"browser","in":["chrome","firefox","edge","safari"]}`,
		"browser_min_version": `{"rule":"browser_min_version","min":{"chrome":130,"firefox":128}}`,
		"os":                  `{"rule":"os","in":["windows","macos","linux","ios","android","chromeos"]}`,
		"date_range":          `{"rule":"date_range","from":"2026-12-01","to":"2026-12-31"}`,
		"time_period":         `{"rule":"time_period","days":["fri","sat"],"from":"22:00","to":"06:00"}`,
		"country":             `{"rule":"country","in":["CZ","SK"]}`,
		"ip_range":            `{"rule":"ip_range","in":["10.0.0.0/8","2001:db8::/32"]}`,
		"mfa":                 `{"rule":"mfa","methods":["otp","hwk"],"acr":["phr"]}`,
	} {
		if r := create(t, h, "P "+name, KindPolicy, root); r == nil {
			t.Fatal("nil")
		} else if _, ok := r.(adminapi.CreatePolicy201JSONResponse); !ok {
			t.Errorf("%s rejected: %s", name, problemDetail(r))
		}
	}
	if r := createDoc(t, h, "P zone", KindPolicy, `{"schema":"zeroray.policy/v1","timezone":"Europe/Prague","root":`+
		`{"rule":"time_period","days":["mon"],"from":"08:00","to":"24:00"}}`); r == nil {
		t.Fatal("nil")
	} else if _, ok := r.(adminapi.CreatePolicy201JSONResponse); !ok {
		t.Errorf("time zone rejected: %s", problemDetail(r))
	}
}

// TestDecisionsUseEnrichedContext: live decisions read the country from
// GeoIP and the browser and OS from the User-Agent and Client Hints of the
// request context (section 5.3, FR-POL-02, FR-POL-04).
func TestDecisionsUseEnrichedContext(t *testing.T) {
	h := newHarness(t, nil)
	h.setCountries(countryMap{"198.51.100.23": "CZ", "203.0.113.9": "US"})
	h.sessions.put("tok", session("0193a6f0-0000-7000-8000-00000000d101", "0193a6f0-0000-7000-8000-00000000e101", "grp-ops"))
	c := edgev1.NewAccessServiceClient(serve(t, h))

	appFor := func(name, root string) string {
		id := newAppID()
		h.apps.put(app(id, name, h.createPolicy(t, name, KindPolicy, root)))
		return id
	}
	country := appFor("country", `{"rule":"country","in":["CZ","SK"]}`)
	browser := appFor("browser", `{"all":[{"rule":"browser","in":["chrome","edge"]},{"rule":"browser_min_version","min":{"chrome":130,"edge":130}}]}`)
	osApp := appFor("os", `{"rule":"os","in":["macos"]}`)
	notWin := appFor("not-windows", `{"not":{"rule":"os","in":["windows"]}}`)
	mfa := appFor("mfa", `{"rule":"mfa","methods":["otp"]}`)

	for _, tc := range []struct {
		name  string
		app   string
		rc    *edgev1.RequestContext
		allow bool
	}{
		{"country CZ", country, &edgev1.RequestContext{ClientIp: "198.51.100.23", UserAgent: uaChromeWin}, true},
		{"country US", country, &edgev1.RequestContext{ClientIp: "203.0.113.9", UserAgent: uaChromeWin}, false},
		{"country unknown", country, &edgev1.RequestContext{ClientIp: "192.0.2.7", UserAgent: uaChromeWin}, false},
		{"country mapped v4", country, &edgev1.RequestContext{ClientIp: "::ffff:198.51.100.23", UserAgent: uaChromeWin}, true},
		{"chrome 140", browser, &edgev1.RequestContext{ClientIp: exIP, UserAgent: uaChromeWin}, true},
		{"firefox", browser, &edgev1.RequestContext{ClientIp: exIP, UserAgent: uaFirefoxOld}, false},
		{"client hints edge", browser, &edgev1.RequestContext{ClientIp: exIP, UserAgent: uaChromeWin, ClientHints: map[string]string{
			"sec-ch-ua": `"Microsoft Edge";v="141", "Chromium";v="141", "Not A(Brand";v="24"`}}, true},
		{"client hints old chrome", browser, &edgev1.RequestContext{ClientIp: exIP, UserAgent: uaChromeWin, ClientHints: map[string]string{
			"sec-ch-ua": `"Google Chrome";v="120", "Chromium";v="120"`}}, false},
		{"macos", osApp, &edgev1.RequestContext{ClientIp: exIP, UserAgent: uaSafariMac}, true},
		{"windows is not macos", osApp, &edgev1.RequestContext{ClientIp: exIP, UserAgent: uaChromeWin}, false},
		{"platform hint macos", osApp, &edgev1.RequestContext{ClientIp: exIP, UserAgent: uaChromeWin, ClientHints: map[string]string{"sec-ch-ua-platform": `"macOS"`}}, true},
		{"not windows", notWin, &edgev1.RequestContext{ClientIp: exIP, UserAgent: uaSafariMac}, true},
		{"unknown os is not windows", notWin, &edgev1.RequestContext{ClientIp: exIP, UserAgent: "curl/8.10.1"}, true},
		{"mfa otp", mfa, &edgev1.RequestContext{ClientIp: exIP, UserAgent: exUA}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := c.Authorize(context.Background(), &edgev1.AuthorizeRequest{SessionToken: "tok", ApplicationId: tc.app, Context: tc.rc})
			if err != nil {
				t.Fatal(err)
			}
			if got := r.Decision.GetGrant() != nil; got != tc.allow {
				t.Fatalf("allowed = %v, want %v (%v)", got, tc.allow, r.Decision.GetDenial().GetReason())
			}
			if !tc.allow && r.Decision.GetDenial().GetReason() != edgev1.DenyReason_DENY_REASON_POLICY_DENIED {
				t.Errorf("reason %v", r.Decision.GetDenial().GetReason())
			}
		})
	}
}

type evalContext = struct {
	ClientHints *map[string]string `json:"client_hints,omitempty"`
	ClientIp    *string            `json:"client_ip,omitempty"`
	Country     *string            `json:"country,omitempty"`
	Time        *time.Time         `json:"time,omitempty"`
	UserAgent   *string            `json:"user_agent,omitempty"`
}

type evalSubject = struct {
	Acr     *string             `json:"acr,omitempty"`
	Amr     *[]string           `json:"amr,omitempty"`
	Groups  *[]string           `json:"groups,omitempty"`
	IdpId   adminapi.ResourceId `json:"idp_id"`
	Subject string              `json:"subject"`
}

// TestDryRunEnrichment: the dry run enriches the described context like a
// live decision, honours the country override, the application context and
// assumed webhook verdicts, and never writes audit entries (FR-POL-06,
// ADR-0032).
func TestDryRunEnrichment(t *testing.T) {
	h := newHarness(t, nil)
	h.setCountries(countryMap{"198.51.100.23": "CZ"})
	hd := h.svc.AdminHandlers()
	pid := h.createPolicy(t, "Hygiene", KindPolicy, `{"all":[{"rule":"country","in":["CZ"]},{"rule":"browser","in":["safari"]},`+
		`{"rule":"os","in":["macos"]},{"rule":"time_period","days":["mon","tue","wed","thu","fri"],"from":"07:00","to":"19:00"}]}`)
	disabledApp := newAppID()
	a := app(disabledApp, "off", pid)
	a.Enabled = false
	h.apps.put(a)
	enabledApp := newAppID()
	h.apps.put(app(enabledApp, "on", pid))
	// Tuesday 2026-11-24 10:00 in Prague (09:00 UTC).
	workday := time.Date(2026, 11, 24, 9, 0, 0, 0, time.UTC)
	night := time.Date(2026, 11, 24, 21, 30, 0, 0, time.UTC)

	eval := func(body adminapi.EvaluationRequest) adminapi.EvaluatePolicyResponseObject {
		t.Helper()
		body.Subject = evalSubject{IdpId: uuid.MustParse(exIDP), Subject: "carol"}
		r, err := hd.EvaluatePolicy(adminCtx, adminapi.EvaluatePolicyRequestObject{Id: uuid.MustParse(pid), Body: &body})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	result := func(r adminapi.EvaluatePolicyResponseObject) adminapi.EvaluatePolicy200JSONResponse {
		t.Helper()
		res, ok := r.(adminapi.EvaluatePolicy200JSONResponse)
		if !ok {
			t.Fatalf("got %T %s", r, problemDetail(r))
		}
		return res
	}

	res := result(eval(adminapi.EvaluationRequest{Context: &evalContext{ClientIp: ptr("198.51.100.23"), UserAgent: ptr(uaSafariMac), Time: &workday}}))
	if res.Decision != adminapi.EvaluationResultDecisionAllow || len(res.Trace) != 5 {
		t.Fatalf("GeoIP and user agent: %+v", res)
	}
	res = result(eval(adminapi.EvaluationRequest{Context: &evalContext{ClientIp: ptr("198.51.100.23"), UserAgent: ptr(uaSafariMac), Time: &night}}))
	if res.Decision != adminapi.EvaluationResultDecisionDeny || res.Reason != adminapi.EvaluationResultReasonPolicyDenied || deref(res.DecidingPath) != "/root/all/3" {
		t.Fatalf("outside the time window: %+v", res)
	}
	res = result(eval(adminapi.EvaluationRequest{Context: &evalContext{ClientIp: ptr("192.0.2.1"), Country: ptr("CZ"), UserAgent: ptr(uaSafariMac), Time: &workday}}))
	if res.Decision != adminapi.EvaluationResultDecisionAllow {
		t.Fatalf("country override: %+v", res)
	}
	res = result(eval(adminapi.EvaluationRequest{Context: &evalContext{ClientIp: ptr("192.0.2.1"), UserAgent: ptr(uaSafariMac), Time: &workday}}))
	if res.Decision != adminapi.EvaluationResultDecisionDeny || deref(res.DecidingPath) != "/root/all/0" {
		t.Fatalf("unknown country: %+v", res)
	}
	res = result(eval(adminapi.EvaluationRequest{Context: &evalContext{Country: ptr("CZ"), UserAgent: ptr(uaChromeWin), Time: &workday,
		ClientHints: &map[string]string{"Sec-CH-UA-Platform": `"macOS"`}}}))
	if res.Decision != adminapi.EvaluationResultDecisionDeny || deref(res.DecidingPath) != "/root/all/1" {
		t.Fatalf("chrome is not safari, hints read case-insensitively: %+v", res)
	}

	missing := uuid.Must(uuid.NewV7())
	if r := eval(adminapi.EvaluationRequest{ApplicationId: &missing}); r == nil {
		t.Fatal("nil")
	} else if _, ok := r.(adminapi.EvaluatePolicy422ApplicationProblemPlusJSONResponse); !ok {
		t.Fatalf("unknown application: %T", r)
	}
	off := uuid.MustParse(disabledApp)
	res = result(eval(adminapi.EvaluationRequest{ApplicationId: &off, Context: &evalContext{Country: ptr("CZ"), UserAgent: ptr(uaSafariMac), Time: &workday}}))
	if res.Decision != adminapi.EvaluationResultDecisionDeny || res.Reason != adminapi.EvaluationResultReasonApplicationDisabled || len(res.Trace) != 0 {
		t.Fatalf("disabled application: %+v", res)
	}
	on := uuid.MustParse(enabledApp)
	res = result(eval(adminapi.EvaluationRequest{ApplicationId: &on, Context: &evalContext{Country: ptr("CZ"), UserAgent: ptr(uaSafariMac), Time: &workday}}))
	if res.Decision != adminapi.EvaluationResultDecisionAllow {
		t.Fatalf("enabled application: %+v", res)
	}

	// A draft with a webhook rule: no call, an assumed verdict decides.
	wh := "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a85"
	draft := docOf(t, `{"all":[`+userRule("carol")+`,{"rule":"webhook","endpoint":"`+wh+`"}]}`)
	res = result(eval(adminapi.EvaluationRequest{Document: &draft}))
	if res.Decision != adminapi.EvaluationResultDecisionDeny || res.Reason != adminapi.EvaluationResultReasonPending {
		t.Fatalf("webhook without assumed verdict: %+v", res)
	}
	verdicts := map[string]adminapi.EvaluationRequestWebhookVerdicts{wh: "allow"}
	res = result(eval(adminapi.EvaluationRequest{Document: &draft, WebhookVerdicts: &verdicts}))
	if res.Decision != adminapi.EvaluationResultDecisionAllow {
		t.Fatalf("assumed allow: %+v", res)
	}
	verdicts[wh] = "error"
	res = result(eval(adminapi.EvaluationRequest{Document: &draft, WebhookVerdicts: &verdicts}))
	if res.Decision != adminapi.EvaluationResultDecisionDeny || res.Reason != adminapi.EvaluationResultReasonPolicyDenied {
		t.Fatalf("assumed error: %+v", res)
	}
	if n := len(h.audit.all()); n != 0 {
		t.Errorf("dry run wrote %d audit entries", n)
	}
}
