package edge_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/zerorayhq/zeroray/internal/contracts/contracttest"
	"github.com/zerorayhq/zeroray/internal/contracts/oas"
	"github.com/zerorayhq/zeroray/internal/dataplane/edge"
)

// appHostTransport sends the reserved /.zeroray/ paths of IF-6 to an
// application hostname; everything else goes to the portal host.
type appHostTransport struct{ next http.RoundTripper }

func (t appHostTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if strings.HasPrefix(r.URL.Path, "/.zeroray/") {
		r = r.Clone(r.Context())
		r.URL.Host = crmHost
		r.Host = crmHost
	}
	return t.next.RoundTrip(r)
}

// TestPortalAPIContract covers IF-6 (FR-ACC-04, FR-IDN-05): the Portal API
// conformance suite passes against the real server, with the Edge API fake
// behind it.
func TestPortalAPIContract(t *testing.T) {
	h := newHarness(t)
	c := h.client(false)
	c.Jar = nil
	c.Transport = appHostTransport{next: c.Transport}
	contracttest.RunREST(t, contracttest.RESTTarget{
		Contract: oas.Portal,
		BaseURL:  "https://" + portalHost,
		Client:   c,
		Authenticate: func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: edge.CookiePortal, Value: aliceToken})
			r.Header.Set(edge.HeaderCSRF, edge.CSRFToken(aliceToken))
		},
		RequireSuccess: []string{"getLoginOptions", "startLogin", "completeLogin", "getMe", "listApplications", "launchApplication", "logout",
			"appHostHandoff", "appHostLogout", "appHostError"},
		// appHostLogin (GET /.zeroray/login, FR-IDN-04) was added to IF-6 by
		// the contract change #106; the data plane implements it in a
		// follow-up issue, which removes this entry.
		Skip: []string{"appHostLogin"},
	})
}
