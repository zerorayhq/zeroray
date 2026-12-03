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

// TestPortalAPIContract covers IF-6 (FR-ACC-04, FR-IDN-04, FR-IDN-05): the Portal API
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
			"appHostHandoff", "appHostLogin", "appHostLogout", "appHostError"},
		// Access request endpoints (FR-POL-08 to FR-POL-10, ADR-0069) are
		// contract only until WS4 implements them; remove this when it does.
		Skip: []string{"listRequestableApplications", "listAccessRequests", "createAccessRequest", "cancelAccessRequest"},
	})
}
