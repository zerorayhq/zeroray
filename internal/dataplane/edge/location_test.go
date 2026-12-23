package edge_test

import (
	"net/http"
	"testing"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/dataplane/edge"
)

// TestRedirectToTargetHostRewritten covers FR-ACC-02 (ADR-0087, #48): a
// target that redirects to the host name it receives in Host sends the
// browser to the application's public host over HTTPS, with the browser's
// port; a redirect to another application's host is not touched.
func TestRedirectToTargetHostRewritten(t *testing.T) {
	h := newHarness(t, func(h *harness, _ *edge.Options) {
		h.snapHook = func(s *edgev1.ConfigSnapshot) {
			for _, a := range s.GetApplications() {
				if a.GetApplicationId() == crmID {
					a.Http.UpstreamHostHeader = "crm.internal.test"
				}
			}
		}
	})
	h.tunnels.backends[crmID] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/other" {
			http.Redirect(w, r, "http://"+wikiHost+"/x", http.StatusFound)
			return
		}
		w.Header().Set("Location", "http://"+r.Host+"/login?next=%2Fa")
		w.Header().Set("Refresh", "0; url=http://"+r.Host+"/later")
		w.WriteHeader(http.StatusFound)
	})
	c := h.client(false)
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	login(c, aliceToken)

	// The handoff redirects come first; follow them until the target answers.
	u := "https://" + crmHost + "/a"
	var resp response
	for range 10 {
		resp, _ = get(t, c, u)
		loc := resp.Header.Get("Location")
		if resp.StatusCode != http.StatusFound || loc == "" || resp.Header.Get("Refresh") != "" {
			break
		}
		next, err := resp.Request.URL.Parse(loc)
		if err != nil {
			t.Fatal(err)
		}
		u = next.String()
	}
	if got := resp.Header.Get("Location"); got != "https://"+crmHost+"/login?next=%2Fa" {
		t.Fatalf("Location = %q (status %d)", got, resp.StatusCode)
	}
	if got := resp.Header.Get("Refresh"); got != "0; url=https://"+crmHost+"/later" {
		t.Fatalf("Refresh = %q", got)
	}

	// A browser on a non-default public port keeps it.
	resp, _ = get(t, c, "https://"+crmHost+":8443/a")
	if got := resp.Header.Get("Location"); got != "https://"+crmHost+":8443/login?next=%2Fa" {
		t.Fatalf("Location on port 8443 = %q (status %d)", got, resp.StatusCode)
	}

	resp, _ = get(t, c, "https://"+crmHost+":8443/other")
	if got := resp.Header.Get("Location"); got != "http://"+wikiHost+"/x" {
		t.Fatalf("redirect to another application rewritten: %q", got)
	}
}
