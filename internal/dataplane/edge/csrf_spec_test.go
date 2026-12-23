package edge_test

import (
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/zerorayhq/zeroray/api"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/dataplane/edge"
)

// portalPostPaths returns the paths of every POST operation of the Portal
// API (IF-6) served on the portal host, read from api/openapi/portal.yaml.
// Operations with their own servers entry (the application host paths
// under /.zeroray/) are not Portal API calls.
func portalPostPaths(t *testing.T) []string {
	t.Helper()
	raw, err := api.OpenAPI.ReadFile("openapi/portal.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	var out []string
	for p, item := range doc.Paths {
		if _, ok := item["servers"]; ok {
			continue
		}
		if _, ok := item["post"]; ok {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

var pathParam = regexp.MustCompile(`\{[^}]+\}`)

// TestCSRFRequiredForEveryPortalPost covers section 6.6 (IF-6) and
// section 8.3: every state-changing Portal API call needs the CSRF token
// bound to the session (review control ID-07). The operations come from
// portal.yaml, so a new POST operation is checked without changing this
// test. A call with a valid session but a missing, wrong or another
// session's token gets 403 csrf_token_invalid and reaches no control
// plane RPC.
func TestCSRFRequiredForEveryPortalPost(t *testing.T) {
	paths := portalPostPaths(t)
	// Guard against a parser that finds nothing: the four POST operations
	// of IF-6 must be among them.
	for _, want := range []string{"/applications/{id}:launch", "/logout", "/access-requests", "/access-requests/{id}:cancel"} {
		found := false
		for _, p := range paths {
			found = found || p == want
		}
		if !found {
			t.Fatalf("portal.yaml POST operations %v lack %s", paths, want)
		}
	}
	h := newHarness(t)
	c := accessRequestClient(h)
	rpcs := []string{
		edgev1.AccessService_Authorize_FullMethodName,
		edgev1.AuthService_Logout_FullMethodName,
		edgev1.AccessRequestService_CreateAccessRequest_FullMethodName,
		edgev1.AccessRequestService_CancelAccessRequest_FullMethodName,
	}
	calls := func() int {
		n := 0
		for _, m := range rpcs {
			n += len(h.api.CallsTo(m))
		}
		return n
	}
	for _, p := range paths {
		path := pathParam.ReplaceAllString(p, requestID)
		if strings.HasPrefix(p, "/applications/") {
			path = pathParam.ReplaceAllString(p, crmID)
		}
		for _, tc := range []struct{ name, tok string }{
			{"missing", ""}, {"wrong", "wrong"}, {"other session", edge.CSRFToken(bobToken)},
		} {
			tok := tc.tok
			t.Run(p+"/"+tc.name, func(t *testing.T) {
				before := calls()
				req, err := http.NewRequest(http.MethodPost, "https://"+portalHost+"/api/portal/v1"+path, strings.NewReader(validBody))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Content-Type", "application/json")
				req.AddCookie(&http.Cookie{Name: edge.CookiePortal, Value: aliceToken})
				if tok != "" {
					req.Header.Set(edge.HeaderCSRF, tok)
				}
				resp, err := c.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				b, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				body := string(b)
				if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, `"csrf_token_invalid"`) {
					t.Fatalf("POST %s: status %d %s, want 403 csrf_token_invalid", path, resp.StatusCode, body)
				}
				if n := calls() - before; n != 0 {
					t.Fatalf("POST %s without a valid CSRF token reached the control plane %d times", path, n)
				}
			})
		}
	}
}
