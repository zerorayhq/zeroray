package edge_test

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	"github.com/zerorayhq/zeroray/internal/dataplane/edge"
)

// TestClientErrorsLogged covers FR-MON-01 with #146: every 4xx answer the
// edge itself gives is logged with its problem code, the control plane's
// reason when there is one, and the request ID the browser saw, without
// the query string; a missing session (401) is logged at Debug only, and
// 4xx answers of the published application are not logged.
func TestClientErrorsLogged(t *testing.T) {
	logs := &syncBuffer{}
	h := newHarness(t, func(h *harness, o *edge.Options) {
		o.Logger = slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	})
	h.api.Handle(edgev1.AuthService_StartLogin_FullMethodName, fakes.Unary(
		func(context.Context, *edgev1.StartLoginRequest) (*edgev1.StartLoginResponse, error) {
			return nil, status.Error(codes.InvalidArgument, "identity provider disabled")
		}))
	c := h.client(false)
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	for _, tc := range []struct{ path, want string }{
		{"/api/portal/v1/auth/start?return_to=" + url.QueryEscape("https://evil.example.com/"), "code=return_to_not_allowed"},
		{"/api/portal/v1/auth/start?idp=0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a80&login_hint=secret-hint", `cause="rpc error: code = InvalidArgument desc = identity provider disabled"`},
	} {
		resp, _ := get(t, c, "https://"+portalHost+tc.path)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s: status %d", tc.path, resp.StatusCode)
		}
		rid := resp.Header.Get("X-Request-ID")
		var line string
		for _, l := range strings.Split(logs.String(), "\n") {
			if strings.Contains(l, "client error answered") && strings.Contains(l, "request_id="+rid) {
				line = l
			}
		}
		if rid == "" || line == "" || !strings.Contains(line, tc.want) || !strings.Contains(line, "status=400") || !strings.Contains(line, "level=INFO") {
			t.Fatalf("%s: no Info log line with request ID %q and %s:\n%s", tc.path, rid, tc.want, logs.String())
		}
	}
	if strings.Contains(logs.String(), "secret-hint") || strings.Contains(logs.String(), "evil.example.com") {
		t.Fatalf("query string logged:\n%s", logs.String())
	}

	// A missing session: 401 at Debug.
	resp, _ := get(t, c, "https://"+portalHost+"/api/portal/v1/me")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("/me without a session: %d", resp.StatusCode)
	}
	rid := resp.Header.Get("X-Request-ID")
	if !hasLine(logs.String(), "request_id="+rid, "level=DEBUG", "status=401") {
		t.Fatalf("401 not logged at Debug:\n%s", logs.String())
	}

	// A 404 from the published application is its own answer: not logged.
	h.tunnels.backends[crmID] = http.NotFoundHandler()
	app := h.client(false)
	login(app, aliceToken)
	resp, _ = get(t, app, "https://"+crmHost+"/missing")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("application 404: %d", resp.StatusCode)
	}
	if rid := resp.Header.Get("X-Request-ID"); rid != "" && hasLine(logs.String(), "request_id="+rid, "client error answered") {
		t.Fatalf("application 404 logged as an edge client error:\n%s", logs.String())
	}
}

// hasLine reports whether one log line contains every part.
func hasLine(logs string, parts ...string) bool {
	for _, l := range strings.Split(logs, "\n") {
		ok := true
		for _, p := range parts {
			ok = ok && strings.Contains(l, p)
		}
		if ok {
			return true
		}
	}
	return false
}

// TestTunnelStreamLogged_FR_MON_01 checks that the edge logs every tunnel
// stream it opens with the request ID the browser saw, the same ID it puts
// into StreamOpen.request_id for the ray, so one request can be followed
// from the edge into the ray (FR-MON-01, api/spec/observability.md section
// 4.1), and that the record never carries the access grant (section 4.2).
func TestTunnelStreamLogged_FR_MON_01(t *testing.T) {
	logs := &syncBuffer{}
	h := newHarness(t, func(h *harness, o *edge.Options) {
		o.Logger = slog.New(slog.NewTextHandler(logs, nil))
	})
	h.tunnels.backends[crmID] = echoBackend("crm")
	c := h.client(false)
	login(c, aliceToken)
	resp, body := get(t, c, "https://"+crmHost+"/reports")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	rid := resp.Header.Get("X-Request-ID")
	if rid == "" {
		t.Fatal("no X-Request-ID on the application response")
	}
	h.tunnels.mu.Lock()
	var sent, token string
	if n := len(h.tunnels.opens); n > 0 {
		sent, token = h.tunnels.opens[n-1].GetRequestId(), h.tunnels.opens[n-1].GetAccessGrant()
	}
	h.tunnels.mu.Unlock()
	if sent != rid {
		t.Fatalf("StreamOpen.request_id %q, want the browser's X-Request-ID %q", sent, rid)
	}
	if !hasLine(logs.String(), "level=INFO", `msg="tunnel stream opened"`, "request_id="+rid,
		"application_id="+crmID, "ray_group="+groupID, "ray_id="+rayID, "grant_jti=") {
		t.Fatalf("no Info record of the tunnel stream with request ID %s:\n%s", rid, logs.String())
	}
	if token == "" || strings.Contains(logs.String(), token) {
		t.Fatalf("access grant logged:\n%s", logs.String())
	}
}
