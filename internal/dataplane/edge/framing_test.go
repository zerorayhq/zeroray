package edge_test

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// framingTarget counts the requests that reach the target on /frame and
// records what each one carried.
type framingTarget struct {
	mu   sync.Mutex
	reqs []framedRequest
	next http.Handler
}

type framedRequest struct {
	body          string
	contentLength []string
	chunked       bool
}

func (f *framingTarget) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/frame" {
		f.next.ServeHTTP(w, r)
		return
	}
	b, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.reqs = append(f.reqs, framedRequest{
		body:          string(b),
		contentLength: r.Header.Values("Content-Length"),
		chunked:       len(r.TransferEncoding) == 1 && r.TransferEncoding[0] == "chunked",
	})
	f.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (f *framingTarget) requests() []framedRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]framedRequest(nil), f.reqs...)
}

// TestRequestFramingConformance covers section 8.3 (request smuggling
// defenses, control GW-04, issue #355, ADR-0088) and FR-ACC-02 on the public
// listener: requests with ambiguous or unsupported framing are refused
// before any byte reaches the target, and a request with both
// Content-Length and Transfer-Encoding: chunked reaches the target exactly
// once, framed by the chunked body, as one newly written framing.
func TestRequestFramingConformance(t *testing.T) {
	const chunkedBody = "5\r\nhello\r\n0\r\n\r\n"
	cases := []struct {
		name    string
		headers string
		body    string
		want    int    // requests that reach the target
		payload string // body the target receives when want is 1
	}{
		{name: "plain Content-Length", headers: "Content-Length: 5\r\n", body: "hello", want: 1, payload: "hello"},
		{name: "plain chunked", headers: "Transfer-Encoding: chunked\r\n", body: chunkedBody, want: 1, payload: "hello"},
		{name: "Content-Length and chunked", headers: "Content-Length: 4\r\nTransfer-Encoding: chunked\r\n", body: chunkedBody, want: 1, payload: "hello"},
		{name: "chunked and Content-Length", headers: "Transfer-Encoding: chunked\r\nContent-Length: 40\r\n", body: chunkedBody, want: 1, payload: "hello"},
		{name: "two different Content-Length", headers: "Content-Length: 5\r\nContent-Length: 4\r\n", body: "hello"},
		{name: "two Content-Length values in one field", headers: "Content-Length: 5, 4\r\n", body: "hello"},
		{name: "two Transfer-Encoding fields", headers: "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n", body: chunkedBody},
		{name: "Transfer-Encoding list", headers: "Transfer-Encoding: gzip, chunked\r\n", body: chunkedBody},
		{name: "Transfer-Encoding identity", headers: "Transfer-Encoding: identity\r\nContent-Length: 5\r\n", body: "hello"},
		{name: "malformed Content-Length", headers: "Content-Length: 5x\r\n", body: "hello"},
		{name: "signed Content-Length", headers: "Content-Length: +5\r\n", body: "hello"},
		{name: "malformed Content-Length with chunked", headers: "Content-Length: abc\r\nTransfer-Encoding: chunked\r\n", body: chunkedBody},
		{name: "space before colon in Content-Length", headers: "Content-Length : 5\r\n", body: "hello"},
		{name: "space before colon in Transfer-Encoding", headers: "Transfer-Encoding : chunked\r\nContent-Length: 5\r\n", body: "hello"},
	}

	h := newHarness(t)
	target := &framingTarget{next: echoBackend("crm")}
	h.tunnels.backends[crmID] = target
	cookie := appCookie(t, h, crmHost)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := len(target.requests())
			conn, br := h.rawTLS(crmHost)
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			req := "POST /frame HTTP/1.1\r\nHost: " + crmHost + "\r\nUser-Agent: Go-http-client/1.1\r\nCookie: " + cookie + "\r\n" +
				tc.headers + "\r\n" + tc.body
			if _, err := io.WriteString(conn, req); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(br, nil)
			if err != nil {
				t.Fatalf("read response: %v", err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()

			got := target.requests()[before:]
			if len(got) != tc.want {
				t.Fatalf("status %d, %d requests reached the target, want %d", resp.StatusCode, len(got), tc.want)
			}
			if tc.want == 0 {
				if resp.StatusCode < 400 || resp.StatusCode >= 600 {
					t.Fatalf("status %d, want a client or server error", resp.StatusCode)
				}
				return
			}
			if resp.StatusCode != http.StatusNoContent {
				t.Fatalf("status %d, want 204 from the target", resp.StatusCode)
			}
			r := got[0]
			if r.body != tc.payload {
				t.Fatalf("target body %q, want %q", r.body, tc.payload)
			}
			// One framing: either a single Content-Length equal to the body
			// length or chunked without Content-Length, never both.
			if r.chunked && len(r.contentLength) != 0 {
				t.Fatalf("target saw chunked and Content-Length %v", r.contentLength)
			}
			if !r.chunked && (len(r.contentLength) != 1 || r.contentLength[0] != "5") {
				t.Fatalf("target Content-Length %v without chunked, want [5]", r.contentLength)
			}
			if strings.Contains(r.body, "\r\n") {
				t.Fatalf("target body %q still carries chunk framing", r.body)
			}
		})
	}
}
