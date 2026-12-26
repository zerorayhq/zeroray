package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// The tour kit is a fixture of the feature tour (NFR-QA-02); these tests
// check the fixture, the product is checked by the tour features.

func TestTourKitEchoReflectsHeadersNFRQA02(t *testing.T) {
	srv := httptest.NewServer(echoHandler([]byte("ca"), []byte("other")))
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/kit/echo.json?x=1", nil)
	req.Header.Set("X-Zeroray-User", "alice")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	var got Reflection
	if err := json.NewDecoder(res.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got.Path != "/kit/echo.json" || got.Query != "x=1" || got.Headers["X-Zeroray-User"][0] != "alice" {
		t.Fatalf("reflection %+v", got)
	}
	for path, want := range map[string]string{"/kit/ca.pem": "ca", "/kit/other-ca.pem": "other", "/": EchoTitle, "/kit/live": `data-testid="ws-status"`} {
		body := get(t, srv.URL+path)
		if !strings.Contains(body, want) {
			t.Errorf("%s: %q does not contain %q", path, body, want)
		}
	}
}

func TestTourKitEchoRedirectsFRACC02(t *testing.T) {
	h := echoHandler(nil, nil)
	for _, tc := range []struct{ target, host, want string }{
		{"/kit/redirect/self/kit/echo.json?a=1&b=two", "tour-echo:8080", "http://tour-echo:8080/kit/echo.json?a=1&b=two"},
		{"/kit/redirect/self/", "tour-echo", "http://tour-echo/"},
		{"/kit/redirect/self/a%2Fb", "tour-echo", "http://tour-echo/a%2Fb"},
		{"/kit/redirect/elsewhere", "tour-echo:8080", ElsewhereURL},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.target, nil)
		req.Host = tc.host
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusFound || rec.Header().Get("Location") != tc.want {
			t.Errorf("%s (Host %s): %d Location %q, want 302 %q", tc.target, tc.host, rec.Code, rec.Header().Get("Location"), tc.want)
		}
	}
}

// TestTourKitEchoRedirectSelfPortFRACC02: /kit/redirect/self-port/ sends
// the browser to the Host's host on the port the request arrived on
// (ADR-0087 amendment, #368).
func TestTourKitEchoRedirectSelfPortFRACC02(t *testing.T) {
	srv := httptest.NewServer(echoHandler(nil, nil))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/kit/redirect/self-port/kit/landed?a=1", nil)
	req.Host = "tour-echo"
	res, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if want := "http://tour-echo:" + port + "/kit/landed?a=1"; res.StatusCode != http.StatusFound || res.Header.Get("Location") != want {
		t.Errorf("%d Location %q, want 302 %q", res.StatusCode, res.Header.Get("Location"), want)
	}
}

func TestTourKitEchoWebSocketAndSSENFRQA02(t *testing.T) {
	srv := httptest.NewServer(echoHandler(nil, nil))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, res, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http")+"/kit/ws", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res != nil && res.Body != nil {
		_ = res.Body.Close()
	}
	defer func() { _ = c.CloseNow() }()
	if err := c.Write(ctx, websocket.MessageText, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if _, msg, err := c.Read(ctx); err != nil || string(msg) != "echo:one" {
		t.Fatalf("websocket echo %q, %v", msg, err)
	}
	body := get(t, srv.URL+"/kit/sse?n=3&interval_ms=10")
	if strings.Count(body, "event: tick") != 3 || !strings.Contains(body, "event: done") {
		t.Fatalf("SSE stream %q", body)
	}
}

func TestTourKitEchoCertificateChainsToItsCANFRQA02(t *testing.T) {
	ca, err := newAuthority("test CA")
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ca.leaf([]string{"tour-echo", "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(echoHandler(ca.pem, nil))
	srv.TLS = tlsConfig(cert)
	srv.StartTLS()
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca.pem)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "tour-echo", MinVersion: tls.VersionTLS12}}}
	res, err := client.Get(srv.URL + "/kit/echo.json")
	if err != nil {
		t.Fatalf("HTTPS with the kit CA: %v", err)
	}
	_ = res.Body.Close()
	other, _ := newAuthority("other")
	wrong := x509.NewCertPool()
	wrong.AppendCertsFromPEM(other.pem)
	client = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: wrong, ServerName: "tour-echo", MinVersion: tls.VersionTLS12}}}
	if res, err := client.Get(srv.URL + "/"); err == nil {
		_ = res.Body.Close()
		t.Fatal("an unrelated CA verified the echo certificate")
	}
}

func TestTourKitWebhookStubAnswersAndRecordsNFRQA02(t *testing.T) {
	st := newState()
	hook := httptest.NewServer(st.hookHandler())
	defer hook.Close()
	control := httptest.NewServer(st.controlHandler(Info{WebhookBaseURL: "https://x/hook/"}, []byte("pem")))
	defer control.Close()
	call := func(key string) int {
		res, err := http.Post(hook.URL+"/hook/"+key, "application/json", strings.NewReader(`{"decision_id":"d1"}`))
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		return res.StatusCode
	}
	if got := call("k"); got != http.StatusNotFound {
		t.Fatalf("unconfigured hook answered %d", got)
	}
	for verdict, status := range map[string]int{"allow": 200, "deny": 200, "pending": 202, "error": 500} {
		put(t, control.URL+"/hooks/k", fmt.Sprintf(`{"verdict":%q,"ttl":5}`, verdict))
		if got := call("k"); got != status {
			t.Errorf("%s: answered %d, want %d", verdict, got, status)
		}
	}
	var calls struct{ Items []HookCall }
	if err := json.Unmarshal([]byte(get(t, control.URL+"/hooks/k/calls")), &calls); err != nil {
		t.Fatal(err)
	}
	if len(calls.Items) != 5 || !strings.Contains(string(calls.Items[1].Body), "d1") {
		t.Fatalf("calls %+v", calls.Items)
	}
}

func TestTourKitSyslogFramingNFRQA02(t *testing.T) {
	in := "12 <13>1 - a b\n<14>1 line framed\n7 <1>1 xy"
	r := bufio.NewReader(strings.NewReader(in))
	var got []string
	for {
		m, err := readFrame(r)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, m)
	}
	want := []string{"<13>1 - a b", "<14>1 line framed", "<1>1 xy"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("frames %q, want %q", got, want)
	}
}

func TestTourKitSyslogSinkOverTLSNFRQA02(t *testing.T) {
	ca, _ := newAuthority("test CA")
	cert, _ := ca.leaf([]string{"127.0.0.1"})
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsConfig(cert))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	st := newState()
	go func() { _ = st.serveSyslog(ln) }()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca.pem)
	c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	msg := "<110>1 2026-12-04T10:00:00Z host ZeroRay - access.allow - CEF:0|ZeroRay|ZeroRay|1|access.allow|Access allowed|3|dhost=app"
	if _, err := fmt.Fprintf(c, "%d %s", len(msg), msg); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	control := httptest.NewServer(st.controlHandler(Info{}, nil))
	defer control.Close()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if body := get(t, control.URL+"/syslog/messages?contains=CEF:0&contains=dhost=app"); strings.Contains(body, "Access allowed") {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("the sink did not keep the message")
}

func TestTourKitHostPortNFRQA02(t *testing.T) {
	if got := hostPort("h", ":443", 443); got != "h" {
		t.Errorf("hostPort default %q", got)
	}
	if got := hostPort("h", ":8443", 443); got != net.JoinHostPort("h", "8443") {
		t.Errorf("hostPort %q", got)
	}
}

func get(t *testing.T, url string) string {
	t.Helper()
	res, err := http.Get(url) //nolint:gosec,noctx // test server URL
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	return string(b)
}

func put(t *testing.T, url, body string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPut, url, strings.NewReader(body))
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("PUT %s: %d", url, res.StatusCode)
	}
}
