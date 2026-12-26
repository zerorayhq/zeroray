package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"
)

// EchoTitle is the text every echo page shows; the k3d profile's existing
// application expects it (test/e2e/tour/profiles/k3d.yaml).
const EchoTitle = "ZeroRay tour kit echo"

// Reflection is what the echo target saw of a request.
type Reflection struct {
	Method  string              `json:"method"`
	Path    string              `json:"path"`
	Query   string              `json:"query"`
	Host    string              `json:"host"`
	TLS     bool                `json:"tls"`
	Headers map[string][]string `json:"headers"`
}

func reflectRequest(r *http.Request) Reflection {
	h := map[string][]string{}
	for k, v := range r.Header {
		h[http.CanonicalHeaderKey(k)] = v
	}
	return Reflection{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Host: r.Host, TLS: r.TLS != nil, Headers: h}
}

func runEcho(args []string) error {
	fs := flag.NewFlagSet("echo", flag.ExitOnError)
	httpAddr := fs.String("http", ":8080", "plain HTTP listen address (empty: off)")
	httpsAddr := fs.String("https", ":8443", "HTTPS listen address (empty: off)")
	names := fs.String("names", "tour-echo", "comma-separated DNS names or IP addresses of the HTTPS certificate")
	_ = fs.Parse(args)

	ca, err := newAuthority("ZeroRay tour kit echo CA")
	if err != nil {
		return err
	}
	// A second CA that signs nothing: the "wrong bundle" of the upstream
	// CA bundle feature (http-publishing.upstream-ca-bundle).
	other, err := newAuthority("ZeroRay tour kit unrelated CA")
	if err != nil {
		return err
	}
	cert, err := ca.leaf(splitNames(*names))
	if err != nil {
		return err
	}
	h := echoHandler(ca.pem, other.pem)
	errc := make(chan error, 2)
	if *httpAddr != "" {
		srv := server(*httpAddr, h)
		go func() { errc <- srv.ListenAndServe() }()
		log.Printf("echo: HTTP on %s", *httpAddr)
	}
	if *httpsAddr != "" {
		srv := server(*httpsAddr, h)
		srv.TLSConfig = tlsConfig(cert)
		go func() { errc <- srv.ListenAndServeTLS("", "") }()
		log.Printf("echo: HTTPS on %s for %s", *httpsAddr, *names)
	}
	return <-errc
}

func server(addr string, h http.Handler) *http.Server {
	return &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second}
}

func splitNames(s string) []string {
	var out []string
	for _, n := range strings.Split(s, ",") {
		if n = strings.TrimSpace(n); n != "" {
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		out = []string{"localhost"}
	}
	return out
}

func echoHandler(caPEM, otherPEM []byte) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/kit/echo.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, reflectRequest(r))
	})
	mux.HandleFunc("/kit/ca.pem", pemHandler(caPEM))
	mux.HandleFunc("/kit/other-ca.pem", pemHandler(otherPEM))
	mux.HandleFunc("/kit/redirect/self/", redirectSelf)
	mux.HandleFunc("/kit/redirect/self-port/", redirectSelfPort)
	mux.HandleFunc("/kit/redirect/elsewhere", redirectElsewhere)
	mux.HandleFunc("/kit/ws", echoWebSocket)
	mux.HandleFunc("/kit/sse", echoSSE)
	mux.HandleFunc("/kit/live", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = fmt.Fprint(w, livePage)
	})
	mux.HandleFunc("/kit/live.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = fmt.Fprint(w, liveScript)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		b, _ := json.MarshalIndent(reflectRequest(r), "", "  ")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = fmt.Fprintf(w, "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>%s</title></head>"+
			"<body><h1>%s</h1><pre data-testid=\"echo\">%s</pre></body></html>\n", EchoTitle, EchoTitle, html.EscapeString(string(b)))
	})
	return mux
}

// ElsewhereURL is where /kit/redirect/elsewhere sends the browser: a host
// that is not the target's, so the data plane must leave the Location alone
// (http-publishing.target-redirect-rewritten). The .invalid name never
// resolves.
const ElsewhereURL = "https://elsewhere.tour-kit.invalid/kit/landing?from=echo"

// redirectSelf answers /kit/redirect/self/<path>?<query> with a 302 to
// http://<Host it received>/<path>?<query>: the absolute redirect to its own
// internal address that an application behind a proxy typically sends. The
// data plane rewrites it to the public origin (ADR-0087, FR-ACC-02).
func redirectSelf(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.EscapedPath(), "/kit/redirect/self")
	if rest == "" || rest[0] != '/' {
		rest = "/" + rest
	}
	loc := "http://" + r.Host + rest
	if r.URL.RawQuery != "" {
		loc += "?" + r.URL.RawQuery
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", loc)
	w.WriteHeader(http.StatusFound)
}

// redirectSelfPort answers /kit/redirect/self-port/<path>?<query> with a
// 302 to http://<host of the Host it received>:<port it was reached
// on>/<path>?<query>: the redirect of a target configured with a base URL on
// its own port. The data plane rewrites it to the public origin when that
// port is the application's target port (ADR-0087 amendment, #368).
func redirectSelfPort(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	port := "80"
	if a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		if _, p, err := net.SplitHostPort(a.String()); err == nil {
			port = p
		}
	}
	rest := strings.TrimPrefix(r.URL.EscapedPath(), "/kit/redirect/self-port")
	if rest == "" || rest[0] != '/' {
		rest = "/" + rest
	}
	loc := "http://" + net.JoinHostPort(host, port) + rest
	if r.URL.RawQuery != "" {
		loc += "?" + r.URL.RawQuery
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", loc)
	w.WriteHeader(http.StatusFound)
}

// redirectElsewhere answers with a 302 to ElsewhereURL.
func redirectElsewhere(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", ElsewhereURL)
	w.WriteHeader(http.StatusFound)
}

func pemHandler(b []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/x-pem-file")
		_, _ = w.Write(b)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// echoWebSocket answers every text or binary message with "echo:" and the
// message.
func echoWebSocket(w http.ResponseWriter, r *http.Request) {
	// The Origin is the published application host and the Host header the
	// target name, so the same-origin check of the library cannot apply.
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer func() { _ = c.CloseNow() }()
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	for {
		typ, msg, err := c.Read(ctx)
		if err != nil {
			if !errors.Is(err, context.Canceled) && websocket.CloseStatus(err) == -1 {
				log.Printf("echo: websocket read: %v", err)
			}
			return
		}
		if err := c.Write(ctx, typ, append([]byte("echo:"), msg...)); err != nil {
			return
		}
	}
}

// echoSSE sends n (default 5, at most 100) "tick" events every interval_ms
// (default 200) and then one "done" event.
func echoSSE(w http.ResponseWriter, r *http.Request) {
	n := queryInt(r, "n", 5, 1, 100)
	interval := time.Duration(queryInt(r, "interval_ms", 200, 10, 5000)) * time.Millisecond
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	fl.Flush()
	t := time.NewTicker(interval)
	defer t.Stop()
	for i := 1; i <= n; i++ {
		select {
		case <-r.Context().Done():
			return
		case <-t.C:
		}
		_, _ = fmt.Fprintf(w, "id: %d\nevent: tick\ndata: tick %d\n\n", i, i)
		fl.Flush()
	}
	_, _ = fmt.Fprint(w, "event: done\ndata: done\n\n")
	fl.Flush()
}

func queryInt(r *http.Request, name string, def, lo, hi int) int {
	v, err := strconv.Atoi(r.URL.Query().Get(name))
	if err != nil {
		return def
	}
	return min(max(v, lo), hi)
}

// livePage exercises the WebSocket and SSE endpoints through whatever
// proxy serves it and shows the outcome in two elements the tour reads
// (http-publishing.websocket-and-sse). The script is a separate file, so a
// content security policy without inline scripts does not stop it.
const livePage = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>` + EchoTitle + ` (WebSocket and SSE)</title></head>
<body><h1>` + EchoTitle + `</h1>
<p>WebSocket: <output data-testid="ws-status">pending</output></p>
<p>Server-sent events: <output data-testid="sse-status">pending</output></p>
<script src="/kit/live.js"></script>
</body></html>
`

const liveScript = `(function () {
  function set(id, text) { document.querySelector('[data-testid="' + id + '"]').textContent = text; }
  var want = ['one', 'two', 'three'];
  var got = [];
  var ws = new WebSocket((location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host + '/kit/ws');
  ws.onopen = function () { set('ws-status', 'open'); want.forEach(function (m) { ws.send(m); }); };
  ws.onmessage = function (e) {
    got.push(String(e.data));
    if (got.length < want.length) return;
    var ok = got.join(',') === want.map(function (m) { return 'echo:' + m; }).join(',');
    set('ws-status', ok ? 'ok' : 'mismatch: ' + got.join(','));
    ws.close();
  };
  ws.onerror = function () { set('ws-status', 'error'); };
  var n = 0;
  var es = new EventSource('/kit/sse?n=3');
  es.addEventListener('tick', function () { n++; set('sse-status', 'received ' + n); });
  es.addEventListener('done', function () { es.close(); set('sse-status', n === 3 ? 'ok' : 'received ' + n + ' of 3'); });
  es.onerror = function () { if (es.readyState === 2) set('sse-status', 'error after ' + n); };
})();
`
