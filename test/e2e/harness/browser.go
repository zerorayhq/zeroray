package harness

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// Transport builds the HTTP transport every client of a System shares: TLS
// 1.3 minimum (NFR-SEC-01) with an optional extra CA bundle, and host name
// overrides from Config.Resolve.
func Transport(caFile string, resolve map[string]string) (*http.Transport, error) {
	tlsConf := &tls.Config{MinVersion: tls.VersionTLS13}
	if caFile != "" {
		pem, err := os.ReadFile(caFile) //nolint:gosec // operator-supplied path
		if err != nil {
			return nil, fmt.Errorf("read CA bundle: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("CA bundle %s holds no certificate", caFile)
		}
		tlsConf.RootCAs = pool
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	return &http.Transport{
		Proxy:           nil, // the system under test is never reached through a proxy
		TLSClientConfig: tlsConf,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return d.DialContext(ctx, network, Resolve(resolve, addr))
		},
		ForceAttemptHTTP2:   true,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     30 * time.Second,
	}, nil
}

// Resolve applies the host overrides to a host:port dial address.
func Resolve(m map[string]string, addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	host = strings.ToLower(host)
	if a, ok := m[host]; ok {
		return a
	}
	for k, a := range m {
		if strings.HasPrefix(k, "*.") && strings.HasSuffix(host, k[1:]) {
			return a
		}
	}
	return addr
}

// Browser is a cookie-keeping HTTP client that stands in for one user's
// browser in the API-level scenarios. It follows redirects and records every
// hop, so a scenario can assert which hosts a navigation touched (for
// example that single sign-on skipped the identity provider, FR-IDN-05).
type Browser struct {
	Client *http.Client
	Jar    http.CookieJar
	// UserAgent is sent on every request when set; otherwise Go's default.
	UserAgent string

	mu   sync.Mutex
	hops []*url.URL
}

// NewBrowser returns a Browser on the given transport with an empty jar.
func NewBrowser(rt http.RoundTripper) *Browser {
	jar, _ := cookiejar.New(nil) // never fails without options
	b := &Browser{Jar: jar}
	b.Client = &http.Client{
		Transport: rt,
		Jar:       jar,
		Timeout:   30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 20 {
				return fmt.Errorf("stopped after %d redirects at %s", len(via), req.URL)
			}
			b.mu.Lock()
			b.hops = append(b.hops, req.URL)
			b.mu.Unlock()
			return nil
		},
	}
	return b
}

// Page is the result of a navigation.
type Page struct {
	Status int
	URL    *url.URL // final URL after redirects
	Header http.Header
	Body   string
	// Hops lists the redirect targets in order, without the first URL.
	Hops []*url.URL
}

// Get navigates to rawURL and follows redirects.
func (b *Browser) Get(ctx context.Context, rawURL string) (*Page, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	return b.do(req)
}

// PostForm submits an HTML form and follows redirects.
func (b *Browser) PostForm(ctx context.Context, rawURL string, form url.Values) (*Page, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return b.do(req)
}

// GetNoFollow requests rawURL with the browser's cookies and returns the
// first response without following a redirect.
func (b *Browser) GetNoFollow(ctx context.Context, rawURL string) (*Page, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	b.setHeaders(req)
	c := *b.Client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	return &Page{Status: resp.StatusCode, URL: resp.Request.URL, Header: resp.Header, Body: string(body)}, nil
}

func (b *Browser) do(req *http.Request) (*Page, error) {
	b.mu.Lock()
	b.hops = nil
	b.mu.Unlock()
	b.setHeaders(req)
	resp, err := b.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	hops := append([]*url.URL(nil), b.hops...)
	b.mu.Unlock()
	return &Page{Status: resp.StatusCode, URL: resp.Request.URL, Header: resp.Header, Body: string(body), Hops: hops}, nil
}

func (b *Browser) setHeaders(req *http.Request) {
	req.Header.Set("Accept", "text/html,application/json;q=0.9,*/*;q=0.8")
	if b.UserAgent != "" {
		req.Header.Set("User-Agent", b.UserAgent)
	}
}

// CopyCookies returns a new Browser on rt that holds the cookies b would
// send to each of urls, as host-only cookies of those hosts: a copy of the
// victim's cookies on another device, for the session replay test (section
// 8.4).
func (b *Browser) CopyCookies(rt http.RoundTripper, userAgent string, urls ...string) (*Browser, error) {
	out := NewBrowser(rt)
	out.UserAgent = userAgent
	for _, raw := range urls {
		u, err := url.Parse(raw)
		if err != nil {
			return nil, err
		}
		u.Path = "/"
		out.Jar.SetCookies(u, b.Jar.Cookies(u))
	}
	return out, nil
}

// VisitedHost reports whether any hop of the page went to host.
func (p *Page) VisitedHost(host string) bool {
	for _, h := range p.Hops {
		if strings.EqualFold(h.Hostname(), host) {
			return true
		}
	}
	return strings.EqualFold(p.URL.Hostname(), host)
}
