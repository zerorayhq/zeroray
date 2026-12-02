package pki

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/oauth2/google"
)

// GoogleCloudDNSProviderName is the dns_provider name of the reference
// DNS-01 provider (section 5.14).
const GoogleCloudDNSProviderName = "google-cloud-dns"

// googleDNSScope is the OAuth scope for Cloud DNS record changes.
const googleDNSScope = "https://www.googleapis.com/auth/ndev.clouddns.readwrite"

// GoogleCloudDNSConfig configures the Google Cloud DNS provider.
type GoogleCloudDNSConfig struct {
	// Project is the Google Cloud project that holds the managed zone.
	Project string
	// ManagedZone is the name of the managed zone of the base domain.
	ManagedZone string
	// CredentialsFile is a service account key file. Empty means
	// Application Default Credentials (workload identity or the metadata
	// server).
	CredentialsFile string
	// Endpoint overrides https://dns.googleapis.com/dns/v1 (tests).
	Endpoint string
	// HTTPClient carries the credentials. When set, CredentialsFile is
	// ignored (tests).
	HTTPClient *http.Client
	// PollInterval is how often a pending change is checked; default 2 s.
	PollInterval time.Duration
}

// GoogleCloudDNS publishes DNS-01 records through the Cloud DNS REST API
// (FR-CRT-02). Present returns once the change is done, which means the
// zone's authoritative servers serve the record.
type GoogleCloudDNS struct {
	cfg  GoogleCloudDNSConfig
	http *http.Client
}

// NewGoogleCloudDNS returns the provider. It reads the credentials once.
func NewGoogleCloudDNS(ctx context.Context, cfg GoogleCloudDNSConfig) (*GoogleCloudDNS, error) {
	if cfg.Project == "" || cfg.ManagedZone == "" {
		return nil, errors.New("pki: google-cloud-dns needs project and managed_zone")
	}
	if cfg.Endpoint == "" {
		cfg.Endpoint = "https://dns.googleapis.com/dns/v1"
	}
	if cfg.PollInterval == 0 {
		cfg.PollInterval = 2 * time.Second
	}
	hc := cfg.HTTPClient
	if hc == nil {
		var creds *google.Credentials
		var err error
		if cfg.CredentialsFile != "" {
			var b []byte
			if b, err = os.ReadFile(cfg.CredentialsFile); err == nil {
				creds, err = google.CredentialsFromJSONWithType(ctx, b, google.ServiceAccount, googleDNSScope)
				clear(b)
			}
		} else {
			creds, err = google.FindDefaultCredentials(ctx, googleDNSScope)
		}
		if err != nil {
			return nil, fmt.Errorf("pki: google-cloud-dns credentials: %w", err)
		}
		hc = &http.Client{Transport: &googleTransport{src: creds}, Timeout: 30 * time.Second}
	}
	return &GoogleCloudDNS{cfg: cfg, http: hc}, nil
}

// googleTransport adds the OAuth bearer token to each request.
type googleTransport struct{ src *google.Credentials }

func (t *googleTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	tok, err := t.src.TokenSource.Token()
	if err != nil {
		return nil, err
	}
	r = r.Clone(r.Context())
	tok.SetAuthHeader(r)
	return http.DefaultTransport.RoundTrip(r)
}

type gdnsRRSet struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	TTL     int      `json:"ttl"`
	RRDatas []string `json:"rrdatas"`
}

type gdnsChange struct {
	ID        string      `json:"id,omitempty"`
	Status    string      `json:"status,omitempty"`
	Additions []gdnsRRSet `json:"additions,omitempty"`
	Deletions []gdnsRRSet `json:"deletions,omitempty"`
}

func (g *GoogleCloudDNS) zoneURL() string {
	return g.cfg.Endpoint + "/projects/" + url.PathEscape(g.cfg.Project) + "/managedZones/" + url.PathEscape(g.cfg.ManagedZone)
}

func (g *GoogleCloudDNS) do(ctx context.Context, method, u string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := g.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		return &gdnsError{status: resp.StatusCode, body: truncate(strings.TrimSpace(string(b)), 300)}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(b, out)
}

type gdnsError struct {
	status int
	body   string
}

func (e *gdnsError) Error() string {
	return "cloud dns: HTTP " + strconv.Itoa(e.status) + ": " + e.body
}

// current returns the TXT record set fqdn, or nil.
func (g *GoogleCloudDNS) current(ctx context.Context, fqdn string) (*gdnsRRSet, error) {
	var out struct {
		RRSets []gdnsRRSet `json:"rrsets"`
	}
	q := url.Values{"name": {fqdn}, "type": {"TXT"}}
	if err := g.do(ctx, http.MethodGet, g.zoneURL()+"/rrsets?"+q.Encode(), nil, &out); err != nil {
		return nil, err
	}
	for i := range out.RRSets {
		if out.RRSets[i].Name == fqdn && out.RRSets[i].Type == "TXT" {
			return &out.RRSets[i], nil
		}
	}
	return nil, nil
}

// change replaces the record set fqdn with the values edit returns and waits
// until the change is done. A conflicting concurrent change (HTTP 409 or
// 412) is retried with a fresh read.
func (g *GoogleCloudDNS) change(ctx context.Context, fqdn string, edit func([]string) []string) error {
	for attempt := 0; ; attempt++ {
		cur, err := g.current(ctx, fqdn)
		if err != nil {
			return err
		}
		var old []string
		ch := gdnsChange{}
		if cur != nil {
			old = cur.RRDatas
			ch.Deletions = []gdnsRRSet{*cur}
		}
		values := edit(slices.Clone(old))
		if slices.Equal(values, old) {
			return nil
		}
		if len(values) > 0 {
			ch.Additions = []gdnsRRSet{{Name: fqdn, Type: "TXT", TTL: 60, RRDatas: values}}
		}
		var out gdnsChange
		err = g.do(ctx, http.MethodPost, g.zoneURL()+"/changes", ch, &out)
		var ge *gdnsError
		if errors.As(err, &ge) && (ge.status == http.StatusConflict || ge.status == http.StatusPreconditionFailed) && attempt < 5 {
			continue
		}
		if err != nil {
			return err
		}
		return g.wait(ctx, out)
	}
}

func (g *GoogleCloudDNS) wait(ctx context.Context, ch gdnsChange) error {
	for ch.Status != "done" {
		t := time.NewTimer(g.cfg.PollInterval)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
		if err := g.do(ctx, http.MethodGet, g.zoneURL()+"/changes/"+url.PathEscape(ch.ID), nil, &ch); err != nil {
			return err
		}
	}
	return nil
}

// Present implements DNSProvider.
func (g *GoogleCloudDNS) Present(ctx context.Context, fqdn, value string) error {
	q := strconv.Quote(value)
	return g.change(ctx, fqdn, func(v []string) []string {
		if slices.Contains(v, q) {
			return v
		}
		return append(v, q)
	})
}

// CleanUp implements DNSProvider.
func (g *GoogleCloudDNS) CleanUp(ctx context.Context, fqdn, value string) error {
	q := strconv.Quote(value)
	return g.change(ctx, fqdn, func(v []string) []string {
		return slices.DeleteFunc(v, func(s string) bool { return s == q })
	})
}

var _ DNSProvider = (*GoogleCloudDNS)(nil)
