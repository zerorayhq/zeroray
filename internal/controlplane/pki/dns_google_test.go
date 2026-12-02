package pki

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeCloudDNS implements the parts of the Cloud DNS v1 REST API the
// provider uses: listing TXT record sets, creating changes and reading
// their status. A change is "pending" on creation and "done" on its first
// read, so the provider's wait is exercised.
type fakeCloudDNS struct {
	mu       sync.Mutex
	records  map[string][]string
	changes  map[string]string
	conflict int // number of changes to refuse with 409 first
	paths    []string
}

func (f *fakeCloudDNS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.paths = append(f.paths, r.Method+" "+r.URL.Path)
	const zone = "/dns/v1/projects/zeroray-dev/managedZones/spo"
	switch {
	case r.Method == http.MethodGet && r.URL.Path == zone+"/rrsets":
		name := r.URL.Query().Get("name")
		out := map[string]any{"rrsets": []any{}}
		if v, ok := f.records[name]; ok && r.URL.Query().Get("type") == "TXT" {
			out["rrsets"] = []any{gdnsRRSet{Name: name, Type: "TXT", TTL: 60, RRDatas: v}}
		}
		_ = json.NewEncoder(w).Encode(out)
	case r.Method == http.MethodPost && r.URL.Path == zone+"/changes":
		if f.conflict > 0 {
			f.conflict--
			http.Error(w, `{"error":{"code":409}}`, http.StatusConflict)
			return
		}
		var ch gdnsChange
		if err := json.NewDecoder(r.Body).Decode(&ch); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		for _, d := range ch.Deletions {
			if !slices.Equal(f.records[d.Name], d.RRDatas) {
				http.Error(w, "deletion does not match", http.StatusPreconditionFailed)
				return
			}
			delete(f.records, d.Name)
		}
		for _, a := range ch.Additions {
			f.records[a.Name] = a.RRDatas
		}
		id := string(rune('a' + len(f.changes)))
		f.changes[id] = "pending"
		_ = json.NewEncoder(w).Encode(gdnsChange{ID: id, Status: "pending"})
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, zone+"/changes/"):
		id := strings.TrimPrefix(r.URL.Path, zone+"/changes/")
		f.changes[id] = "done"
		_ = json.NewEncoder(w).Encode(gdnsChange{ID: id, Status: "done"})
	default:
		http.NotFound(w, r)
	}
}

// TestGoogleCloudDNSProvider covers FR-CRT-02 (DNS-01 through Google Cloud
// DNS for the reference deployment, section 5.14): records are added next to
// existing values, the provider waits until the change is done, removes only
// its own value, and retries a conflicting concurrent change.
func TestGoogleCloudDNSProvider(t *testing.T) {
	f := &fakeCloudDNS{records: map[string][]string{}, changes: map[string]string{}, conflict: 1}
	srv := httptest.NewServer(f)
	defer srv.Close()
	ctx := context.Background()
	p, err := NewGoogleCloudDNS(ctx, GoogleCloudDNSConfig{Project: "zeroray-dev", ManagedZone: "spo",
		Endpoint: srv.URL + "/dns/v1", HTTPClient: srv.Client(), PollInterval: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	fqdn := "_acme-challenge.example.com."
	if err := p.Present(ctx, fqdn, "wildcard-value"); err != nil {
		t.Fatal(err)
	}
	if err := p.Present(ctx, fqdn, "base-value"); err != nil {
		t.Fatal(err)
	}
	if err := p.Present(ctx, fqdn, "base-value"); err != nil { // idempotent
		t.Fatal(err)
	}
	f.mu.Lock()
	got := slices.Clone(f.records[fqdn])
	f.mu.Unlock()
	if !slices.Equal(got, []string{`"wildcard-value"`, `"base-value"`}) {
		t.Fatalf("record %v", got)
	}
	if err := p.CleanUp(ctx, fqdn, "wildcard-value"); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	got = slices.Clone(f.records[fqdn])
	f.mu.Unlock()
	if !slices.Equal(got, []string{`"base-value"`}) {
		t.Fatalf("after cleanup %v", got)
	}
	if err := p.CleanUp(ctx, fqdn, "base-value"); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.records[fqdn]; ok {
		t.Fatal("empty record set not deleted")
	}
	for id, st := range f.changes {
		if st != "done" {
			t.Fatalf("change %s not waited for", id)
		}
	}
	if _, err := NewGoogleCloudDNS(ctx, GoogleCloudDNSConfig{Project: "x"}); err == nil {
		t.Fatal("missing managed zone accepted")
	}
}
