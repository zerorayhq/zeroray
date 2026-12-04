package adminapi_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"
)

// The tests in this file cover the JSON merge patch null semantics of
// issue #190 (RFC 7396, ADR-0075) on the WS1 areas, which the OpenTofu
// provider relies on to clear an attribute removed from the configuration
// (FR-ADM-06), and the admin UI when an administrator empties a field
// (FR-ADM-01): null clears an optional member, an absent member keeps its
// value, null for a required member or one with a default is 422, and a
// write response equals the following read.

func testCAPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Merge Patch Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// patchFlow drives one resource through merge patches and checks every
// write response against a following read.
type patchFlow struct {
	t    *testing.T
	h    *harness
	path string
	etag string
}

func (f *patchFlow) create(collection, body string) map[string]any {
	f.t.Helper()
	resp, b := f.h.do(f.t, http.MethodPost, collection, "application/json", body)
	if resp.StatusCode != http.StatusCreated {
		f.t.Fatalf("create %s: %d %s", collection, resp.StatusCode, b)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		f.t.Fatal(err)
	}
	f.path = collection + "/" + out["id"].(string)
	f.etag = resp.Header.Get("ETag")
	f.sameAsRead(b)
	return out
}

// patch applies body and returns the response; want is the expected status.
func (f *patchFlow) patch(body string, want int) map[string]any {
	f.t.Helper()
	resp, b := f.h.do(f.t, http.MethodPatch, f.path, "application/merge-patch+json", body, "If-Match", f.etag)
	if resp.StatusCode != want {
		f.t.Fatalf("PATCH %s %s: %d, want %d: %s", f.path, body, resp.StatusCode, want, b)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		f.t.Fatal(err)
	}
	if want == http.StatusOK {
		f.etag = resp.Header.Get("ETag")
		f.sameAsRead(b)
	}
	return out
}

// sameAsRead fails unless a GET returns exactly the write response,
// timestamps included (issue #190: write responses used nanoseconds while
// reads return the stored microseconds).
func (f *patchFlow) sameAsRead(written []byte) {
	f.t.Helper()
	resp, read := f.h.do(f.t, http.MethodGet, f.path, "", "")
	if resp.StatusCode != http.StatusOK {
		f.t.Fatalf("GET %s: %d %s", f.path, resp.StatusCode, read)
	}
	var w, r map[string]any
	if err := json.Unmarshal(written, &w); err != nil {
		f.t.Fatal(err)
	}
	if err := json.Unmarshal(read, &r); err != nil {
		f.t.Fatal(err)
	}
	// Live state that a read computes, not part of the write.
	for _, k := range []string{"tunnels", "open_streams", "state"} {
		delete(w, k)
		delete(r, k)
	}
	wb, _ := json.Marshal(w)
	rb, _ := json.Marshal(r)
	if string(wb) != string(rb) {
		f.t.Fatalf("write response differs from the read:\nwrite: %s\nread:  %s", wb, rb)
	}
}

func member(m map[string]any, path string) (any, bool) {
	var cur any = m
	for _, k := range strings.Split(path, ".") {
		obj, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		if cur, ok = obj[k]; !ok {
			return nil, false
		}
	}
	return cur, true
}

func wantAbsent(t *testing.T, m map[string]any, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if v, ok := member(m, p); ok && v != nil {
			t.Errorf("%s = %v, want it cleared", p, v)
		}
	}
}

func wantValue(t *testing.T, m map[string]any, path string, want any) {
	t.Helper()
	v, ok := member(m, path)
	if !ok {
		t.Errorf("%s is missing, want %v", path, want)
		return
	}
	vb, _ := json.Marshal(v)
	wb, _ := json.Marshal(want)
	if string(vb) != string(wb) {
		t.Errorf("%s = %s, want %s", path, vb, wb)
	}
}

// TestApplicationHTTPMergePatchNullClears_FR_ADM_06 clears description,
// http.ca_bundle_pem and http.tls_server_name with null.
func TestApplicationHTTPMergePatchNullClears_FR_ADM_06(t *testing.T) {
	h := newHarness(t)
	seedExamples(t, h.pool)
	ca, _ := json.Marshal(testCAPEM(t))
	f := &patchFlow{t: t, h: h}
	f.create("/applications", `{"name":"Wiki","slug":"wiki","description":"Team wiki","protocol":"https",
		"target":{"host":"wiki.internal.example.com","port":443},"ray_group_id":"`+exampleGroupID+`",
		"http":{"ca_bundle_pem":`+string(ca)+`,"tls_server_name":"wiki.example.com","request_timeout_seconds":30}}`)

	// An absent member keeps its value.
	got := f.patch(`{"name":"Wiki 2"}`, http.StatusOK)
	wantValue(t, got, "description", "Team wiki")
	wantValue(t, got, "http.tls_server_name", "wiki.example.com")

	got = f.patch(`{"description":null,"http":{"ca_bundle_pem":null,"tls_server_name":null}}`, http.StatusOK)
	wantAbsent(t, got, "description", "http.ca_bundle_pem", "http.tls_server_name")
	// Siblings in the same nested object are kept.
	wantValue(t, got, "http.request_timeout_seconds", 30)
	wantValue(t, got, "http.tls_verify", true)

	// Clearing an already absent member is not an error.
	f.patch(`{"description":null}`, http.StatusOK)
}

// TestApplicationRemoteMergePatchNullClears_FR_ADM_06 clears
// remote.credentials.username, remote.rdp.domain and
// remote.recording.retention_days with null, and keeps retention_days when
// a patch of the recording mode leaves it out.
func TestApplicationRemoteMergePatchNullClears_FR_ADM_06(t *testing.T) {
	h := newHarness(t)
	seedExamples(t, h.pool)
	f := &patchFlow{t: t, h: h}
	created := f.create("/applications", `{"name":"Ops RDP","slug":"ops-rdp","protocol":"rdp","target":{"host":"10.20.4.18","port":3389},
		"ray_group_id":"`+exampleGroupID+`","remote":{"credentials":{"mode":"stored","username":"ops","password":"first-secret"},
		"rdp":{"domain":"CORP"},"recording":{"mode":"on","retention_days":30}}}`)
	id := created["id"].(string)

	got := f.patch(`{"remote":{"recording":{"mode":"required"}}}`, http.StatusOK)
	wantValue(t, got, "remote.recording.retention_days", 30)

	got = f.patch(`{"remote":{"credentials":{"username":null},"rdp":{"domain":null},"recording":{"retention_days":null}}}`, http.StatusOK)
	wantAbsent(t, got, "remote.credentials.username", "remote.rdp.domain", "remote.recording.retention_days")
	wantValue(t, got, "remote.credentials.mode", "stored")
	wantValue(t, got, "remote.credentials.password_set", true)
	wantValue(t, got, "remote.rdp.security", "nla")
	wantValue(t, got, "remote.recording.mode", "required")

	// The sealed copy of the username no longer reaches the ray.
	c, err := h.server.ApplicationCredentials(context.Background(), id)
	if err != nil || c.GetUsername() != "" || c.GetDomain() != "" || c.GetPassword() != "first-secret" {
		t.Fatalf("credentials after clearing username and domain: %v %v", c, err)
	}
}

// TestMergePatchNullRejectedForRequiredMembers_FR_ADM_06: null for a
// required member, a member with a default or an object the resource always
// has fails with 422 and a pointer, and changes nothing.
func TestMergePatchNullRejectedForRequiredMembers_FR_ADM_06(t *testing.T) {
	h := newHarness(t)
	seedExamples(t, h.pool)
	f := &patchFlow{t: t, h: h}
	f.create("/applications", wikiBody)
	for _, body := range []string{
		`{"name":null}`, `{"slug":null}`, `{"protocol":null}`, `{"enabled":null}`, `{"ray_group_id":null}`,
		`{"target":null}`, `{"target":{"host":null}}`, `{"http":null}`, `{"http":{"tls_verify":null}}`,
		`{"http":{"request_timeout_seconds":null}}`,
	} {
		got := f.patch(body, http.StatusUnprocessableEntity)
		if got["code"] != "validation_failed" {
			t.Errorf("%s: code %v", body, got["code"])
		}
		if errs, _ := got["errors"].([]any); len(errs) == 0 {
			t.Errorf("%s: no field errors: %v", body, got)
		}
	}
	f.sameAsRead(mustGet(t, h, f.path))

	g := &patchFlow{t: t, h: h}
	g.create("/ray-groups", `{"name":"prg-null"}`)
	g.patch(`{"name":null}`, http.StatusUnprocessableEntity)
}

func mustGet(t *testing.T, h *harness, path string) []byte {
	t.Helper()
	resp, b := h.do(t, http.MethodGet, path, "", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: %d %s", path, resp.StatusCode, b)
	}
	return b
}

// TestRayGroupAndRayDescriptionNullClears_FR_ADM_06 clears the
// description of a ray group and of a ray with null.
func TestRayGroupAndRayDescriptionNullClears_FR_ADM_06(t *testing.T) {
	h := newHarness(t)
	seedExamples(t, h.pool)
	g := &patchFlow{t: t, h: h}
	g.create("/ray-groups", `{"name":"prg-desc","description":"Data center 3"}`)
	wantValue(t, g.patch(`{"name":"prg-desc-2"}`, http.StatusOK), "description", "Data center 3")
	wantAbsent(t, g.patch(`{"description":null}`, http.StatusOK), "description")

	r := &patchFlow{t: t, h: h, path: "/rays/" + examplePathID}
	resp, _ := h.do(t, http.MethodGet, r.path, "", "")
	r.etag = resp.Header.Get("ETag")
	wantValue(t, r.patch(`{"description":"Rack 4"}`, http.StatusOK), "description", "Rack 4")
	wantAbsent(t, r.patch(`{"description":null}`, http.StatusOK), "description")
}

// TestSettingsUpstreamTrustNullClears_FR_ADM_06 clears the settings
// upstream trust bundle with null; null for a setting with a default is
// 422.
func TestSettingsUpstreamTrustNullClears_FR_ADM_06(t *testing.T) {
	h := newHarness(t)
	ca, _ := json.Marshal(testCAPEM(t))
	f := &patchFlow{t: t, h: h, path: "/settings"}
	resp, _ := h.do(t, http.MethodGet, "/settings", "", "")
	f.etag = resp.Header.Get("ETag")
	got := f.patch(`{"upstream_trust":{"ca_bundle_pem":`+string(ca)+`}}`, http.StatusOK)
	if _, ok := member(got, "upstream_trust.ca_bundle_pem"); !ok {
		t.Fatalf("bundle not set: %v", got)
	}
	wantAbsent(t, f.patch(`{"upstream_trust":{"ca_bundle_pem":null}}`, http.StatusOK), "upstream_trust.ca_bundle_pem")
	f.patch(`{"session":{"idle_timeout_seconds":null}}`, http.StatusUnprocessableEntity)
	f.patch(`{"recording":{"notice":null}}`, http.StatusUnprocessableEntity)
}
