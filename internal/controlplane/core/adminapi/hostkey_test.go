package adminapi_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
)

// testHostKey returns a fresh ed25519 host key in known_hosts form.
func testHostKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var blob []byte
	for _, s := range [][]byte{[]byte("ssh-ed25519"), pub} {
		blob = binary.BigEndian.AppendUint32(blob, uint32(len(s))) //nolint:gosec // short test values
		blob = append(blob, s...)
	}
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob)
}

type hostKeyView struct {
	Remote struct {
		SSHHostKey *struct {
			Algorithm         string `json:"algorithm"`
			FingerprintSHA256 string `json:"fingerprint_sha256"`
			PublicKey         string `json:"public_key"`
			Source            string `json:"source"`
			PinnedAt          string `json:"pinned_at"`
		} `json:"ssh_host_key"`
	} `json:"remote"`
}

// TestSSHHostKeyPatchAndResets covers FR-ACC-06 and ADR-0050 decisions 5,
// 7 and 9 (section 5.6): PATCH replaces the pinned key with source admin
// or clears it with null, rejects a malformed key and the field for other
// protocols, a target or protocol change clears the key unless the same
// request sets one, and each of these records a pin reset that keeps a
// grant issued before it from pinning; a rename changes neither.
func TestSSHHostKeyPatchAndResets(t *testing.T) {
	h := newHarness(t)
	seedExamples(t, h.pool)
	ctx := context.Background()
	resp, b := h.do(t, http.MethodPost, "/applications", "application/json",
		`{"name":"Bastion","slug":"bastion","protocol":"ssh","target":{"host":"10.20.4.22","port":22},"ray_group_id":"`+exampleGroupID+`"}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: %d %s", resp.StatusCode, b)
	}
	var app struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(b, &app)
	path := "/applications/" + app.ID
	etag := resp.Header.Get("ETag")
	view := func(b []byte) hostKeyView {
		t.Helper()
		var v hostKeyView
		if err := json.Unmarshal(b, &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	if v := view(b); v.Remote.SSHHostKey != nil {
		t.Fatalf("a new application has a key: %s", b)
	}
	resetAt := func() time.Time {
		t.Helper()
		a, err := store.GetApplication(ctx, h.pool, app.ID, false)
		if err != nil {
			t.Fatal(err)
		}
		return a.SSHHostKeyResetAt
	}
	patch := func(body string, want int) []byte {
		t.Helper()
		resp, b := h.do(t, http.MethodPatch, path, "application/merge-patch+json", body, "If-Match", etag)
		if resp.StatusCode != want {
			t.Fatalf("PATCH %s: %d %s", body, resp.StatusCode, b)
		}
		if want == http.StatusOK {
			etag = resp.Header.Get("ETag")
		}
		return b
	}
	lastAudit := func() map[string]any {
		t.Helper()
		var raw []byte
		if err := h.pool.QueryRow(ctx, `SELECT event_json FROM audit_outbox ORDER BY seq DESC LIMIT 1`).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var ev map[string]any
		if err := json.Unmarshal(raw, &ev); err != nil {
			t.Fatal(err)
		}
		details, _ := ev["details"].(map[string]any)
		return details
	}

	// A first-use pin, as the report handler writes it.
	first := testHostKey(t)
	pin := `{"algorithm":"ssh-ed25519","fingerprint_sha256":"x","public_key":"` + first + `","source":"first_use","pinned_at":"2026-11-28T00:00:00Z"}`
	if ok, err := store.PinSSHHostKey(ctx, h.pool, app.ID, exampleGroupID, []byte(pin), time.Now().Add(time.Second), 0); err != nil || !ok {
		t.Fatalf("pin: %v %v", ok, err)
	}
	resp, b = h.do(t, http.MethodGet, path, "", "")
	etag = resp.Header.Get("ETag")
	if v := view(b); v.Remote.SSHHostKey == nil || v.Remote.SSHHostKey.PublicKey != first {
		t.Fatalf("pinned key not shown: %s", b)
	}

	// A rename keeps the key and records no reset.
	before := resetAt()
	if v := view(patch(`{"name":"Bastion 2"}`, http.StatusOK)); v.Remote.SSHHostKey == nil || v.Remote.SSHHostKey.PublicKey != first {
		t.Fatal("a rename dropped the key")
	}
	if !resetAt().Equal(before) {
		t.Fatal("a rename recorded a pin reset")
	}

	// Replace: source admin, fingerprint computed, audited with both keys.
	second := testHostKey(t)
	v := view(patch(`{"remote":{"ssh_host_key":{"public_key":"`+second+`"}}}`, http.StatusOK))
	if k := v.Remote.SSHHostKey; k == nil || k.PublicKey != second || k.Source != "admin" || k.Algorithm != "ssh-ed25519" ||
		len(k.FingerprintSHA256) != 50 || k.PinnedAt == "" {
		t.Fatalf("replaced key: %+v", v.Remote.SSHHostKey)
	}
	if !resetAt().After(before) {
		t.Fatal("replacing the key recorded no pin reset")
	}
	d := lastAudit()
	beforeJSON, _ := json.Marshal(d["before"])
	afterJSON, _ := json.Marshal(d["after"])
	if !jsonContains(beforeJSON, first) || !jsonContains(afterJSON, second) {
		t.Fatalf("admin.update does not show the old and new key: %v", d)
	}

	// Malformed keys and other protocols are rejected.
	patch(`{"remote":{"ssh_host_key":{"public_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5"}}}`, http.StatusUnprocessableEntity)

	// Clear: null removes the key and records a reset.
	before = resetAt()
	if v := view(patch(`{"remote":{"ssh_host_key":null}}`, http.StatusOK)); v.Remote.SSHHostKey != nil {
		t.Fatal("null did not clear the key")
	}
	if !resetAt().After(before) {
		t.Fatal("clearing recorded no pin reset")
	}
	// A grant issued before the reset cannot pin.
	if ok, err := store.PinSSHHostKey(ctx, h.pool, app.ID, exampleGroupID, []byte(pin), before, 0); err != nil || ok {
		t.Fatalf("a grant from before the reset pinned: %v %v", ok, err)
	}

	// A target change clears the key unless the request sets one.
	patch(`{"remote":{"ssh_host_key":{"public_key":"`+second+`"}}}`, http.StatusOK)
	before = resetAt()
	if v := view(patch(`{"target":{"host":"10.20.4.23"}}`, http.StatusOK)); v.Remote.SSHHostKey != nil {
		t.Fatal("a target change kept the key")
	}
	if d := lastAudit(); d["ssh_host_key_cleared"] != "target_changed" {
		t.Fatalf("audit lacks ssh_host_key_cleared: %v", d)
	}
	if !resetAt().After(before) {
		t.Fatal("a target change recorded no pin reset")
	}
	third := testHostKey(t)
	if v := view(patch(`{"target":{"port":2222},"remote":{"ssh_host_key":{"public_key":"`+third+`"}}}`, http.StatusOK)); v.Remote.SSHHostKey == nil ||
		v.Remote.SSHHostKey.PublicKey != third {
		t.Fatal("a key set with the target change was not kept")
	}

	// A protocol change away from ssh clears the key; the field is then
	// rejected.
	before = resetAt()
	if v := view(patch(`{"protocol":"telnet"}`, http.StatusOK)); v.Remote.SSHHostKey != nil {
		t.Fatal("a protocol change kept the key")
	}
	if !resetAt().After(before) {
		t.Fatal("a protocol change recorded no pin reset")
	}
	patch(`{"remote":{"ssh_host_key":{"public_key":"`+third+`"}}}`, http.StatusUnprocessableEntity)
}

func jsonContains(b []byte, s string) bool {
	q, _ := json.Marshal(s)
	return strings.Contains(string(b), string(q[1:len(q)-1]))
}

// TestSSHHostKeyResetRevision_FR_ACC_03 covers ADR-0050 decision 12 (#123):
// creating an application and every pin reset store the configuration
// revision their transaction published as the pin reset revision; a change
// that resets nothing keeps it.
func TestSSHHostKeyResetRevision_FR_ACC_03(t *testing.T) {
	h := newHarness(t)
	seedExamples(t, h.pool)
	ctx := context.Background()
	latest := func() uint64 {
		t.Helper()
		var rev uint64
		if err := h.pool.QueryRow(ctx, `SELECT max(revision) FROM config_revisions`).Scan(&rev); err != nil {
			t.Fatal(err)
		}
		return rev
	}
	resp, b := h.do(t, http.MethodPost, "/applications", "application/json",
		`{"name":"Bastion","slug":"bastion","protocol":"ssh","target":{"host":"10.20.4.22","port":22},"ray_group_id":"`+exampleGroupID+`"}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: %d %s", resp.StatusCode, b)
	}
	var app struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(b, &app)
	etag := resp.Header.Get("ETag")
	resetRevision := func() uint64 {
		t.Helper()
		a, err := store.GetApplication(ctx, h.pool, app.ID, false)
		if err != nil {
			t.Fatal(err)
		}
		return a.SSHHostKeyResetRevision
	}
	patch := func(body string) {
		t.Helper()
		resp, b := h.do(t, http.MethodPatch, "/applications/"+app.ID, "application/merge-patch+json", body, "If-Match", etag)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("PATCH %s: %d %s", body, resp.StatusCode, b)
		}
		etag = resp.Header.Get("ETag")
	}
	created := latest()
	if got := resetRevision(); got == 0 || got != created {
		t.Fatalf("pin reset revision after create %d, want the create revision %d", got, created)
	}
	patch(`{"name":"Bastion 2"}`)
	if got := resetRevision(); got != created || latest() <= created {
		t.Fatalf("a rename moved the pin reset revision to %d (create %d, latest %d)", got, created, latest())
	}
	for _, body := range []string{
		`{"remote":{"ssh_host_key":{"public_key":"` + testHostKey(t) + `"}}}`,
		`{"remote":{"ssh_host_key":null}}`,
		`{"target":{"host":"10.20.4.23"}}`,
	} {
		before := resetRevision()
		patch(body)
		if got, want := resetRevision(), latest(); got != want || got <= before {
			t.Fatalf("PATCH %s: pin reset revision %d, want the update revision %d", body, got, want)
		}
	}
}
