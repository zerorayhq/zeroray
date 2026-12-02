package configdist_test

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	adminv1 "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/platform/mtls/mtlstest"
)

// captureSigner keeps the last ray configuration payload it signed.
type captureSigner struct {
	mu      sync.Mutex
	payload []byte
}

func (c *captureSigner) Sign(_ context.Context, payloadType string, payload []byte) (*commonv1.SignedMessage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.payload = bytes.Clone(payload)
	return &commonv1.SignedMessage{PayloadType: payloadType, Payload: payload}, nil
}

// TestUpstreamVerificationConfig proves the configuration side of
// FR-ACC-07: the upstream CA bundle from the settings and an application's
// verification opt-out reach the signed ray configuration, the
// opt-out is audited with before and after values (FR-AUD-02), an
// application's own bundle reaches only its entry, and the private ACME
// root is in every bundle (FR-CRT-03).
func TestUpstreamVerificationConfig(t *testing.T) {
	e := setup(t)
	<-e.dist.Ready()
	ctx := context.Background()
	signer := &captureSigner{}
	// The test builds with its own copy of the builder, so it never writes
	// a field the running distributor reads.
	b := *e.dist.Builder
	b.Sources.Signer = signer
	policyID := uuid.Must(uuid.NewV7()).String()
	e.pols.set(policyID, adminv1.Policy{Name: "p", Kind: adminv1.PolicyKindPolicy, Enabled: true})
	if code, _ := e.adminCall(t, http.MethodPut, "/applications/"+appID+"/policy", "application/json", `{"policy_id":"`+policyID+`"}`, e.etag(t)); code != http.StatusOK {
		t.Fatalf("assign policy: %d", code)
	}

	rayConfig := func() *tunnelv1.RayConfig {
		t.Helper()
		if _, _, err := b.Build(ctx); err != nil {
			t.Fatal(err)
		}
		signer.mu.Lock()
		defer signer.mu.Unlock()
		var cfg tunnelv1.RayConfig
		if err := proto.Unmarshal(signer.payload, &cfg); err != nil {
			t.Fatal(err)
		}
		return &cfg
	}
	app := func(cfg *tunnelv1.RayConfig) *tunnelv1.RayApplication {
		t.Helper()
		for _, a := range cfg.GetApplications() {
			if a.ApplicationId == appID {
				return a
			}
		}
		t.Fatal("application missing from the ray configuration")
		return nil
	}
	if cfg := rayConfig(); !app(cfg).TlsVerify || len(cfg.UpstreamCaCertificates) != 0 {
		t.Fatalf("initial configuration: verify %v, %d CAs", app(cfg).TlsVerify, len(cfg.UpstreamCaCertificates))
	}

	// The installation's upstream CA bundle (section 5.11: the private ACME
	// root) is distributed to the rays.
	ca := mtlstest.NewCA(t, "private ACME root")
	bundle := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Cert.Raw}))
	body, _ := json.Marshal(map[string]any{"upstream_trust": map[string]any{"ca_bundle_pem": bundle}})
	code, tag := e.adminCall(t, http.MethodGet, "/settings", "", "", "")
	if code != http.StatusOK {
		t.Fatalf("get settings: %d", code)
	}
	if code, _ := e.adminCall(t, http.MethodPatch, "/settings", "application/merge-patch+json", string(body), tag); code != http.StatusOK {
		t.Fatalf("set upstream trust: %d", code)
	}
	if cfg := rayConfig(); len(cfg.UpstreamCaCertificates) != 1 || !bytes.Equal(cfg.UpstreamCaCertificates[0], ca.Cert.Raw) {
		t.Fatalf("upstream CAs %d", len(cfg.UpstreamCaCertificates))
	}

	// Disabling verification for one application reaches its entry and is
	// audited with the old and new value.
	if code, _ := e.adminCall(t, http.MethodPatch, "/applications/"+appID, "application/merge-patch+json", `{"http":{"tls_verify":false}}`, e.etag(t)); code != http.StatusOK {
		t.Fatalf("disable verification: %d", code)
	}
	if app(rayConfig()).TlsVerify {
		t.Fatal("verification opt-out not distributed")
	}
	events, err := store.PendingAudit(ctx, e.pool, 100)
	if err != nil {
		t.Fatal(err)
	}
	type event struct {
		Action string `json:"action"`
		Target struct {
			Type string `json:"type"`
			ID   string `json:"id"`
		} `json:"target"`
		Details struct {
			Before struct {
				HTTP struct {
					TLSVerify *bool `json:"tls_verify"`
				} `json:"http"`
			} `json:"before"`
			After struct {
				HTTP struct {
					TLSVerify *bool `json:"tls_verify"`
				} `json:"http"`
			} `json:"after"`
		} `json:"details"`
	}
	// The newest update of this application, whatever else was audited.
	var ev event
	var raw []byte
	for i := len(events) - 1; i >= 0 && raw == nil; i-- {
		var e event
		if err := json.Unmarshal(events[i].EventJSON, &e); err != nil {
			t.Fatal(err)
		}
		if e.Action == "update" && e.Target.Type == "application" && e.Target.ID == appID {
			ev, raw = e, events[i].EventJSON
		}
	}
	if raw == nil {
		t.Fatal("application update not audited")
	}
	if ev.Details.Before.HTTP.TLSVerify == nil || !*ev.Details.Before.HTTP.TLSVerify ||
		ev.Details.After.HTTP.TLSVerify == nil || *ev.Details.After.HTTP.TLSVerify {
		t.Fatalf("opt-out audit event without before/after tls_verify: %s", raw)
	}
	if !strings.Contains(string(raw), `"class":"admin"`) {
		t.Fatalf("not an admin event: %s", raw)
	}

	// The private ACME root heads every bundle (FR-CRT-03). A bundle of an
	// application's own replaces the settings bundle for that application
	// only; another application of the group keeps the group-wide bundle.
	root := mtlstest.NewCA(t, "private ACME root of the deployment")
	b.PrivateRoots = [][]byte{root.Cert.Raw}
	const otherID = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a7e"
	if _, err := store.InsertApplication(ctx, e.pool, store.Application{
		ID: otherID, Name: "Wiki", Slug: "wiki", Protocol: "https", TargetHost: "wiki.internal.example.com",
		TargetPort: 443, RayGroupID: groupID, PolicyID: &policyID, Enabled: true, HTTPOptions: []byte(`{"tls_verify":true}`),
	}); err != nil {
		t.Fatal(err)
	}
	appCA := mtlstest.NewCA(t, "CRM issuing CA")
	appBundle := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: appCA.Cert.Raw}))
	// The root appears once, even when the bundle repeats it.
	appBundle += string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Cert.Raw}))
	body, _ = json.Marshal(map[string]any{"http": map[string]any{"tls_verify": true, "ca_bundle_pem": appBundle}})
	if code, _ := e.adminCall(t, http.MethodPatch, "/applications/"+appID, "application/merge-patch+json", string(body), e.etag(t)); code != http.StatusOK {
		t.Fatalf("set application bundle: %d", code)
	}
	cfg := rayConfig()
	equal := func(got [][]byte, want ...[]byte) bool {
		return slices.EqualFunc(got, want, bytes.Equal)
	}
	if !equal(cfg.UpstreamCaCertificates, root.Cert.Raw, ca.Cert.Raw) {
		t.Fatalf("group bundle has %d certificates, want the private root and the settings CA", len(cfg.UpstreamCaCertificates))
	}
	if a := app(cfg); !a.TlsVerify || !equal(a.CaCertificates, root.Cert.Raw, appCA.Cert.Raw) {
		t.Fatalf("application bundle has %d certificates, want the private root and its own CA", len(a.CaCertificates))
	}
	for _, a := range cfg.GetApplications() {
		if a.ApplicationId == otherID && len(a.CaCertificates) != 0 {
			t.Fatalf("another application got %d certificates of its own", len(a.CaCertificates))
		}
	}
}
