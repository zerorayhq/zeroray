package main

import (
	"context"
	"encoding/json"
	"testing"

	adminv1 "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/adminapi"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/coretest"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
)

// TestPolicyCredentialsWired proves that the control plane hands WS3 the
// stored target credentials of a remote application (FR-ACC-06, #137): the
// reader the workstreams share does not expose them, so the policy.Config
// that plugIdentityAndPolicy builds (policyConfig) gets WS1's Admin API
// server, which opens the credentials sealed at creation.
func TestPolicyCredentialsWired(t *testing.T) {
	ctx := context.Background()
	pool := coretest.StartDB(t)
	kp, err := envelope.NewRandomSoftwareProvider("test")
	if err != nil {
		t.Fatal(err)
	}
	env, err := envelope.New(kp)
	if err != nil {
		t.Fatal(err)
	}
	st := store.New(pool)
	srv := &adminapi.Server{Store: st, Envelope: env, BaseDomain: "access.example.com"}
	d := pluginDeps{pool: pool, store: st, env: env, readers: adminapi.Reader{S: srv}}
	if _, ok := any(d.readers).(contracts.ApplicationCredentialSource); ok {
		t.Fatal("the shared reader exposes plain-text credentials")
	}

	const group = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a74"
	if _, err := store.InsertRayGroup(ctx, pool, store.RayGroup{ID: group, Name: "dc1"}); err != nil {
		t.Fatal(err)
	}
	const secret = "test-only-password"
	var body adminv1.CreateApplicationJSONRequestBody
	if err := json.Unmarshal([]byte(`{"name":"Ops RDP","slug":"ops-rdp","protocol":"rdp","target":{"host":"10.20.4.18","port":3389},"ray_group_id":"`+group+`",
		"remote":{"credentials":{"mode":"stored","username":"ops","password":"`+secret+`"}}}`), &body); err != nil {
		t.Fatal(err)
	}
	resp, err := srv.CreateApplication(ctx, adminv1.CreateApplicationRequestObject{Body: &body})
	if err != nil {
		t.Fatal(err)
	}
	created, ok := resp.(adminv1.CreateApplication201JSONResponse)
	if !ok {
		t.Fatalf("create: %#v", resp)
	}

	cfg := policyConfig(d, identitySources{}, nil, nil)
	if cfg.Credentials == nil {
		t.Fatal("policy.Config has no credential source")
	}
	creds, err := cfg.Credentials.ApplicationCredentials(ctx, created.Body.Id.String())
	if err != nil {
		t.Fatal(err)
	}
	if creds.GetUsername() != "ops" || creds.GetPassword() != secret {
		t.Fatalf("credentials through the wired source: user %q, password set %v", creds.GetUsername(), creds.GetPassword() != "")
	}
}
