package main

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/adminapi"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/configdist"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/coretest"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/controlplane/identity"
	"github.com/zerorayhq/zeroray/internal/controlplane/policy"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
	"github.com/zerorayhq/zeroray/internal/platform/metrics"
)

// TestAccessRequestsWired proves the WS1 wiring of time-limited access
// (priority L, FR-POL-09, FR-ADM-05, ADR-0069): the policy engine gets a
// person reader that reads WS2's users records as contracts.UserReader,
// both Admin API areas and the Edge API service are plugged, and the two
// expiry jobs are registered with their intervals.
func TestAccessRequestsWired(t *testing.T) {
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
	reg := prometheus.NewRegistry()
	d := pluginDeps{cfg: defaultConfig(), pool: pool, store: st, env: env,
		readers: adminapi.Reader{S: &adminapi.Server{Store: st, Envelope: env}}, logger: slog.New(slog.DiscardHandler),
		cpMetrics: metrics.NewControlPlane(reg), gatherer: reg, replica: "cp-test"}

	var p Plugged
	if err := plugIdentityAndPolicy(&p, d, nopAudit{}, noSigner{}); err != nil {
		t.Fatal(err)
	}
	if p.Hosted.AccessRequestsHandlers == nil || p.Hosted.TemporaryGrantsHandlers == nil {
		t.Error("the Access requests and Temporary grants areas are not plugged")
	}
	if p.Edge.AccessRequests == nil {
		t.Error("AccessRequestService is not plugged into the Edge API")
	}
	jobs := map[string]time.Duration{}
	for _, j := range p.Jobs {
		jobs[j.Name] = j.Interval
	}
	for name, want := range map[string]time.Duration{
		"temporary-grant-expire": policy.TemporaryGrantExpiryInterval,
		"access-request-expire":  policy.AccessRequestExpiryInterval,
	} {
		if got, ok := jobs[name]; !ok || got != want {
			t.Errorf("job %s: interval %v registered %v, want %v", name, got, ok, want)
		}
	}

	// The person reader handed to the policy engine reads users.person_key.
	ids, err := identity.New(identity.Deps{
		DB: pool, Envelope: env, Audit: nopAudit{}, Revoker: &lateRevoker{}, Settings: d.readers, Applications: d.readers,
		Notifier: configdist.Notifier{Store: st}, Logger: slog.New(slog.DiscardHandler),
	}, d.cfg.Identity)
	if err != nil {
		t.Fatal(err)
	}
	src := identitySourcesOf(ids)
	if src.Persons == nil {
		t.Fatal("identitySources.Persons is nil: nobody could decide access requests")
	}
	cfg := policyConfig(d, src, nil, nil)
	if cfg.Persons == nil {
		t.Fatal("policy.Config.Persons is nil")
	}
	const idp, user = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a71", "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e7b01"
	if _, err := pool.Exec(ctx, `INSERT INTO identity_providers (id, display_name, type, issuer, client_id, client_secret_sealed,
		scopes, claims, enabled, created_at, updated_at) VALUES ($1, 'Test', 'keycloak', 'https://idp.example.org', 'zeroray', '\x00',
		'{openid}', '{}', true, now(), now())`, idp); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, idp_id, subject, username, email, created_at, last_seen_at, person_key)
		VALUES ($1, $2, 'alice-sub', 'Alice', ' Alice@Example.org ', now(), now(), 'pk-alice')`, user, idp); err != nil {
		t.Fatal(err)
	}
	reader := cfg.Persons // a contracts.UserReader
	got, err := reader.PersonIdentity(ctx, user)
	if err != nil {
		t.Fatal(err)
	}
	if got.UserID != user || got.IdpID != idp || !got.HasPersonKey() || got.PersonKey != "pk-alice" ||
		got.Email != contracts.NormalizeIdentifier("alice@example.org") || got.Username != contracts.NormalizeIdentifier("alice") {
		t.Errorf("person identity %+v", got)
	}
	m, err := reader.PersonIdentities(ctx, []string{user, "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e7bff"})
	if err != nil || len(m) != 1 || m[user].PersonKey != "pk-alice" {
		t.Errorf("person identities %+v %v", m, err)
	}
	if _, err := reader.PersonIdentity(ctx, "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e7bff"); !errors.Is(err, contracts.ErrNotFound) {
		t.Errorf("unknown user: %v, want ErrNotFound", err)
	}
}
