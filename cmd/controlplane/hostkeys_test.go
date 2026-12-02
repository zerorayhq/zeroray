package main

import (
	"context"
	"errors"
	"log/slog"
	"testing"

	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/adminapi"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/coretest"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/controlplane/pki"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
)

// TestHostKeyHandlerWired covers FR-ACC-06 and ADR-0050 decision 5 (#166):
// the SSH host key report handler on the edge link reads grants through
// WS3's policy service as contracts.GrantLookup and verifies report
// signatures through WS11's issued certificate lookup (#169) once the CA is
// plugged in; without a CA there is no lookup and no report pins a key.
func TestHostKeyHandlerWired(t *testing.T) {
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
	d := pluginDeps{cfg: defaultConfig(), pool: pool, store: st, env: env,
		readers: adminapi.Reader{S: &adminapi.Server{Store: st, Envelope: env}}, logger: slog.New(slog.DiscardHandler)}
	var p Plugged
	if err := plugIdentityAndPolicy(&p, d, nopAudit{}, noSigner{}); err != nil {
		t.Fatal(err)
	}
	h := hostKeyHandler(st, p, nil, slog.New(slog.DiscardHandler))
	if h.Grants == nil || h.Grants != p.Grants || h.Store != st {
		t.Fatalf("handler not wired: %+v", h)
	}
	if h.Certificates != nil {
		t.Fatal("an issued certificate lookup is wired without a CA")
	}
	ctx := context.Background()
	if _, err := h.Grants.LookupGrant(ctx, store.NewID()); !errors.Is(err, contracts.ErrGrantNotFound) {
		t.Fatalf("WS3 grant lookup for an unknown jti: %v", err)
	}

	svc, err := pki.New(pki.Config{AllowSoftwareKeys: true}, pki.Deps{DB: pool, Keys: pki.NewMemoryKeyStore(), Audit: nopAudit{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	usePKI(&p, svc, &edgeLinkCloser{})
	h = hostKeyHandler(st, p, nil, slog.New(slog.DiscardHandler))
	if h.Certificates == nil || h.Certificates != contracts.IssuedCertificateLookup(svc) {
		t.Fatalf("handler does not use WS11's issued certificate lookup: %+v", h)
	}
	if _, err := h.Certificates.LookupIssuedCertificate(ctx, "0badc0de"); !errors.Is(err, contracts.ErrCertificateNotFound) {
		t.Fatalf("WS11 lookup for an unknown serial: %v", err)
	}
}

// noSigner is a GrantSigner that never signs; the test issues no grant.
type noSigner struct{}

func (noSigner) SignGrant(context.Context, []byte) (string, string, error) {
	return "", "", errors.New("not signing in this test")
}
