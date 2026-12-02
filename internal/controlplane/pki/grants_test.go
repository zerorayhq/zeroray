package pki

import (
	"testing"
	"time"
)

// TestRuntimeRolePrivileges covers ADR-0006 and issue #86: the PKI service
// works end to end on a pool that acts as the runtime role zeroray_app,
// which owns no tables and holds only the GRANTs of migration 0010. It runs
// Bootstrap (CA and first signer key), enrollment, join, revocation, signer
// rotation with key destruction, token revoke and prune, and the server
// certificate sources.
func TestRuntimeRolePrivileges(t *testing.T) {
	secrets := &fakeSecrets{}
	e := newEnv(t, func(_ *Config, d *Deps) {
		d.DB = appPool(t, d.DB)
		d.Secrets = secrets
	})
	var role string
	if err := e.s.db.QueryRow(e.ctx, `SELECT current_user`).Scan(&role); err != nil || role != appRole {
		t.Fatalf("service pool runs as %q (%v), want %s", role, err, appRole)
	}

	// Ray enrollment and renewal, data plane join and revocation.
	enrollRay(t, e)
	tok, secret := mustToken(t, e, TokenKindDataPlane, nil, time.Hour)
	if _, err := e.s.Join(e.ctx, joinRequest(secret, "dataplane-0", newRayKeys(t)), "198.51.100.7"); err != nil {
		t.Fatal(err)
	}
	if err := e.s.RevokeDataPlane(e.ctx, "dataplane-0", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.TrustBundle(e.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.RayCredentialKeys(e.ctx, newGroup(t).String()); err != nil {
		t.Fatal(err)
	}

	// Token revoke and prune.
	if err := e.s.deleteToken(e.ctx, tok.ID); err != nil {
		t.Fatal(err)
	}

	// Server certificates: self-signed and Kubernetes secret.
	if _, err := e.s.createSelfSigned(e.ctx, "portal", []string{"portal.access.example.com"}); err != nil {
		t.Fatal(err)
	}
	crt, key := testServerCert(t, "app.access.example.com", e.clock.Now().Add(60*24*time.Hour))
	secrets.set("zeroray/app-tls", crt, key)
	if err := e.s.SyncKubernetesSecrets(e.ctx, []string{"zeroray/app-tls"}); err != nil {
		t.Fatal(err)
	}
	if err := e.s.SyncKubernetesSecrets(e.ctx, nil); err != nil {
		t.Fatalf("removing a secret certificate: %v", err)
	}

	// Signer rotation twice, so the first key's window ends and it is
	// destroyed; then renewal of the self-signed certificate and pruning.
	for i := 0; i < 2; i++ {
		e.clock.Add(25 * time.Hour)
		if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
			t.Fatal(err)
		}
	}
	var destroyed int
	if err := e.db.QueryRow(e.ctx, `SELECT count(*) FROM ca_state WHERE kind = 'signer' AND destroyed_at IS NOT NULL`).Scan(&destroyed); err != nil || destroyed == 0 {
		t.Fatalf("no signer key destroyed as the runtime role (%d, %v)", destroyed, err)
	}
	e.clock.Add(60 * 24 * time.Hour)
	if err := e.s.RenewDueCertificates(e.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.PruneTokens(e.ctx, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Sign(e.ctx, "zeroray.test.v1.Payload", []byte("x")); err != nil {
		t.Fatal(err)
	}

	// The runtime role cannot change the schema or delete PKI history.
	if _, err := e.s.db.Exec(e.ctx, `DELETE FROM ca_issued_certificates`); err == nil {
		t.Fatal("runtime role deleted issued certificates")
	}
	if _, err := e.s.db.Exec(e.ctx, `ALTER TABLE ca_state ADD COLUMN x int`); err == nil {
		t.Fatal("runtime role altered the schema")
	}
}
