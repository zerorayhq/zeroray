//go:build pkcs11

package pki

import (
	"context"
	"testing"
	"time"

	"github.com/miekg/pkcs11"

	"github.com/zerorayhq/zeroray/internal/platform/envelope"
)

// secretKeyState reports whether the token holds an AES key labeled label
// and, if so, its CKA_SENSITIVE and CKA_EXTRACTABLE attributes.
func secretKeyState(t *testing.T, ks *PKCS11KeyStore, label string) (found, sensitive, extractable bool) {
	t.Helper()
	ks.mu.Lock()
	defer ks.mu.Unlock()
	h, err := ks.pool.get()
	if err != nil {
		t.Fatal(err)
	}
	defer ks.pool.put(h)
	objs, err := ks.find(h, pkcs11.CKO_SECRET_KEY, label)
	if err != nil {
		t.Fatal(err)
	}
	if len(objs) == 0 {
		return false, false, false
	}
	attrs, err := ks.ctx.GetAttributeValue(h, objs[0], []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, nil),
		pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	return true, bytesToUint(attrs[0].Value) != 0, bytesToUint(attrs[1].Value) != 0
}

// TestMasterKeyRotationSoftHSM2_FR_CRT_04 rotates the envelope master key in
// a SoftHSM2 token (FR-CRT-04, NFR-SEC-04, ADR-0046): the new key is
// generated in the token as a sensitive, non-extractable AES key, sealed
// values move to it and still open, and retiring destroys the old key in the
// token.
func TestMasterKeyRotationSoftHSM2_FR_CRT_04(t *testing.T) {
	cfg := pkcs11Config(t)
	ks := openTokenStore(t)
	cfg.KeyLabel = randomLabel("master")
	envl, kp, err := OpenMasterKey(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = kp.Close() })
	ring := kp.(*envelope.PKCS11Provider)
	var created []string
	t.Cleanup(func() {
		for _, l := range append(created, cfg.KeyLabel) {
			_ = ks.DestroyMasterKey(context.Background(), l)
		}
	})
	e := newEnv(t, func(_ *Config, d *Deps) {
		d.Envelope, d.MasterKeys, d.MasterKeyDestroyer = envl, ring, ks
	})
	createSelfSigned(t, e, "app")
	label, err := e.s.RotateMasterKey(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	created = append(created, label)
	if found, sensitive, extractable := secretKeyState(t, ks, label); !found || !sensitive || extractable {
		t.Fatalf("new master key %s: found=%v sensitive=%v extractable=%v", label, found, sensitive, extractable)
	}
	e.clock.Add(DefaultMasterKeySwitchGrace + time.Second)
	if rep := rewrapUntilFinished(t, e); rep.Rewrapped != 1 || rep.Remaining != 0 {
		t.Fatalf("report %+v", rep)
	}
	for k, id := range sealedKeyIDs(t, e) {
		if id != label {
			t.Errorf("%s under %q", k, id)
		}
	}
	if snap, err := e.s.ServerCertificates(e.ctx); err != nil || len(snap) != 1 {
		t.Fatalf("snapshot after the re-wrap: %v", err)
	}
	if err := e.s.RetireMasterKey(e.ctx, cfg.KeyLabel, RetireMasterKeyOptions{Operator: "ops@example.com"}); err != nil {
		t.Fatal(err)
	}
	if found, _, _ := secretKeyState(t, ks, cfg.KeyLabel); found {
		t.Fatalf("retired master key %s still in the token", cfg.KeyLabel)
	}
	// A restart opens the current key by its recorded label.
	cur, err := CurrentMasterKeyLabel(e.ctx, e.db)
	if err != nil || cur != label {
		t.Fatalf("current label %q %v", cur, err)
	}
	restart := cfg
	restart.KeyLabel = cur
	p2, err := envelope.OpenPKCS11(restart, false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p2.Close() }()
	if p2.KeyID() != label {
		t.Fatalf("restarted provider seals under %q", p2.KeyID())
	}
}
