//go:build pkcs11

package pki

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zerorayhq/zeroray/internal/platform/mtls"
)

// TestComponentCARootRotationSoftHSM2_FR_CRT_04_FR_CRT_05 rotates the component CA root in a
// SoftHSM2 token (FR-CRT-04, ADR-0047): the new root key is a sensitive,
// non-extractable token key, and retiring the old root destroys its key in
// the token.
func TestComponentCARootRotationSoftHSM2_FR_CRT_04_FR_CRT_05(t *testing.T) {
	ks := openTokenStore(t)
	e := newEnv(t, shortLifetimes, func(c *Config, d *Deps) {
		c.AllowSoftwareKeys = false
		d.Keys = ks
	})
	t.Cleanup(func() {
		rows, err := e.db.Query(context.Background(), `SELECT key_label FROM ca_state`)
		if err != nil {
			return
		}
		defer rows.Close()
		for rows.Next() {
			var l string
			_ = rows.Scan(&l)
			_ = ks.Destroy(context.Background(), l)
		}
	})
	old, err := e.s.ComponentCAs(e.ctx)
	if err != nil || len(old) != 1 {
		t.Fatalf("roots %v %v", old, err)
	}
	enrollRay(t, e)
	newRoot, err := e.s.RotateComponentCA(e.ctx, emergencyOpts)
	if err != nil {
		t.Fatal(err)
	}
	if sensitive, extractable, err := ks.KeyAttributes(newRoot.KeyLabel); err != nil || !sensitive || extractable {
		t.Fatalf("new root key: sensitive=%v extractable=%v err=%v", sensitive, extractable, err)
	}
	if err := e.s.RetireComponentCA(e.ctx, old[0].ID, forceOpts(old[0])); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ks.KeyAttributes(old[0].KeyLabel); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("retired root key still in the token: %v", err)
	}
	// The new root issues from the token.
	enrollRay(t, e)
}

// TestRayRootRotationSoftHSM2_FR_CRT_04_FR_CRT_05 signs the RootRotation messages of
// ADR-0094 with keys in a SoftHSM2 token (FR-CRT-04, NFR-SEC-03): the
// previous root's token key issues the endorsement certificate for the
// signer key after the switch, the signer's token key signs the message,
// and a ray holding only the old root applies it.
func TestRayRootRotationSoftHSM2_FR_CRT_04_FR_CRT_05(t *testing.T) {
	ks := openTokenStore(t)
	e := newEnv(t, shortLifetimes, func(c *Config, d *Deps) {
		c.AllowSoftwareKeys = false
		d.Keys = ks
	})
	t.Cleanup(func() {
		rows, err := e.db.Query(context.Background(), `SELECT key_label FROM ca_state`)
		if err != nil {
			return
		}
		defer rows.Close()
		for rows.Next() {
			var l string
			_ = rows.Scan(&l)
			_ = ks.Destroy(context.Background(), l)
		}
	})
	old, err := e.s.ComponentCAs(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	newRoot, err := e.s.RotateComponentCA(e.ctx, RotateCAOptions{})
	if err != nil {
		t.Fatal(err)
	}
	e.clock.Add(3*time.Hour + time.Second)
	if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
		t.Fatal(err)
	}
	m := onlyRotation(t, rayRotations(t, e), newRoot)
	if rr, _, id := rotationOf(t, m); rr.GetPhase() != phaseSwitched || id != mtls.RootEndorsementID {
		t.Fatalf("SWITCHED %v signed by %s", rr.GetPhase(), id)
	}
	ray := apply(t, e, anchorsOf(t, old[0]), rayRotations(t, e))
	if !ray.Has(newRoot.Fingerprint) {
		t.Fatal("endorsed SWITCHED does not verify against the old root")
	}
}
