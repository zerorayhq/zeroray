//go:build pkcs11

package pki

import (
	"context"
	"errors"
	"testing"
)

// TestComponentCARootRotationSoftHSM2 rotates the component CA root in a
// SoftHSM2 token (FR-CRT-04, ADR-0047): the new root key is a sensitive,
// non-extractable token key, and retiring the old root destroys its key in
// the token.
func TestComponentCARootRotationSoftHSM2(t *testing.T) {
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
