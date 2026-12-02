package pki

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/zerorayhq/zeroray/internal/platform/mtls"
)

// TestSignedMessage covers ADR-0003 decision 5 and NFR-SEC-03: ray
// configuration is signed by the signer key, whose certificate chains to the
// component CA bundle that rays receive at enrollment and passes
// mtls.VerifySigner.
func TestSignedMessage(t *testing.T) {
	e := newEnv(t)
	msg, err := e.s.Sign(e.ctx, "zeroray.tunnel.v1.RayConfig", []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	pool, err := e.s.ComponentCAPool(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	var chain []*x509.Certificate
	for _, d := range msg.GetSignerCertificateChain() {
		c, err := x509.ParseCertificate(d)
		if err != nil {
			t.Fatal(err)
		}
		chain = append(chain, c)
	}
	pub, err := mtls.VerifySigner(chain, pool)
	if err != nil {
		t.Fatal(err)
	}
	input := append(append(append(append([]byte(signedMessageContext), 0), msg.GetPayloadType()...), 0), msg.GetPayload()...)
	if !ed25519.Verify(pub, input, msg.GetSignature()) {
		t.Fatal("SignedMessage signature does not verify")
	}
	if msg.GetKeyId() != keyIDOf(pub) {
		t.Fatalf("key_id %s, want %s", msg.GetKeyId(), keyIDOf(pub))
	}
	// The signer certificate is not a TLS identity.
	if _, err := mtls.VerifyPeer(chain, pool, x509.ExtKeyUsageClientAuth); err == nil {
		t.Fatal("signer certificate passes as a TLS client certificate")
	}
	keys, err := e.s.GrantKeys(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys.GetKeys()) != 1 || keys.GetKeys()[0].GetKeyId() != msg.GetKeyId() {
		t.Fatalf("grant keys %v", keys.GetKeys())
	}

	// Checkpoints (ADR-0009) use the same key under their own context.
	sig, err := e.s.SignCheckpoint(e.ctx, []byte(`{"checkpoint_id":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(sig.Value)
	if sig.Alg != "Ed25519" || sig.KeyID != msg.GetKeyId() || len(sig.SignerCertificateChain) != 1 ||
		!ed25519.Verify(pub, append([]byte(checkpointContext+"\x00"), `{"checkpoint_id":"x"}`...), raw) {
		t.Fatalf("checkpoint signature %+v does not verify", sig)
	}
	// SignGrant returns a complete v4.public token whose footer names the
	// signing key; the PAE bytes are written out from the PASETO definition,
	// not built with pae (api/spec/access-grant.md section 1).
	payload := []byte(`{"sub":"u"}`)
	token, kid, err := e.s.SignGrant(e.ctx, payload)
	if err != nil || kid != msg.GetKeyId() {
		t.Fatalf("SignGrant: %q %v", kid, err)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 4 || parts[0] != "v4" || parts[1] != "public" {
		t.Fatalf("token %q is not v4.public", token)
	}
	body, err1 := base64.RawURLEncoding.DecodeString(parts[2])
	footer, err2 := base64.RawURLEncoding.DecodeString(parts[3])
	if err1 != nil || err2 != nil || len(body) != len(payload)+ed25519.SignatureSize || string(body[:len(payload)]) != string(payload) {
		t.Fatalf("token body or footer malformed: %v %v", err1, err2)
	}
	if string(footer) != `{"kid":"`+kid+`"}` {
		t.Fatalf("footer %s", footer)
	}
	le := func(n int) string { return string([]byte{byte(n), 0, 0, 0, 0, 0, 0, 0}) }
	want := le(4) + le(10) + "v4.public." + le(len(payload)) + string(payload) + le(len(footer)) + string(footer) + le(23) + "zeroray/access-grant/v1"
	if !ed25519.Verify(pub, []byte(want), body[len(payload):]) {
		t.Fatal("grant signature does not verify over the PAE")
	}
	if _, _, err := e.s.SignGrant(e.ctx, []byte("zeroray.signed.v1\x00x")); err == nil {
		t.Fatal("SignGrant accepted a payload that is not a JSON object")
	}
}

// TestSignerRotation covers sections 6.5 and 8.2 and api/spec/access-grant.md
// section 4: a new key every 24 hours, published 60 seconds before it signs,
// at most two keys valid, and retired keys destroyed in the key store
// (ADR-0009, FR-CRT-04).
func TestSignerRotation(t *testing.T) {
	e := newEnv(t)
	first, _, err := e.s.activeSigner(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if first.NotAfter.Sub(first.NotBefore) != 48*time.Hour {
		t.Fatalf("window %v, want 48h", first.NotAfter.Sub(first.NotBefore))
	}
	if rotated, err := e.s.RotateSignerIfDue(e.ctx); err != nil || rotated {
		t.Fatalf("rotation before 24h: %v %v", rotated, err)
	}
	e.clock.Add(24 * time.Hour)
	before := e.notify.count()
	if rotated, err := e.s.RotateSignerIfDue(e.ctx); err != nil || !rotated {
		t.Fatalf("rotation after 24h: %v %v", rotated, err)
	}
	if e.notify.count() == before {
		t.Fatal("rotation did not publish a revision")
	}
	keys, _ := e.s.GrantKeys(e.ctx)
	if len(keys.GetKeys()) != 2 {
		t.Fatalf("%d published keys, want 2", len(keys.GetKeys()))
	}
	active, _, _ := e.s.activeSigner(e.ctx)
	if active.KeyID != first.KeyID {
		t.Fatal("new key signs before the propagation delay")
	}
	e.clock.Add(61 * time.Second)
	active, _, _ = e.s.activeSigner(e.ctx)
	if active.KeyID == first.KeyID {
		t.Fatal("new key does not sign after the propagation delay")
	}
	if len(e.audit.find("key_rotate", "success")) < 3 {
		t.Fatal("rotations not audited")
	}

	// 24 hours later the first key leaves the set and is destroyed.
	e.clock.Add(24 * time.Hour)
	if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
		t.Fatal(err)
	}
	keys, _ = e.s.GrantKeys(e.ctx)
	if len(keys.GetKeys()) != 2 {
		t.Fatalf("%d published keys, want 2", len(keys.GetKeys()))
	}
	for _, k := range keys.GetKeys() {
		if k.GetKeyId() == first.KeyID {
			t.Fatal("expired key still published")
		}
	}
	if _, err := e.keys.Signer(e.ctx, first.Label); err == nil {
		t.Fatal("expired signer key not destroyed in the key store")
	}
}

// TestControlPlaneCertificate covers section 5.4 and ADR-0003: control plane
// replicas get spiffe://zeroray/controlplane/<replica> certificates from
// the component CA; the cached one is reused until two thirds of its life.
func TestControlPlaneCertificate(t *testing.T) {
	e := newEnv(t)
	c1, err := e.s.ControlPlaneCertificate(e.ctx, "controlplane-0")
	if err != nil {
		t.Fatal(err)
	}
	pool, _ := e.s.ComponentCAPool(e.ctx)
	for _, u := range []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth} {
		id, err := mtls.VerifyPeer([]*x509.Certificate{c1.Leaf}, pool, u)
		if err != nil || id != (mtls.ID{Role: mtls.RoleControlPlane, Name: "controlplane-0"}) {
			t.Fatalf("%v: %v %v", u, id, err)
		}
	}
	c2, _ := e.s.ControlPlaneCertificate(e.ctx, "controlplane-0")
	if c1 != c2 {
		t.Fatal("certificate not cached")
	}
	e.clock.Add(5 * 24 * time.Hour)
	c3, _ := e.s.ControlPlaneCertificate(e.ctx, "controlplane-0")
	if c3 == c1 {
		t.Fatal("certificate not renewed at two thirds of its lifetime")
	}
	if _, err := e.s.ControlPlaneCertificate(e.ctx, "bad/name"); err == nil {
		t.Fatal("invalid replica name accepted")
	}
}
