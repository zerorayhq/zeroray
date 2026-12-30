//go:build pkcs11

package pki

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/pkcs11"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
)

// pkcs11Config reads the SoftHSM2 token that make test-pkcs11 creates and
// skips when it is absent.
func pkcs11Config(t *testing.T) envelope.PKCS11Config {
	t.Helper()
	cfg := envelope.PKCS11Config{
		ModulePath: os.Getenv("ZERORAY_TEST_PKCS11_MODULE"),
		TokenLabel: os.Getenv("ZERORAY_TEST_PKCS11_TOKEN_LABEL"),
		PIN:        os.Getenv("ZERORAY_TEST_PKCS11_PIN"),
	}
	if cfg.ModulePath == "" || cfg.TokenLabel == "" || cfg.PIN == "" {
		t.Skip("ZERORAY_TEST_PKCS11_MODULE, _TOKEN_LABEL and _PIN not set; skipping SoftHSM2 test")
	}
	return cfg
}

func openTokenStore(t *testing.T) *PKCS11KeyStore {
	t.Helper()
	ks, err := NewPKCS11KeyStore(pkcs11Config(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ks.Close() })
	return ks
}

func randomLabel(prefix string) string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return prefix + "-" + hex.EncodeToString(b)
}

// TestPKCS11KeyStore covers FR-CRT-04 and NFR-SEC-04: CA (ECDSA P-256) and
// signer (Ed25519) keys are generated inside the token as sensitive,
// non-extractable objects and sign there.
func TestPKCS11KeyStore(t *testing.T) {
	ks := openTokenStore(t)
	ctx := context.Background()
	msg := []byte("zeroray test message")

	for _, alg := range []KeyAlgorithm{AlgECDSAP256, AlgEd25519} {
		t.Run(alg.String(), func(t *testing.T) {
			label := randomLabel("test")
			s, err := ks.Generate(ctx, label, alg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = ks.Destroy(ctx, label) })
			if _, err := ks.Generate(ctx, label, alg); err == nil {
				t.Fatal("duplicate label accepted")
			}
			sensitive, extractable, err := ks.KeyAttributes(label)
			if err != nil {
				t.Fatal(err)
			}
			if !sensitive || extractable {
				t.Fatalf("sensitive=%v extractable=%v; want true, false", sensitive, extractable)
			}
			again, err := ks.Signer(ctx, label)
			if err != nil {
				t.Fatal(err)
			}
			verify := func(s crypto.Signer) {
				switch pub := s.Public().(type) {
				case *ecdsa.PublicKey:
					d := sha256.Sum256(msg)
					sig, err := s.Sign(rand.Reader, d[:], crypto.SHA256)
					if err != nil {
						t.Fatal(err)
					}
					if !ecdsa.VerifyASN1(pub, d[:], sig) {
						t.Fatal("ECDSA signature does not verify")
					}
				case ed25519.PublicKey:
					sig, err := s.Sign(rand.Reader, msg, crypto.Hash(0))
					if err != nil {
						t.Fatal(err)
					}
					if !ed25519.Verify(pub, msg, sig) {
						t.Fatal("Ed25519 signature does not verify")
					}
				default:
					t.Fatalf("public key type %T", pub)
				}
			}
			verify(s)
			verify(again)
			if err := ks.Destroy(ctx, label); err != nil {
				t.Fatal(err)
			}
			if _, err := ks.Signer(ctx, label); !errors.Is(err, ErrKeyNotFound) {
				t.Fatalf("destroyed key still found: %v", err)
			}
		})
	}
}

// TestServiceWithToken covers FR-CRT-04 and NFR-SEC-04 end to end against
// SoftHSM2: the component CA and the signer keys are created in the token as
// sensitive, non-extractable objects, enrollment and signing work through it,
// and the master key that seals server certificate keys is a token key too.
func TestServiceWithToken(t *testing.T) {
	ks := openTokenStore(t)
	cfg := pkcs11Config(t)
	cfg.KeyLabel = randomLabel("master")
	envl, kp, err := OpenMasterKey(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = kp.Close() })
	e := newEnv(t, func(c *Config, d *Deps) {
		c.AllowSoftwareKeys = false
		d.Keys = ks
		d.Envelope = envl
	})
	t.Cleanup(func() {
		labels, _ := e.db.Query(context.Background(), `SELECT key_label FROM ca_state`)
		for labels.Next() {
			var l string
			_ = labels.Scan(&l)
			_ = ks.Destroy(context.Background(), l)
		}
		labels.Close()
	})
	enrollRay(t, e)
	if _, err := e.s.Sign(e.ctx, "x.Y", []byte("p")); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.AdminHandlers().CreateCertificate(e.ctx, adminCreateSelfSigned()); err != nil {
		t.Fatal(err)
	}
	if snap, err := e.s.ServerCertificates(e.ctx); err != nil || len(snap) != 1 {
		t.Fatalf("snapshot %v %v", snap, err)
	}
	rows, err := e.db.Query(e.ctx, `SELECT kind, key_label FROM ca_state`)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]bool{}
	for rows.Next() {
		var kind, label string
		if err := rows.Scan(&kind, &label); err != nil {
			t.Fatal(err)
		}
		kinds[kind] = true
		sensitive, extractable, err := ks.KeyAttributes(label)
		if err != nil {
			t.Fatal(err)
		}
		if !sensitive || extractable {
			t.Fatalf("%s key %s: sensitive=%v extractable=%v", kind, label, sensitive, extractable)
		}
	}
	rows.Close()
	if !kinds["component_ca"] || !kinds["signer"] {
		t.Fatalf("key kinds %v", kinds)
	}
	if _, err := New(Config{}, Deps{DB: e.db, Keys: NewMemoryKeyStore(), Audit: e.audit}); err == nil {
		t.Fatal("a software key store was accepted without AllowSoftwareKeys")
	}
}

func adminCreateSelfSigned() adminapi.CreateCertificateRequestObject {
	return adminapi.CreateCertificateRequestObject{Body: &adminapi.CertificateCreate{
		Name: "dev", Source: SourceSelfSigned, Hostnames: []string{"portal.access.example.com"}}}
}

// TestPKCS11ParallelSign_NFR_PERF_03 covers NFR-PERF-03 and FR-CRT-04
// against SoftHSM2: signatures run on several pooled sessions at once
// (ADR-0092), not one after another, and every signature verifies.
func TestPKCS11ParallelSign_NFR_PERF_03(t *testing.T) {
	const sessions = 4
	ks, err := NewPKCS11KeyStoreWithOptions(pkcs11Config(t), PKCS11Options{Sessions: sessions})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ks.Close() })
	var inFlight, peak atomic.Int32
	ks.signHook = func() {
		n := inFlight.Add(1)
		for {
			old := peak.Load()
			if n <= old || peak.CompareAndSwap(old, n) {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
		inFlight.Add(-1)
	}
	ctx := context.Background()
	for _, alg := range []KeyAlgorithm{AlgECDSAP256, AlgEd25519} {
		t.Run(alg.String(), func(t *testing.T) {
			peak.Store(0)
			label := randomLabel("par")
			signer, err := ks.Generate(ctx, label, alg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = ks.Destroy(ctx, label) })
			var wg sync.WaitGroup
			for i := range 4 * sessions {
				wg.Add(1)
				go func() {
					defer wg.Done()
					verifySign(t, signer, []byte(fmt.Sprintf("message %d", i)))
				}()
			}
			wg.Wait()
			if got := peak.Load(); got != sessions {
				t.Fatalf("peak concurrent C_Sign calls %d, want %d", got, sessions)
			}
		})
	}
}

// TestPKCS11SignReplacesInvalidSession_FR_CRT_04 covers FR-CRT-04 against
// SoftHSM2: when the pooled sessions become invalid behind the store's back
// (closed, as after a token reset, which also drops the login), a signature
// discards them, opens and logs in a fresh session, and succeeds.
func TestPKCS11SignReplacesInvalidSession_FR_CRT_04(t *testing.T) {
	ks, err := NewPKCS11KeyStoreWithOptions(pkcs11Config(t), PKCS11Options{Sessions: 3})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ks.Close() })
	ctx := context.Background()
	label := randomLabel("inv")
	signer, err := ks.Generate(ctx, label, AlgEd25519)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ks.Destroy(ctx, label) })
	// Fill the pool with three sessions.
	var lent []pkcs11.SessionHandle
	for range 3 {
		h, err := ks.pool.get()
		if err != nil {
			t.Fatal(err)
		}
		lent = append(lent, h)
	}
	for _, h := range lent {
		ks.pool.put(h)
	}
	// Close them in the module only; the pool still lists them as idle.
	for _, h := range lent {
		if err := ks.ctx.CloseSession(h); err != nil {
			t.Fatal(err)
		}
	}
	verifySign(t, signer, []byte("after invalidation"))
	ks.pool.mu.Lock()
	open, idle := ks.pool.open, len(ks.pool.idle)
	ks.pool.mu.Unlock()
	if open != 1 || idle != 1 {
		t.Fatalf("pool open=%d idle=%d after recovery, want 1 and 1", open, idle)
	}
	if _, err := ks.Signer(ctx, label); err != nil {
		t.Fatalf("key lookup after recovery: %v", err)
	}
}

func verifySign(t *testing.T, s crypto.Signer, msg []byte) {
	t.Helper()
	switch pub := s.Public().(type) {
	case *ecdsa.PublicKey:
		d := sha256.Sum256(msg)
		sig, err := s.Sign(rand.Reader, d[:], crypto.SHA256)
		if err != nil {
			t.Error(err)
			return
		}
		if !ecdsa.VerifyASN1(pub, d[:], sig) {
			t.Error("ECDSA signature does not verify")
		}
	case ed25519.PublicKey:
		sig, err := s.Sign(rand.Reader, msg, crypto.Hash(0))
		if err != nil {
			t.Error(err)
			return
		}
		if !ed25519.Verify(pub, msg, sig) {
			t.Error("Ed25519 signature does not verify")
		}
	default:
		t.Errorf("public key type %T", pub)
	}
}
