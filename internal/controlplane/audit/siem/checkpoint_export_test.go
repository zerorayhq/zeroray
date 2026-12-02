package siem

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
)

var checkpointVectors = filepath.Join("..", "..", "..", "..", "api", "spec", "testdata", "audit-checkpoint", "vectors.json")

// vectorSigner signs like WS11's CheckpointSigner with the TEST-ONLY signer
// key and certificate chain of the checkpoint vectors (valid from
// 2026-11-23T09:00Z to 2026-11-25T09:00Z).
type vectorSigner struct {
	key   ed25519.PrivateKey
	kid   string
	chain []string
	roots *x509.CertPool
}

func newVectorSigner(t *testing.T) *vectorSigner {
	t.Helper()
	raw, err := os.ReadFile(checkpointVectors)
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		ComponentCAPEM string `json:"component_ca_pem"`
		SignerSeedHex  string `json:"signer_seed_hex"`
		SignerKeyID    string `json:"signer_key_id"`
		Cases          []struct {
			Name  string          `json:"name"`
			Event json.RawMessage `json:"event"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	seed, err := hex.DecodeString(v.SignerSeedHex)
	if err != nil {
		t.Fatal(err)
	}
	s := &vectorSigner{key: ed25519.NewKeyFromSeed(seed), kid: v.SignerKeyID, roots: x509.NewCertPool()}
	for _, c := range v.Cases {
		if c.Name != "valid" {
			continue
		}
		var ev struct {
			Details struct {
				Signature contracts.CheckpointSignature `json:"signature"`
			} `json:"details"`
		}
		if err := json.Unmarshal(c.Event, &ev); err != nil {
			t.Fatal(err)
		}
		s.chain = ev.Details.Signature.SignerCertificateChain
	}
	block, _ := pem.Decode([]byte(v.ComponentCAPEM))
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	s.roots.AddCert(ca)
	return s
}

func (s *vectorSigner) SignCheckpoint(_ context.Context, payload []byte) (*contracts.CheckpointSignature, error) {
	in := append(append([]byte(audit.CheckpointContext), 0x00), payload...)
	return &contracts.CheckpointSignature{
		Alg: "Ed25519", KeyID: s.kid, SignerCertificateChain: s.chain,
		Value: base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, in)),
	}, nil
}

// TestCheckpointsExported_FR_AUD_03 covers threat T7 / finding F4 (section
// 8.4): signed checkpoints reach every SIEM destination, even one whose
// class filter excludes system events, and the key-value message alone
// lets a verifier outside ZeroRay prove the checkpoint
// (api/spec/audit-cef-mapping.md section 2.1).
func TestCheckpointsExported_FR_AUD_03(t *testing.T) {
	c := startCluster(t)
	e := c.newEnv(t, nil)
	signer := newVectorSigner(t)
	signerTime := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	cpStore, err := audit.New(e.app, audit.Options{
		Signer: signer, Now: func() time.Time { return signerTime },
		TrustAnchors: func(context.Context) (*x509.CertPool, error) { return signer.roots, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	r := newReceiver(t)
	b := tlsDest("soc", r, "kv")
	b.Classes = &[]adminapi.SiemDestinationCreateClasses{"access"}
	e.create(t, b)
	e.run(t)
	e.appendAccess(t, 5)
	id, written, err := cpStore.WriteCheckpoint(t.Context())
	if err != nil || !written {
		t.Fatalf("checkpoint: %v %v", written, err)
	}
	var line string
	waitFor(t, 10*time.Second, "the checkpoint at the SIEM", func() bool {
		for _, m := range r.messages() {
			if strings.Contains(m, " system.checkpoint ") {
				line = m
				return true
			}
		}
		return false
	})
	// Other system events stay filtered out.
	for _, m := range r.messages() {
		if strings.Contains(m, " system.") && !strings.Contains(m, " system.checkpoint ") {
			t.Fatalf("filtered event delivered: %s", m)
		}
	}
	_, body, ok := strings.Cut(line, " system.checkpoint - ")
	if !ok {
		t.Fatalf("syslog header: %s", line)
	}
	kv, err := parseKV(body)
	if err != nil {
		t.Fatal(err)
	}
	if kv["id"] != id {
		t.Fatalf("checkpoint id %s, want %s", kv["id"], id)
	}
	verify := func(mutate func(map[string]any)) error {
		dec := json.NewDecoder(bytes.NewReader([]byte(kv["details"])))
		dec.UseNumber()
		var d map[string]any
		if err := dec.Decode(&d); err != nil {
			return err
		}
		mutate(d)
		ev := map[string]any{"id": kv["id"], "time": kv["time"], "class": kv["class"], "action": kv["action"], "details": d}
		return audit.VerifyCheckpointSignature(ev, signer.roots)
	}
	if err := verify(func(map[string]any) {}); err != nil {
		t.Fatalf("checkpoint from the SIEM does not verify: %v", err)
	}
	// A changed through_hash no longer verifies.
	if err := verify(func(d map[string]any) { d["through_hash"] = strings.Repeat("f", 64) }); !errors.Is(err, audit.ErrBadSignature) {
		t.Fatalf("tampered checkpoint: %v", err)
	}
}
