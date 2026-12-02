package api

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/dynamicpb"
)

// This file holds the test vector for stored remote credentials sealed to
// rays (IF-3 SealedCredentials, api/spec/remote-channel.md section 6.1,
// ADR-0003 decision 9, FR-ACC-06, NFR-SEC-03). HPKE encapsulation is
// randomized, so the committed file is not reproducible byte for byte; the
// test instead opens the committed ciphertexts with Go crypto/hpke, checks
// every binding, and runs a fresh seal and open round trip.
//
// Write a new vector file (fresh randomness) with:
//
//	go test ./api -run TestRemoteCredentialsVectors -args -update-remote-credentials-vectors

var updateRemoteCredentialsVectors = flag.Bool("update-remote-credentials-vectors", false, "rewrite api/spec/testdata/remote-credentials/vectors.json")

const (
	rcVectorsPath    = "spec/testdata/remote-credentials/vectors.json"
	rcContentAADTag  = "zeroray/remote-credentials/v1"
	rcHPKEInfo       = "zeroray/remote-credentials-key/v1"
	rcTestSeedLabel  = "zeroray TEST-ONLY ray credential key: "
	rcContentKeySize = 32
	rcVectorJTI      = "0193a6f0-0000-7000-8000-000000000001"
	rcVectorApp      = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a73"
)

var rcVectorRays = []string{
	"0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a75",
	"0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a91",
}

type rcVectorRecipientKey struct {
	RayID         string `json:"ray_id"`
	IKMHex        string `json:"ikm_hex"`
	PrivateKeyHex string `json:"private_key_hex"`
	PublicKeyHex  string `json:"public_key_hex"`
	KeyID         string `json:"key_id"`
}

type rcVectorFile struct {
	Warning           string                 `json:"warning"`
	Specification     string                 `json:"specification"`
	Suite             map[string]any         `json:"suite"`
	GrantJTI          string                 `json:"grant_jti"`
	ApplicationID     string                 `json:"application_id"`
	RemoteCredentials json.RawMessage        `json:"remote_credentials"`
	PlaintextHex      string                 `json:"plaintext_hex"`
	ContentKeyHex     string                 `json:"content_key_hex"`
	ContentAADHex     string                 `json:"content_aad_hex"`
	RecipientKeys     []rcVectorRecipientKey `json:"recipient_keys"`
	RecipientAADHex   map[string]string      `json:"recipient_aad_hex"`
	SealedCredentials json.RawMessage        `json:"sealed_credentials"`
	NonRecipientRay   string                 `json:"non_recipient_ray_id"`
}

// rcSuite returns the fixed HPKE suite: DHKEM(P-256, HKDF-SHA256),
// HKDF-SHA256, AES-256-GCM.
func rcSuite() (hpke.KEM, hpke.KDF, hpke.AEAD) {
	return hpke.DHKEM(ecdh.P256()), hpke.HKDFSHA256(), hpke.AES256GCM()
}

func rcContentAAD(jti, app string) []byte {
	return []byte(rcContentAADTag + "\x00" + jti + "\x00" + app)
}

func rcRecipientAAD(jti, app, ray string) []byte {
	return []byte(jti + "\x00" + app + "\x00" + ray)
}

// rcKeyID is base64url without padding of the first 16 bytes of SHA-256 over
// the 65-byte uncompressed public key.
func rcKeyID(pub []byte) string {
	sum := sha256.Sum256(pub)
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

func rcTestKey(t *testing.T, ray string) (hpke.PrivateKey, rcVectorRecipientKey) {
	t.Helper()
	kem, _, _ := rcSuite()
	ikm := sha256.Sum256([]byte(rcTestSeedLabel + ray))
	priv, err := kem.DeriveKeyPair(ikm[:])
	if err != nil {
		t.Fatal(err)
	}
	privBytes, err := priv.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey().Bytes()
	return priv, rcVectorRecipientKey{
		RayID:         ray,
		IKMHex:        hex.EncodeToString(ikm[:]),
		PrivateKeyHex: hex.EncodeToString(privBytes),
		PublicKeyHex:  hex.EncodeToString(pub),
		KeyID:         rcKeyID(pub),
	}
}

func rcGCM(key []byte) cipher.AEAD {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return gcm
}

type rcRecipient struct {
	RayID            string
	RecipientKeyID   string
	EncapsulatedKey  []byte
	SealedContentKey []byte
}

// rcSeal is the control plane side: one content key, one HPKE copy per
// ray.
func rcSeal(contentKey, plaintext []byte, jti, app string, recipients map[string]hpke.PublicKey, order []string) ([]byte, []rcRecipient, error) {
	_, kdf, aead := rcSuite()
	ct := rcGCM(contentKey).Seal(nil, make([]byte, 12), plaintext, rcContentAAD(jti, app))
	var out []rcRecipient
	for _, id := range order {
		pk := recipients[id]
		enc, s, err := hpke.NewSender(pk, kdf, aead, []byte(rcHPKEInfo))
		if err != nil {
			return nil, nil, err
		}
		sealed, err := s.Seal(rcRecipientAAD(jti, app, id), contentKey)
		if err != nil {
			return nil, nil, err
		}
		out = append(out, rcRecipient{RayID: id, RecipientKeyID: rcKeyID(pk.Bytes()), EncapsulatedKey: enc, SealedContentKey: sealed})
	}
	return ct, out, nil
}

// rcOpen is the ray side: find the own entry, open the content key,
// open the ciphertext.
func rcOpen(priv hpke.PrivateKey, ray, jti, app string, ciphertext []byte, recipients []rcRecipient) ([]byte, bool) {
	_, kdf, aead := rcSuite()
	kid := rcKeyID(priv.PublicKey().Bytes())
	for _, r := range recipients {
		if r.RayID != ray || r.RecipientKeyID != kid {
			continue
		}
		rc, err := hpke.NewRecipient(r.EncapsulatedKey, priv, kdf, aead, []byte(rcHPKEInfo))
		if err != nil {
			return nil, false
		}
		key, err := rc.Open(rcRecipientAAD(jti, app, ray), r.SealedContentKey)
		if err != nil || len(key) != rcContentKeySize {
			return nil, false
		}
		pt, err := rcGCM(key).Open(nil, make([]byte, 12), ciphertext, rcContentAAD(jti, app))
		if err != nil {
			return nil, false
		}
		return pt, true
	}
	return nil, false
}

func rcMessage(t *testing.T, files *protoregistry.Files, name protoreflect.FullName) *dynamicpb.Message {
	t.Helper()
	d, err := files.FindDescriptorByName(name)
	if err != nil {
		t.Fatal(err)
	}
	return dynamicpb.NewMessage(d.(protoreflect.MessageDescriptor))
}

func generateRemoteCredentialsVectors(t *testing.T, files *protoregistry.Files) []byte {
	t.Helper()
	creds := rcMessage(t, files, "zeroray.tunnel.v1.RemoteCredentials")
	credsJSON := []byte(`{"username":"svc-jump","password":"EXAMPLE-ONLY-NOT-A-PASSWORD","domain":"EXAMPLE"}`)
	if err := protojson.Unmarshal(credsJSON, creds); err != nil {
		t.Fatal(err)
	}
	plaintext, err := proto.MarshalOptions{Deterministic: true}.Marshal(creds)
	if err != nil {
		t.Fatal(err)
	}
	ck := sha256.Sum256([]byte("zeroray TEST-ONLY content key"))
	pubs := map[string]hpke.PublicKey{}
	var keys []rcVectorRecipientKey
	recipientAAD := map[string]string{}
	for _, id := range rcVectorRays {
		priv, k := rcTestKey(t, id)
		pubs[id] = priv.PublicKey()
		keys = append(keys, k)
		recipientAAD[id] = hex.EncodeToString(rcRecipientAAD(rcVectorJTI, rcVectorApp, id))
	}
	ct, recips, err := rcSeal(ck[:], plaintext, rcVectorJTI, rcVectorApp, pubs, rcVectorRays)
	if err != nil {
		t.Fatal(err)
	}
	sealed := rcMessage(t, files, "zeroray.tunnel.v1.SealedCredentials")
	type jsonRecipient struct {
		RayID            string `json:"rayId"`
		RecipientKeyID   string `json:"recipientKeyId"`
		EncapsulatedKey  []byte `json:"encapsulatedKey"`
		SealedContentKey []byte `json:"sealedContentKey"`
	}
	jr := make([]jsonRecipient, len(recips))
	for i, r := range recips {
		jr[i] = jsonRecipient(r)
	}
	sj, err := json.Marshal(struct {
		Ciphertext []byte          `json:"ciphertext"`
		Recipients []jsonRecipient `json:"recipients"`
	}{ct, jr})
	if err != nil {
		t.Fatal(err)
	}
	if err := protojson.Unmarshal(sj, sealed); err != nil {
		t.Fatalf("sealed credentials do not fit the contract: %v", err)
	}
	f := rcVectorFile{
		Warning:       "TEST ONLY. The keys below are derived from public labels and must never be used outside tests; the credentials are placeholders.",
		Specification: "api/spec/remote-channel.md section 6.1",
		Suite: map[string]any{
			"mode": "base", "kem": "DHKEM(P-256, HKDF-SHA256)", "kem_id": 16,
			"kdf": "HKDF-SHA256", "kdf_id": 1, "aead": "AES-256-GCM", "aead_id": 2,
			"info": rcHPKEInfo, "content_aead": "AES-256-GCM, 12 zero-byte nonce",
		},
		GrantJTI:          rcVectorJTI,
		ApplicationID:     rcVectorApp,
		RemoteCredentials: credsJSON,
		PlaintextHex:      hex.EncodeToString(plaintext),
		ContentKeyHex:     hex.EncodeToString(ck[:]),
		ContentAADHex:     hex.EncodeToString(rcContentAAD(rcVectorJTI, rcVectorApp)),
		RecipientKeys:     keys,
		RecipientAADHex:   recipientAAD,
		SealedCredentials: sj,
		NonRecipientRay:   "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a99",
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(f); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func rcHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestRemoteCredentialsVectors covers FR-ACC-06 and NFR-SEC-03: stored
// credentials sealed to two rays open only for those rays, only
// for the grant and application they are bound to, and decode to the
// RemoteCredentials message of the contract.
func TestRemoteCredentialsVectors(t *testing.T) {
	files := loadProtoFiles(t)
	if *updateRemoteCredentialsVectors {
		gen := generateRemoteCredentialsVectors(t, files)
		if err := os.MkdirAll(filepath.Dir(rcVectorsPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(rcVectorsPath, gen, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(rcVectorsPath)
	if err != nil {
		t.Fatalf("%v (run with -args -update-remote-credentials-vectors)", err)
	}
	var f rcVectorFile
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	if f.GrantJTI != rcVectorJTI || f.ApplicationID != rcVectorApp {
		t.Fatalf("vector binds %s/%s", f.GrantJTI, f.ApplicationID)
	}
	if !bytes.Equal(rcHex(t, f.ContentAADHex), rcContentAAD(f.GrantJTI, f.ApplicationID)) {
		t.Fatal("content_aad_hex does not match the specified layout")
	}

	sealed := rcMessage(t, files, "zeroray.tunnel.v1.SealedCredentials")
	if err := protojson.Unmarshal(f.SealedCredentials, sealed); err != nil {
		t.Fatalf("sealed_credentials: %v", err)
	}
	var sj struct {
		Ciphertext []byte `json:"ciphertext"`
		Recipients []struct {
			RayID            string `json:"rayId"`
			RecipientKeyID   string `json:"recipientKeyId"`
			EncapsulatedKey  []byte `json:"encapsulatedKey"`
			SealedContentKey []byte `json:"sealedContentKey"`
		} `json:"recipients"`
	}
	if err := json.Unmarshal(f.SealedCredentials, &sj); err != nil {
		t.Fatal(err)
	}
	recips := make([]rcRecipient, len(sj.Recipients))
	for i, r := range sj.Recipients {
		recips[i] = rcRecipient(r)
		if len(r.EncapsulatedKey) != 65 || len(r.SealedContentKey) != rcContentKeySize+16 {
			t.Fatalf("recipient %s: enc %d bytes, sealed key %d bytes", r.RayID, len(r.EncapsulatedKey), len(r.SealedContentKey))
		}
	}

	wantPlain := rcHex(t, f.PlaintextHex)
	creds := rcMessage(t, files, "zeroray.tunnel.v1.RemoteCredentials")
	if err := proto.Unmarshal(wantPlain, creds); err != nil {
		t.Fatal(err)
	}
	fromJSON := rcMessage(t, files, "zeroray.tunnel.v1.RemoteCredentials")
	if err := protojson.Unmarshal(f.RemoteCredentials, fromJSON); err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(creds, fromJSON) {
		t.Fatal("plaintext_hex does not encode remote_credentials")
	}

	privs := map[string]hpke.PrivateKey{}
	for _, k := range f.RecipientKeys {
		priv, want := rcTestKey(t, k.RayID)
		if want != k {
			t.Fatalf("recipient key %s does not derive from its label", k.RayID)
		}
		privs[k.RayID] = priv
		if got := hex.EncodeToString(rcRecipientAAD(f.GrantJTI, f.ApplicationID, k.RayID)); got != f.RecipientAADHex[k.RayID] {
			t.Fatalf("recipient AAD for %s", k.RayID)
		}
	}
	if len(privs) != 2 || len(recips) != 2 {
		t.Fatalf("want two recipients, have %d keys and %d entries", len(privs), len(recips))
	}

	t.Run("each recipient opens", func(t *testing.T) {
		for id, priv := range privs {
			pt, ok := rcOpen(priv, id, f.GrantJTI, f.ApplicationID, sj.Ciphertext, recips)
			if !ok || !bytes.Equal(pt, wantPlain) {
				t.Fatalf("ray %s cannot open its copy", id)
			}
		}
	})

	t.Run("content key matches", func(t *testing.T) {
		pt, err := rcGCM(rcHex(t, f.ContentKeyHex)).Open(nil, make([]byte, 12), sj.Ciphertext, rcContentAAD(f.GrantJTI, f.ApplicationID))
		if err != nil || !bytes.Equal(pt, wantPlain) {
			t.Fatal("ciphertext does not open with content_key_hex")
		}
	})

	a, b := rcVectorRays[0], rcVectorRays[1]
	rejects := map[string]func() bool{
		"other grant": func() bool {
			_, ok := rcOpen(privs[a], a, "0193a6f0-0000-7000-8000-000000000002", f.ApplicationID, sj.Ciphertext, recips)
			return ok
		},
		"other application": func() bool {
			_, ok := rcOpen(privs[a], a, f.GrantJTI, "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a72", sj.Ciphertext, recips)
			return ok
		},
		"relabeled copy": func() bool {
			// Ray b's key opening the entry sealed to a, relabeled as b.
			swapped := []rcRecipient{recips[0]}
			swapped[0].RayID = b
			swapped[0].RecipientKeyID = rcKeyID(privs[b].PublicKey().Bytes())
			_, ok := rcOpen(privs[b], b, f.GrantJTI, f.ApplicationID, sj.Ciphertext, swapped)
			return ok
		},
		"non-recipient ray": func() bool {
			priv, _ := rcTestKey(t, f.NonRecipientRay)
			_, ok := rcOpen(priv, f.NonRecipientRay, f.GrantJTI, f.ApplicationID, sj.Ciphertext, recips)
			return ok
		},
		"tampered ciphertext": func() bool {
			ct := bytes.Clone(sj.Ciphertext)
			ct[0] ^= 1
			_, ok := rcOpen(privs[a], a, f.GrantJTI, f.ApplicationID, ct, recips)
			return ok
		},
	}
	for name, try := range rejects {
		t.Run("rejects "+name, func(t *testing.T) {
			if try() {
				t.Fatal("opened")
			}
		})
	}

	t.Run("fresh round trip", func(t *testing.T) {
		kem, _, _ := rcSuite()
		priv, err := kem.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		ck := make([]byte, rcContentKeySize)
		ck[0] = 1
		ct, rs, err := rcSeal(ck, wantPlain, f.GrantJTI, f.ApplicationID, map[string]hpke.PublicKey{a: priv.PublicKey()}, []string{a})
		if err != nil {
			t.Fatal(err)
		}
		if pt, ok := rcOpen(priv, a, f.GrantJTI, f.ApplicationID, ct, rs); !ok || !bytes.Equal(pt, wantPlain) {
			t.Fatal("round trip failed")
		}
	})
}
