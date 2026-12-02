package api

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// This file checks the audit checkpoint signature of
// api/spec/audit-cef-mapping.md section 2.1 (IF-8, section 8.4 "audit log
// tampering"): the signed payload, the signature input, the signer
// certificate checks, and the vectors in
// api/spec/testdata/audit-checkpoint/vectors.json. The signature in the
// checkpoint example (schema/examples/audit-event/12-system-checkpoint.json)
// is the vector's valid case.
//
// Regenerate the vectors and the example's signature, then its hash, with:
//
//	go test ./api -run 'TestAuditCheckpointSignatureVectors|TestAuditExamples' -args -update-audit-vectors

const (
	checkpointContext     = "zeroray/audit-checkpoint/v1"
	checkpointVectorsPath = "spec/testdata/audit-checkpoint/vectors.json"
	checkpointExample     = "schema/examples/audit-event/12-system-checkpoint.json"
	checkpointSeedLabel   = "zeroray TEST-ONLY audit-checkpoint key: "
	checkpointSignerURI   = "spiffe://zeroray/signer/grant"
	checkpointMaxChain    = 3
	checkpointMaxCert     = 2048
)

var (
	oidDocumentSigning = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 36}
	checkpointSigB64   = regexp.MustCompile(`^[A-Za-z0-9_-]{86}$`)
	checkpointKIDRe    = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)
	checkpointResults  = map[string]bool{"valid": true, "bad_signer": true, "bad_signature": true}
	checkpointTestTime = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
)

// checkpointSignature is details.signature of a system.checkpoint event.
type checkpointSignature struct {
	Alg                    string   `json:"alg"`
	KeyID                  string   `json:"key_id"`
	Value                  string   `json:"value"`
	SignerCertificateChain []string `json:"signer_certificate_chain"`
}

// checkpointDetails is the details object of a system.checkpoint event.
type checkpointDetails struct {
	ThroughEventID string               `json:"through_event_id"`
	ThroughHash    string               `json:"through_hash"`
	EventCount     int64                `json:"event_count"`
	Signature      *checkpointSignature `json:"signature,omitempty"`
}

// checkpointEvent holds the members of a checkpoint event that the
// signature covers.
type checkpointEvent struct {
	ID      string            `json:"id"`
	Time    string            `json:"time"`
	Details checkpointDetails `json:"details"`
}

// checkpointSignedPayload is the JCS of the signed payload object.
func checkpointSignedPayload(ev checkpointEvent) ([]byte, error) {
	return auditJCS(map[string]any{
		"checkpoint_id":    ev.ID,
		"time":             ev.Time,
		"through_event_id": ev.Details.ThroughEventID,
		"through_hash":     ev.Details.ThroughHash,
		"event_count":      json.Number(big.NewInt(ev.Details.EventCount).String()),
	})
}

// checkpointSignatureInput is context || 0x00 || signed payload.
func checkpointSignatureInput(ev checkpointEvent) ([]byte, error) {
	p, err := checkpointSignedPayload(ev)
	if err != nil {
		return nil, err
	}
	return append(append([]byte(checkpointContext), 0x00), p...), nil
}

func checkpointTestKey(name string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte(checkpointSeedLabel + name))
	return ed25519.NewKeyFromSeed(seed[:])
}

// checkpointTestCA is a deterministic stand-in for the internal component CA.
func checkpointTestCA(t *testing.T, name string, serial int64) (*x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	key := checkpointTestKey(name)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: "ZeroRay TEST-ONLY component CA " + name},
		NotBefore:             checkpointTestTime,
		NotAfter:              checkpointTestTime.AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(nil, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

// checkpointTestSigner issues a signer certificate valid for 48 hours from
// notBefore, like the control plane signing key's certificate.
func checkpointTestSigner(t *testing.T, name, uri string, serial int64, notBefore time.Time, ca *x509.Certificate, caKey ed25519.PrivateKey) (string, ed25519.PrivateKey) {
	t.Helper()
	return checkpointTestSignerKU(t, name, uri, serial, notBefore, ca, caKey, x509.KeyUsageDigitalSignature)
}

func checkpointTestSignerKU(t *testing.T, name, uri string, serial int64, notBefore time.Time, ca *x509.Certificate, caKey ed25519.PrivateKey, ku x509.KeyUsage) (string, ed25519.PrivateKey) {
	t.Helper()
	key := checkpointTestKey(name)
	u, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(serial),
		Subject:            pkix.Name{CommonName: "ZeroRay TEST-ONLY signer " + name},
		NotBefore:          notBefore,
		NotAfter:           notBefore.Add(48 * time.Hour),
		KeyUsage:           ku,
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{oidDocumentSigning},
		URIs:               []*url.URL{u},
	}
	der, err := x509.CreateCertificate(nil, tmpl, ca, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	return grantB64.EncodeToString(der), key
}

func checkpointSign(t *testing.T, ev checkpointEvent, key ed25519.PrivateKey, keyID string, chain []string) checkpointEvent {
	t.Helper()
	ev.Details.Signature = nil
	in, err := checkpointSignatureInput(ev)
	if err != nil {
		t.Fatal(err)
	}
	ev.Details.Signature = &checkpointSignature{
		Alg:                    "Ed25519",
		KeyID:                  keyID,
		Value:                  grantB64.EncodeToString(ed25519.Sign(key, in)),
		SignerCertificateChain: chain,
	}
	return ev
}

var (
	errCheckpointSigner    = errors.New("bad_signer")
	errCheckpointSignature = errors.New("bad_signature")
)

// verifyCheckpoint is the reference verifier of section 2.1. roots holds the
// component CA certificates the verifier trusts.
func verifyCheckpoint(ev checkpointEvent, roots *x509.CertPool) error {
	sig := ev.Details.Signature
	if sig == nil || sig.Alg != "Ed25519" || !checkpointKIDRe.MatchString(sig.KeyID) || !checkpointSigB64.MatchString(sig.Value) ||
		len(sig.SignerCertificateChain) == 0 || len(sig.SignerCertificateChain) > checkpointMaxChain {
		return errCheckpointSigner
	}
	at, err := time.Parse(time.RFC3339Nano, ev.Time)
	if err != nil {
		return errCheckpointSigner
	}
	var certs []*x509.Certificate
	for _, c := range sig.SignerCertificateChain {
		if len(c) > checkpointMaxCert {
			return errCheckpointSigner
		}
		der, err := grantB64.DecodeString(c)
		if err != nil {
			return errCheckpointSigner
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return errCheckpointSigner
		}
		certs = append(certs, cert)
	}
	leaf := certs[0]
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	// Step 1: the chain validates at the checkpoint's time, not now.
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return errCheckpointSigner
	}
	// Step 2: the signer identity and only the documentSigning usage.
	if leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		len(leaf.URIs) != 1 || leaf.URIs[0].String() != checkpointSignerURI || len(leaf.ExtKeyUsage) != 0 ||
		len(leaf.UnknownExtKeyUsage) != 1 || !leaf.UnknownExtKeyUsage[0].Equal(oidDocumentSigning) {
		return errCheckpointSigner
	}
	pub, ok := leaf.PublicKey.(ed25519.PublicKey)
	// Step 3: key_id names the leaf's key.
	if !ok || grantKID(pub) != sig.KeyID {
		return errCheckpointSigner
	}
	// Step 4: the signature.
	raw, _ := grantB64.DecodeString(sig.Value)
	in, err := checkpointSignatureInput(ev)
	if err != nil || !ed25519.Verify(pub, in, raw) {
		return errCheckpointSignature
	}
	return nil
}

type checkpointVectorCase struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Event       checkpointEvent `json:"event"`
	Expected    string          `json:"expected"`
}

type checkpointVectorFile struct {
	Warning           string                 `json:"warning"`
	Specification     string                 `json:"specification"`
	Context           string                 `json:"context"`
	ComponentCAPEM    string                 `json:"component_ca_pem"`
	SignerSeedHex     string                 `json:"signer_seed_hex"`
	SignerKeyID       string                 `json:"signer_key_id"`
	ValidSignedJCS    string                 `json:"valid_signed_payload"`
	ValidInputHex     string                 `json:"valid_signature_input_hex"`
	Cases             []checkpointVectorCase `json:"cases"`
	SignerURI         string                 `json:"signer_uri"`
	DocumentSigningEK string                 `json:"signer_extended_key_usage"`
}

func readCheckpointExample(t *testing.T) checkpointEvent {
	t.Helper()
	data, err := os.ReadFile(checkpointExample)
	if err != nil {
		t.Fatal(err)
	}
	var ev checkpointEvent
	if err := json.Unmarshal(data, &ev); err != nil {
		t.Fatal(err)
	}
	return ev
}

func generateCheckpointVectors(t *testing.T, base checkpointEvent) (checkpointVectorFile, checkpointEvent) {
	t.Helper()
	ca, caKey := checkpointTestCA(t, "component-ca", 1)
	other, otherKey := checkpointTestCA(t, "other-ca", 2)
	signedAt := time.Date(2026, 11, 23, 9, 0, 0, 0, time.UTC)
	chain, key := checkpointTestSigner(t, "signer", checkpointSignerURI, 10, signedAt, ca, caKey)
	kid := grantKID(key.Public().(ed25519.PublicKey))

	base.Details.Signature = nil
	valid := checkpointSign(t, base, key, kid, []string{chain})

	var cases []checkpointVectorCase
	add := func(name, desc string, ev checkpointEvent, expected string) {
		cases = append(cases, checkpointVectorCase{Name: name, Description: desc, Event: ev, Expected: expected})
	}
	add("valid", "The checkpoint example, signed inside the signer certificate's validity.", valid, "valid")

	tampered := valid
	tampered.Details.ThroughHash = "00" + valid.Details.ThroughHash[2:]
	add("tampered_through_hash", "through_hash changed after signing.", tampered, "bad_signature")

	count := valid
	count.Details.EventCount++
	add("tampered_event_count", "event_count changed after signing.", count, "bad_signature")

	late := base
	late.Time = "2026-11-25T09:00:01.000Z"
	add("signer_expired", "Signed one second after the signer certificate's not_after.", checkpointSign(t, late, key, kid, []string{chain}), "bad_signer")

	wrongURI, wrongKey := checkpointTestSigner(t, "ray", "spiffe://zeroray/ray/0193a6f0-0000-7000-8000-00000000f001", 11, signedAt, ca, caKey)
	add("wrong_signer_identity", "Signed by a certificate of the component CA that is not the signer identity.",
		checkpointSign(t, base, wrongKey, grantKID(wrongKey.Public().(ed25519.PublicKey)), []string{wrongURI}), "bad_signer")

	foreign, foreignKey := checkpointTestSigner(t, "foreign-signer", checkpointSignerURI, 12, signedAt, other, otherKey)
	add("untrusted_chain", "Signer certificate issued by a CA the verifier does not trust.",
		checkpointSign(t, base, foreignKey, grantKID(foreignKey.Public().(ed25519.PublicKey)), []string{foreign}), "bad_signer")

	mismatch := checkpointSign(t, base, key, kid, []string{chain})
	mismatch.Details.Signature.KeyID = grantKID(wrongKey.Public().(ed25519.PublicKey))
	add("key_id_mismatch", "key_id does not name the leaf certificate's key.", mismatch, "bad_signer")

	alg := checkpointSign(t, base, key, kid, []string{chain})
	alg.Details.Signature.Alg = "EdDSA"
	add("wrong_alg", "alg is not Ed25519.", alg, "bad_signer")

	long := checkpointSign(t, base, key, kid, []string{chain, chain, chain, chain})
	add("chain_too_long", "Four certificates in the chain; at most three are allowed.", long, "bad_signer")

	noKU, noKUKey := checkpointTestSignerKU(t, "signer-no-ku", checkpointSignerURI, 13, signedAt, ca, caKey, x509.KeyUsageCertSign)
	add("missing_digital_signature", "The signer certificate lacks the digitalSignature key usage.",
		checkpointSign(t, base, noKUKey, grantKID(noKUKey.Public().(ed25519.PublicKey)), []string{noKU}), "bad_signer")

	// The same key signs a SignedMessage input (IF-3) whose payload is the
	// checkpoint's signed payload: the context strings keep it invalid here.
	payload, err := checkpointSignedPayload(base)
	if err != nil {
		t.Fatal(err)
	}
	cross := checkpointSign(t, base, key, kid, []string{chain})
	smInput := append(append(append([]byte("zeroray.signed.v1\x00"), "zeroray.tunnel.v1.RayConfig"...), 0x00), payload...)
	cross.Details.Signature.Value = grantB64.EncodeToString(ed25519.Sign(key, smInput))
	add("cross_protocol", "Signature by the same key over a SignedMessage input with the signed payload as its payload.", cross, "bad_signature")

	jcs, err := checkpointSignedPayload(valid)
	if err != nil {
		t.Fatal(err)
	}
	in, _ := checkpointSignatureInput(valid)
	seed := sha256.Sum256([]byte(checkpointSeedLabel + "signer"))
	return checkpointVectorFile{
		Warning:           "TEST ONLY. The seeds behind these keys are derived from public labels and must never be used outside tests.",
		Specification:     "api/spec/audit-cef-mapping.md section 2.1",
		Context:           checkpointContext,
		ComponentCAPEM:    string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})),
		SignerSeedHex:     hex.EncodeToString(seed[:]),
		SignerKeyID:       kid,
		ValidSignedJCS:    string(jcs),
		ValidInputHex:     hex.EncodeToString(in),
		SignerURI:         checkpointSignerURI,
		DocumentSigningEK: oidDocumentSigning.String(),
		Cases:             cases,
	}, valid
}

// checkpointExampleFile mirrors the example file's member order, so the
// signature can be rewritten without reformatting the rest.
type checkpointExampleFile struct {
	ID        json.RawMessage   `json:"id"`
	Time      json.RawMessage   `json:"time"`
	Class     json.RawMessage   `json:"class"`
	Action    json.RawMessage   `json:"action"`
	Outcome   json.RawMessage   `json:"outcome"`
	Actor     json.RawMessage   `json:"actor"`
	Component json.RawMessage   `json:"component"`
	Details   checkpointDetails `json:"details"`
	PrevHash  json.RawMessage   `json:"prev_hash"`
	Hash      json.RawMessage   `json:"hash"`
}

// writeCheckpointSignature replaces details.signature in the example file.
func writeCheckpointSignature(t *testing.T, sig *checkpointSignature) {
	t.Helper()
	data, err := os.ReadFile(checkpointExample)
	if err != nil {
		t.Fatal(err)
	}
	var f checkpointExampleFile
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	f.Details.Signature = sig
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(f); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(checkpointExample, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestAuditCheckpointSignatureVectors checks the checkpoint signature format
// (FR-AUD-03, section 8.4): the committed vectors and the example's signature
// are what the generator produces, and the reference verifier reaches every
// case's expected result.
func TestAuditCheckpointSignatureVectors(t *testing.T) {
	gen, valid := generateCheckpointVectors(t, readCheckpointExample(t))
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(gen); err != nil {
		t.Fatal(err)
	}
	if *updateAuditVectors {
		if err := os.MkdirAll(filepath.Dir(checkpointVectorsPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(checkpointVectorsPath, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		writeCheckpointSignature(t, valid.Details.Signature)
	}
	stored, err := os.ReadFile(checkpointVectorsPath)
	if err != nil {
		t.Fatalf("%v (run with -args -update-audit-vectors)", err)
	}
	if !bytes.Equal(stored, buf.Bytes()) {
		t.Fatalf("%s is not reproducible from the generator; run with -args -update-audit-vectors", checkpointVectorsPath)
	}
	example := readCheckpointExample(t)
	if !reflect.DeepEqual(example.Details.Signature, valid.Details.Signature) {
		t.Fatalf("%s: details.signature is not the vector's valid signature; run with -args -update-audit-vectors", checkpointExample)
	}

	var f checkpointVectorFile
	if err := json.Unmarshal(stored, &f); err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(f.ComponentCAPEM))
	if block == nil {
		t.Fatal("component_ca_pem is not PEM")
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	seen := map[string]bool{}
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			if !checkpointResults[c.Expected] {
				t.Fatalf("unknown expected result %q", c.Expected)
			}
			seen[c.Expected] = true
			got := "valid"
			if err := verifyCheckpoint(c.Event, roots); err != nil {
				got = err.Error()
			}
			if got != c.Expected {
				t.Errorf("got %s, want %s", got, c.Expected)
			}
		})
	}
	for r := range checkpointResults {
		if !seen[r] {
			t.Errorf("no case expects %s", r)
		}
	}
	if err := verifyCheckpoint(example, roots); err != nil {
		t.Errorf("checkpoint example does not verify: %v", err)
	}
}

// TestAuditCheckpointFitsKeyValueExport checks that the largest schema-valid
// checkpoint details stay within the 8192 code points of the key-value
// export (section 5), so SIEM verifiers always receive the full signature.
func TestAuditCheckpointFitsKeyValueExport(t *testing.T) {
	chain := make([]any, checkpointMaxChain)
	for i := range chain {
		chain[i] = strings.Repeat("A", checkpointMaxCert)
	}
	details := map[string]any{
		"through_event_id": "0193a6f1-1000-7000-8000-00000000000b",
		"through_hash":     strings.Repeat("f", 64),
		"event_count":      json.Number("9223372036854775807"),
		"signature": map[string]any{
			"alg": "Ed25519", "key_id": strings.Repeat("A", 22), "value": strings.Repeat("A", 86),
			"signer_certificate_chain": chain,
		},
	}
	b, err := auditJCS(details)
	if err != nil {
		t.Fatal(err)
	}
	if n := utf8.RuneCount(b); n > kvDetailsMax {
		t.Fatalf("largest checkpoint details are %d code points, more than %d", n, kvDetailsMax)
	}
}
