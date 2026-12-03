package hostkey

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

func sshString(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = binary.BigEndian.AppendUint32(out, uint32(len(p)))
		out = append(out, p...)
	}
	return out
}

func knownHosts(typ string, blob []byte) string {
	return typ + " " + base64.StdEncoding.EncodeToString(blob)
}

func ed25519Key(t *testing.T) string {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return knownHosts("ssh-ed25519", sshString([]byte("ssh-ed25519"), pub))
}

func rsaKey(t *testing.T, bits int) string {
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	e := big.NewInt(int64(k.E)).Bytes()
	n := append([]byte{0}, k.N.Bytes()...)
	return knownHosts("ssh-rsa", sshString([]byte("ssh-rsa"), e, n))
}

func rsaWithExponent(t *testing.T, e []byte) string {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	n := append([]byte{0}, k.N.Bytes()...)
	return knownHosts("ssh-rsa", sshString([]byte("ssh-rsa"), e, n))
}

func ecdsaKey(t *testing.T) string {
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return knownHosts("ecdsa-sha2-nistp256", sshString([]byte("ecdsa-sha2-nistp256"), []byte("nistp256"), k.PublicKey().Bytes()))
}

// TestParse_FR_ACC_03 covers the host key format of ADR-0050 decision 8
// (FR-ACC-03, section 5.6): listed key
// types only, the type inside the blob equal to the prefix, length and RSA
// size limits.
func TestParse_FR_ACC_03(t *testing.T) {
	ed := ed25519Key(t)
	edBlob, _ := base64.StdEncoding.DecodeString(strings.Fields(ed)[1])
	valid := map[string]string{"ed25519": ed, "rsa": rsaKey(t, 2048), "ecdsa": ecdsaKey(t)}
	for name, s := range valid {
		k, err := Parse(s)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if fp := k.Fingerprint(); len(fp) != 7+43 || !strings.HasPrefix(fp, "SHA256:") {
			t.Fatalf("%s: fingerprint %q", name, fp)
		}
	}
	invalid := map[string]string{
		"signature algorithm as type": "rsa-sha2-512 " + strings.Fields(rsaKey(t, 2048))[1],
		"prefix differs from blob":    "ecdsa-sha2-nistp256 " + strings.Fields(ed)[1],
		"short rsa":                   rsaKey(t, 1024),
		"bad base64":                  "ssh-ed25519 !!!",
		"no space":                    "ssh-ed25519",
		"trailing data":               knownHosts("ssh-ed25519", append(append([]byte{}, edBlob...), 0)),
		"too long":                    "ssh-ed25519 " + strings.Repeat("A", MaxLen),
		"comment":                     ed + " root@host",
		"ecdsa point off curve":       knownHosts("ecdsa-sha2-nistp256", sshString([]byte("ecdsa-sha2-nistp256"), []byte("nistp256"), append([]byte{4}, make([]byte, 64)...))),
		"ecdsa point wrong length":    knownHosts("ecdsa-sha2-nistp256", sshString([]byte("ecdsa-sha2-nistp256"), []byte("nistp256"), []byte{4, 1, 2})),
		"rsa even exponent":           rsaWithExponent(t, []byte{0x01, 0x00, 0x00}),
		"rsa exponent 1":              rsaWithExponent(t, []byte{1}),
	}
	for name, s := range invalid {
		if _, err := Parse(s); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: got %v, want ErrInvalid", name, err)
		}
	}
	a, _ := Parse(ed)
	b, _ := Parse(ed25519Key(t))
	if !a.Equal(a) || a.Equal(b) {
		t.Fatal("Equal")
	}
}

// TestSignVerify_FR_ACC_03 covers the report signature of ADR-0050 decision 3
// (FR-ACC-03, section 5.6): a
// report signed with the tunnel certificate key verifies, and changing any
// signed field or the serial breaks it.
func TestSignVerify_FR_ACC_03(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(0x6d019e42), Subject: pkix.Name{CommonName: "c"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	if SerialHex(big.NewInt(0x0abc)) != "0abc" {
		t.Fatal("SerialHex must keep whole bytes")
	}
	r := Report{ApplicationID: "app", GrantJTI: "jti", HostKey: ed25519Key(t), CertificateSerial: "6d019e42",
		ObservedAt: time.Date(2026, 11, 26, 9, 0, 5, 123, time.UTC)}
	sum := sha256.Sum256(SigningInput(r))
	sig, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(r, sig, cert); err != nil {
		t.Fatal(err)
	}
	mutations := []func(*Report){
		func(r *Report) { r.ApplicationID = "other" },
		func(r *Report) { r.GrantJTI = "other" },
		func(r *Report) { r.HostKey += "A" },
		func(r *Report) { r.ObservedAt = r.ObservedAt.Add(time.Nanosecond) },
		func(r *Report) { r.CertificateSerial = "6d019e43" },
	}
	for i, m := range mutations {
		c := r
		m(&c)
		if Verify(c, sig, cert) == nil {
			t.Errorf("mutation %d still verifies", i)
		}
	}
	// A key on another curve is refused even with a valid signature.
	key384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	der384, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key384.PublicKey, key384)
	cert384, _ := x509.ParseCertificate(der384)
	sig384, _ := ecdsa.SignASN1(rand.Reader, key384, sum[:])
	if Verify(r, sig384, cert384) == nil {
		t.Fatal("P-384 certificate accepted")
	}
	// Field boundaries are length-prefixed: moving bytes between fields
	// changes the input.
	a := SigningInput(Report{ApplicationID: "ab", GrantJTI: "c"})
	b := SigningInput(Report{ApplicationID: "a", GrantJTI: "bc"})
	if string(a) == string(b) {
		t.Fatal("ambiguous signing input")
	}
}

// TestSigningInputVectors_FR_ACC_03 pins the signing input of ADR-0050
// decisions 3 and 11 (FR-ACC-03): a report without a configuration
// revision keeps the v1 encoding byte for byte, and a report with one uses
// the v2 context and appends the revision as 8-byte big-endian.
func TestSigningInputVectors_FR_ACC_03(t *testing.T) {
	r := Report{ApplicationID: "a", GrantJTI: "j", HostKey: "k", CertificateSerial: "0a",
		ObservedAt: time.Unix(1764147605, 7).UTC()}
	const v1 = "7a65726f7261792f7373682d686f73742d6b65792d7265706f72742f763100" + // context v1, 0x00
		"0000000161" + "000000016a" + "000000016b" + "000000023061" + // application_id, grant_jti, host_key, certificate_serial
		"000000006926c195" + "00000007" // observed_at seconds, nanoseconds
	if got := hex.EncodeToString(SigningInput(r)); got != v1 {
		t.Fatalf("v1 signing input\n got %s\nwant %s", got, v1)
	}
	r.ConfigRevision = 0x0102030405060708
	v2 := strings.Replace(v1, hex.EncodeToString([]byte("/v1")), hex.EncodeToString([]byte("/v2")), 1) +
		"0102030405060708" // config_revision
	if got := hex.EncodeToString(SigningInput(r)); got != v2 {
		t.Fatalf("v2 signing input\n got %s\nwant %s", got, v2)
	}
}

// TestSignVerifyConfigRevision_FR_ACC_03 covers ADR-0050 decision 11
// (FR-ACC-03): a report bound to a configuration revision verifies only
// with that revision; changing it or dropping it (a relay that strips the
// field) breaks the signature, and a v1 signature does not verify once a
// revision is added.
func TestSignVerifyConfigRevision_FR_ACC_03(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(0x0a1b), Subject: pkix.Name{CommonName: "c"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	sign := func(r Report) []byte {
		sum := sha256.Sum256(SigningInput(r))
		sig, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	r := Report{ApplicationID: "app", GrantJTI: "jti", HostKey: ed25519Key(t), CertificateSerial: "0a1b",
		ObservedAt: time.Date(2026, 12, 3, 9, 0, 5, 0, time.UTC), ConfigRevision: 42}
	sig := sign(r)
	if err := Verify(r, sig, cert); err != nil {
		t.Fatal(err)
	}
	for _, rev := range []uint64{0, 41, 43} {
		c := r
		c.ConfigRevision = rev
		if Verify(c, sig, cert) == nil {
			t.Errorf("signature over revision 42 verifies with revision %d", rev)
		}
	}
	v1 := r
	v1.ConfigRevision = 0
	if Verify(r, sign(v1), cert) == nil {
		t.Error("v1 signature verifies with a revision added")
	}
}
