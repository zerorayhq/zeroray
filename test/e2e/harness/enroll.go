package harness

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"

	enrollapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/enroll"
)

// credentialKeyLabel is the enroll proof label of IF-4 (api/openapi/enroll.yaml).
const credentialKeyLabel = "zeroray/ray-credential-key/v1" //nolint:gosec // domain-separation label, not a credential

// EnrollRequest builds an IF-4 enroll request the way a ray does: a
// fresh ECDSA P-256 key with a PKCS#10 CSR, a second P-256 credential key and
// the proof of possession signed by the CSR key. The suite uses it to probe
// the enrollment endpoint directly (single-use token, section 8.4 "rogue
// ray") and the simulated ray uses it to enroll.
func EnrollRequest(token, hostname string) (enrollapi.EnrollRequest, *ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return enrollapi.EnrollRequest{}, nil, err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: hostname},
	}, key)
	if err != nil {
		return enrollapi.EnrollRequest{}, nil, err
	}
	credKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return enrollapi.EnrollRequest{}, nil, err
	}
	ecdh, err := credKey.PublicKey.ECDH()
	if err != nil {
		return enrollapi.EnrollRequest{}, nil, err
	}
	pub := ecdh.Bytes() // 65-byte uncompressed point
	csrSum := sha256.Sum256(csrDER)
	msg := make([]byte, 0, len(credentialKeyLabel)+1+len(pub)+len(csrSum))
	msg = append(msg, credentialKeyLabel...)
	msg = append(msg, 0)
	msg = append(msg, pub...)
	msg = append(msg, csrSum[:]...)
	digest := sha256.Sum256(msg)
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		return enrollapi.EnrollRequest{}, nil, err
	}
	b64 := base64.RawURLEncoding
	return enrollapi.EnrollRequest{
		Token:               token,
		CsrPem:              string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})),
		Hostname:            hostname,
		Version:             "0.0.0-e2e",
		CredentialPublicKey: b64.EncodeToString(pub),
		CredentialKeyProof:  b64.EncodeToString(sig),
	}, key, nil
}

// SPIFFERayID is the URI SAN the control plane puts into a ray
// certificate (IF-4).
func SPIFFERayID(id fmt.Stringer) string { return "spiffe://zeroray/ray/" + id.String() }

func ptr[T any](v T) *T { return &v }
