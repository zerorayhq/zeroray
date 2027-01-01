package agent

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
)

// IF-4 ray enrollment and renewal through the data plane
// (api/openapi/enroll.yaml, flow C in section 4.5, FR-CON-02, ADR-0003
// decision 9).

const (
	enrollPath = "/enroll/v1/enroll"
	renewPath  = "/enroll/v1/renew"

	proofLabelEnroll = "zeroray/ray-credential-key/v1"
	proofLabelRenew  = "zeroray/ray-credential-key-renew/v1"
)

// EnrollError is a refused IF-4 call. Permanent errors (401 on enroll, 401
// and 403 on renew) must not be retried with the same input.
type EnrollError struct {
	Status int
	Code   string
	Title  string
}

func (e *EnrollError) Error() string {
	return fmt.Sprintf("enrollment API: HTTP %d %s %s", e.Status, e.Code, e.Title)
}

// Permanent reports whether retrying cannot succeed.
func (e *EnrollError) Permanent() bool {
	return e.Status == http.StatusUnauthorized || e.Status == http.StatusForbidden ||
		e.Status == http.StatusBadRequest || e.Status == http.StatusUnprocessableEntity
}

// Enroller talks to the IF-4 endpoints on the tunnel host.
type Enroller struct {
	// BaseURL is the data plane URL, for example https://tunnel.example.com.
	BaseURL string
	// RootCAs verifies the tunnel host's public certificate; nil uses the
	// system roots.
	RootCAs *x509.CertPool
	// Version is the ray software version.
	Version string
	// Hostname is reported at enrollment.
	Hostname string
	// Timeout bounds one call; 0 means 30 seconds.
	Timeout time.Duration
	// CAFingerprints pins the component CA roots for enrollment
	// (ZERORAY_ENROLLMENT_CA_FINGERPRINTS, IF-1
	// EnrollmentToken.ca_fingerprints, parsed with
	// raytrust.ParseFingerprints). Of the returned CA bundle only the pinned
	// roots become trust anchors, and a response without one is refused for
	// good. Empty trusts the bundle on first use (ADR-0094 decision 1).
	CAFingerprints []string
}

type enrollRequest struct {
	Token               string `json:"token"`
	CSRPEM              string `json:"csr_pem"`
	Hostname            string `json:"hostname"`
	Version             string `json:"version"`
	CredentialPublicKey string `json:"credential_public_key"`
	CredentialKeyProof  string `json:"credential_key_proof"`
}

type renewRequest struct {
	CSRPEM              string `json:"csr_pem"`
	Version             string `json:"version,omitempty"`
	CredentialPublicKey string `json:"credential_public_key"`
	CredentialKeyProof  string `json:"credential_key_proof"`
}

type certificateResponse struct {
	RayID           string    `json:"ray_id"`
	RayGroupID      string    `json:"ray_group_id"`
	CertificatePEM  string    `json:"certificate_pem"`
	CABundlePEM     string    `json:"ca_bundle_pem"`
	TunnelEndpoints []string  `json:"tunnel_endpoints"`
	NotAfter        time.Time `json:"not_after"`
	RenewAfter      time.Time `json:"renew_after"`
	// RootRotations is IF-4 EnrollResponse.root_rotations: base64url
	// without padding of serialized SignedMessage (ADR-0094).
	RootRotations []string `json:"root_rotations"`
}

// maxRootRotations bounds the IF-4 root_rotations entries the ray looks at;
// the schema allows 8, more are ignored.
const maxRootRotations = 8

// decodeRootRotations decodes IF-4 root_rotations. An entry that does not
// decode is left out: raytrust.VerifyEnrollment skips entries that fail
// anyway, and none of them can add an anchor unless it verifies.
func decodeRootRotations(entries []string) []*commonv1.SignedMessage {
	out := make([]*commonv1.SignedMessage, 0, min(len(entries), maxRootRotations))
	for _, e := range entries[:min(len(entries), maxRootRotations)] {
		raw, err := b64.DecodeString(e)
		if err != nil {
			continue
		}
		m := &commonv1.SignedMessage{}
		if proto.Unmarshal(raw, m) != nil {
			continue
		}
		out = append(out, m)
	}
	return out
}

type problem struct {
	Title string `json:"title"`
	Code  string `json:"code"`
}

var b64 = base64.RawURLEncoding

// Enroll enrolls with a one-time token and stores the result in st.
func (e *Enroller) Enroll(ctx context.Context, token string, st *State, now time.Time) error {
	key, csrDER, cred, err := newKeys()
	if err != nil {
		return err
	}
	credPub := cred.PublicKey().Bytes()
	proof, err := signProof(key, proofLabelEnroll, credPub, csrDER, nil)
	if err != nil {
		return err
	}
	body := enrollRequest{
		Token:               token,
		CSRPEM:              string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})),
		Hostname:            e.Hostname,
		Version:             e.Version,
		CredentialPublicKey: b64.EncodeToString(credPub),
		CredentialKeyProof:  b64.EncodeToString(proof),
	}
	var resp certificateResponse
	if err := e.do(ctx, enrollPath, nil, body, http.StatusCreated, &resp); err != nil {
		return err
	}
	if resp.RayID == "" || resp.RayGroupID == "" || len(resp.TunnelEndpoints) == 0 {
		return errors.New("agent: enrollment response lacks ray ID, group or tunnel endpoints")
	}
	if err := checkIssuedIdentity(resp.CertificatePEM, resp.RayID); err != nil {
		return err
	}
	id := &Identity{RayID: resp.RayID, RayGroupID: resp.RayGroupID, TunnelEndpoints: resp.TunnelEndpoints}
	return st.Store(id, &Issued{
		Key: key, CredentialKey: cred, CertPEM: []byte(resp.CertificatePEM), CAPEM: []byte(resp.CABundlePEM),
		NotAfter: resp.NotAfter, RenewAfter: resp.RenewAfter,
		Pins: e.CAFingerprints, RootRotations: decodeRootRotations(resp.RootRotations),
	}, now)
}

// Renew renews the certificate with mutual TLS and the renewal proof, and
// stores the new certificate and credential key. The previous certificate
// keeps serving established tunnels until they reconnect.
func (e *Enroller) Renew(ctx context.Context, st *State, now time.Time) error {
	cur := st.Certificate()
	id := st.Identity()
	if cur == nil || id == nil {
		return ErrNotEnrolled
	}
	leaf := cur.Leaf
	if leaf == nil {
		var err error
		if leaf, err = x509.ParseCertificate(cur.Certificate[0]); err != nil {
			return err
		}
	}
	curKey, ok := cur.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		return errors.New("agent: current certificate key is not ECDSA")
	}
	key, csrDER, cred, err := newKeys()
	if err != nil {
		return err
	}
	credPub := cred.PublicKey().Bytes()
	proof, err := signProof(curKey, proofLabelRenew, credPub, csrDER, leaf.SerialNumber.Bytes())
	if err != nil {
		return err
	}
	body := renewRequest{
		CSRPEM:              string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})),
		Version:             e.Version,
		CredentialPublicKey: b64.EncodeToString(credPub),
		CredentialKeyProof:  b64.EncodeToString(proof),
	}
	var resp certificateResponse
	if err := e.do(ctx, renewPath, cur, body, http.StatusOK, &resp); err != nil {
		return err
	}
	if err := checkIssuedIdentity(resp.CertificatePEM, id.RayID); err != nil {
		return err
	}
	return st.Store(nil, &Issued{
		Key: key, CredentialKey: cred, CertPEM: []byte(resp.CertificatePEM), CAPEM: []byte(resp.CABundlePEM),
		NotAfter: resp.NotAfter, RenewAfter: resp.RenewAfter,
	}, now)
}

func (e *Enroller) do(ctx context.Context, path string, clientCert *tls.Certificate, body any, wantStatus int, out any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	timeout := e.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(e.BaseURL, "/")+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, application/problem+json")
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: e.RootCAs}
	if clientCert != nil {
		c := clientCert
		tlsCfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return c, nil }
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg, Proxy: nil, ForceAttemptHTTP2: false}}
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("agent: enrollment API: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != wantStatus {
		var p problem
		_ = json.Unmarshal(data, &p)
		return &EnrollError{Status: resp.StatusCode, Code: p.Code, Title: p.Title}
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("agent: enrollment API response: %w", err)
	}
	return nil
}

// newKeys generates the TLS key with its CSR and the credential key.
func newKeys() (*ecdsa.PrivateKey, []byte, *ecdh.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	// Subject and SANs are ignored by the CA, which sets the identity.
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "zeroray-ray"},
	}, key)
	if err != nil {
		return nil, nil, nil, err
	}
	cred, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	return key, csr, cred, nil
}

// proofInput is label || 0x00 || credential public key || SHA-256(CSR DER)
// [|| serial] (IF-4 CredentialKeyProof).
func proofInput(label string, credPub, csrDER, serial []byte) []byte {
	sum := sha256.Sum256(csrDER)
	out := append([]byte(label), 0)
	out = append(out, credPub...)
	out = append(out, sum[:]...)
	return append(out, serial...)
}

func signProof(key *ecdsa.PrivateKey, label string, credPub, csrDER, serial []byte) ([]byte, error) {
	digest := sha256.Sum256(proofInput(label, credPub, csrDER, serial))
	return ecdsa.SignASN1(rand.Reader, key, digest[:])
}

// VerifyCredentialKeyProof checks an IF-4 credential key proof; the issuing
// side (WS11) does this in production, tests and test doubles use it here.
func VerifyCredentialKeyProof(pub *ecdsa.PublicKey, renew bool, credPub, csrDER, serial, proof []byte) bool {
	label := proofLabelEnroll
	if renew {
		label = proofLabelRenew
	}
	digest := sha256.Sum256(proofInput(label, credPub, csrDER, serial))
	return ecdsa.VerifyASN1(pub, digest[:], proof)
}

// checkIssuedIdentity makes sure the issued leaf names this ray, so a
// relaying data plane cannot hand over a certificate for another identity.
func checkIssuedIdentity(certPEM, rayID string) error {
	blk, _ := pem.Decode([]byte(certPEM))
	if blk == nil {
		return errors.New("agent: issued certificate is not PEM")
	}
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return err
	}
	id, err := mtls.IDFromCert(leaf)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUntrustedCertificate, err)
	}
	if id != (mtls.ID{Role: mtls.RoleRay, Name: rayID}) {
		return fmt.Errorf("%w: identity %s does not match ray %s", ErrUntrustedCertificate, id, rayID)
	}
	return nil
}
