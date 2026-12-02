package agent

import (
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"fmt"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
)

// signedContext is the domain separator of SignedMessage signatures
// (ADR-0003 decision 5).
const signedContext = "zeroray.signed.v1"

// VerifySigned checks a control-plane-signed envelope (common.v1
// SignedMessage) in the order the contract gives: the signer chain against
// the internal CA bundle from enrollment with the signer identity and the
// document signing usage only, key_id matching the leaf key, the expected
// payload type, and the Ed25519 signature. It returns the payload. A data
// plane relays these envelopes but cannot forge them (NFR-SEC-03).
func VerifySigned(m *commonv1.SignedMessage, payloadType string, roots *x509.CertPool) ([]byte, error) {
	if m == nil {
		return nil, errors.New("agent: signed message missing")
	}
	if roots == nil {
		return nil, errors.New("agent: no internal CA bundle to verify signed messages")
	}
	chain := make([]*x509.Certificate, 0, len(m.GetSignerCertificateChain()))
	for _, der := range m.GetSignerCertificateChain() {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("agent: signer certificate: %w", err)
		}
		chain = append(chain, c)
	}
	pub, err := mtls.VerifySigner(chain, roots)
	if err != nil {
		return nil, err
	}
	if GrantKeyID(pub) != m.GetKeyId() {
		return nil, errors.New("agent: signed message key_id does not match the signer certificate")
	}
	if m.GetPayloadType() != payloadType {
		return nil, fmt.Errorf("agent: signed message payload type %q, want %q", m.GetPayloadType(), payloadType)
	}
	if len(m.GetSignature()) != ed25519.SignatureSize || !ed25519.Verify(pub, signedInput(m.GetPayloadType(), m.GetPayload()), m.GetSignature()) {
		return nil, errors.New("agent: signed message signature invalid")
	}
	return m.GetPayload(), nil
}

func signedInput(payloadType string, payload []byte) []byte {
	out := make([]byte, 0, len(signedContext)+len(payloadType)+len(payload)+2)
	out = append(out, signedContext...)
	out = append(out, 0)
	out = append(out, payloadType...)
	out = append(out, 0)
	return append(out, payload...)
}

// SignMessage builds a SignedMessage with priv and the signer chain. It is
// the counterpart of VerifySigned for tests and test doubles; production
// envelopes are signed by the control plane (WS11 ConfigSigner).
func SignMessage(priv ed25519.PrivateKey, chain [][]byte, payloadType string, payload []byte) *commonv1.SignedMessage {
	return &commonv1.SignedMessage{
		PayloadType:            payloadType,
		Payload:                payload,
		KeyId:                  GrantKeyID(priv.Public().(ed25519.PublicKey)),
		Signature:              ed25519.Sign(priv, signedInput(payloadType, payload)),
		SignerCertificateChain: chain,
	}
}
