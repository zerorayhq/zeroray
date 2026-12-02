package contracts

import (
	"context"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
)

// The providers below hand out data that contains secrets or key material
// and therefore is not part of the Admin API representation the readers
// return. WS1 needs them to assemble the WatchConfig snapshot and deltas
// (section 6.2) and the signed ray configuration; WS3 needs the
// application credentials and ray keys to seal remote credentials
// (IF-3, ADR-0003 decision 9). Implementations decrypt with the envelope
// key (NFR-SEC-04) and never log the values.

// ServerCertificateSource returns the public server certificates with
// their private keys, as distributed to data planes in the configuration
// snapshot (section 5.14). Implemented by WS11 (table certificates).
type ServerCertificateSource interface {
	ServerCertificates(ctx context.Context) ([]*edgev1.ServerCertificate, error)
}

// TrustBundleSource returns the internal CA bundle and the revoked
// component and ray certificate serials. Implemented by WS11 (table
// ca_state).
type TrustBundleSource interface {
	TrustBundle(ctx context.Context) (*edgev1.TrustBundle, error)
}

// GrantKeySource returns the current and previous grant verification keys
// with their validity windows (IF-5). Implemented by WS11, which owns the
// signer key in the PKCS#11 token and its 24-hour rotation (section 5.14,
// ADR-0014 decision 6, issue #51).
type GrantKeySource interface {
	GrantKeys(ctx context.Context) (*edgev1.GrantKeySet, error)
}

// GrantSigner signs access grants with the current signer key (IF-5,
// api/spec/access-grant.md). payload is the JSON payload WS3 builds. The
// signer writes the footer {"kid":"<key ID>"} for the key it signs with, signs
// PAE("v4.public.", payload, footer, "zeroray/access-grant/v1") and returns
// the complete v4.public token together with that key ID. Because the
// signer picks the key and writes the footer in one step, a rotation between
// the two can never produce a token whose footer names another key. During a
// rotation it keeps signing with the old key until 60 s after the new key's
// not_before (api/spec/access-grant.md section 4); after a rotation that ran
// so late that a grant from the old key could outlive the old key's window,
// it signs with the new key at once (ADR-0014 decision 6). SignGrant signs only grant
// PAE input; the other uses of the same key go through ConfigSigner and
// CheckpointSigner, each with its own context string (ADR-0009).
// Implemented by WS11; WS3 issues grants through it (section 5.14, issue
// #51).
type GrantSigner interface {
	SignGrant(ctx context.Context, payload []byte) (token string, keyID string, err error)
}

// ConfigSigner signs payloads for rays with the signer key
// (spiffe://zeroray/signer/grant): RayConfig for WS1's
// ConfigUpdate and RemoteConnectionParameters for WS3's Authorize
// (ADR-0003 decision 5). payloadType is the full Protobuf message name of
// the payload. Implemented by WS11, which holds the key in the PKCS#11 token.
type ConfigSigner interface {
	Sign(ctx context.Context, payloadType string, payload []byte) (*commonv1.SignedMessage, error)
}

// CheckpointSignature is the details.signature member of an IF-8
// system.checkpoint event (api/spec/audit-cef-mapping.md section 2.1). The
// JSON tags are the member names; binary values are base64url without
// padding.
type CheckpointSignature struct {
	Alg                    string   `json:"alg"`
	KeyID                  string   `json:"key_id"`
	Value                  string   `json:"value"`
	SignerCertificateChain []string `json:"signer_certificate_chain"`
}

// CheckpointSigner signs an audit checkpoint with the same signer key as
// ConfigSigner, over "zeroray/audit-checkpoint/v1" || 0x00 || payload,
// where payload is the canonical JSON of the signed members (ADR-0009). The
// caller (WS9) builds the payload; the signer adds the context prefix.
// Implemented by WS11.
type CheckpointSigner interface {
	SignCheckpoint(ctx context.Context, payload []byte) (*CheckpointSignature, error)
}

// ApplicationCredentialSource returns the stored target credentials of a
// remote application in plain text, for sealing into SealedCredentials.
// It returns ErrNotFound when the application stores no credentials.
// Implemented by WS1 (table applications, encrypted column).
type ApplicationCredentialSource interface {
	ApplicationCredentials(ctx context.Context, applicationID string) (*tunnelv1.RemoteCredentials, error)
}

// RayCredentialKey is the HPKE P-256 public key a ray reported
// at enrollment or renewal (IF-4 credential_public_key).
type RayCredentialKey struct {
	RayID string
	// KeyID is base64url without padding of the first 16 bytes of SHA-256
	// over PublicKey.
	KeyID string
	// PublicKey is the 65-byte uncompressed P-256 point.
	PublicKey []byte
}

// RayKeySource returns the credential keys of the active rays
// of a ray group. Implemented by WS11, which records them at
// enrollment and renewal.
type RayKeySource interface {
	RayCredentialKeys(ctx context.Context, rayGroupID string) ([]RayCredentialKey, error)
}
