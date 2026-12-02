package agent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
)

// IF-5 access grant verification (api/spec/access-grant.md section 3). The
// ray is the last enforcement point before a target (NFR-SEC-03,
// FR-CON-04): it trusts nothing the data plane says about a stream except
// what a control-plane-signed grant proves.

const (
	grantHeader       = "v4.public."
	grantImplicit     = "zeroray/access-grant/v1"
	grantMaxTokenLen  = 4096
	grantMaxFooterLen = 256
	// GrantSkew is the allowed clock difference in both directions.
	GrantSkew = 30 * time.Second
	// GrantMaxLifetime is the longest lifetime an issuer may give a grant.
	GrantMaxLifetime = 300 * time.Second
	// GrantMaxDegradedGrace is the largest dgr claim (ADR-0042).
	GrantMaxDegradedGrace = 300
)

var (
	grantB64         = base64.RawURLEncoding.Strict()
	grantUUIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	grantCtxPattern  = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	// grantDgrPattern is a JSON integer literal without sign, fraction or
	// exponent (IF-5 section 2.3).
	grantDgrPattern = regexp.MustCompile(`^(0|[1-9][0-9]{0,2})$`)
)

// GrantClaims are the verified claims of an access grant.
type GrantClaims struct {
	JTI          string
	SessionID    string
	UserID       string
	AppID        string
	GroupID      string
	IssuedAt     time.Time
	ExpiresAt    time.Time
	Clipboard    bool
	FileTransfer bool
	// DegradedGrace is the dgr claim (0 when absent).
	DegradedGrace time.Duration
	// InGrace is set when the grant was accepted in its degraded grace
	// period (exp + 30 s < now <= exp + dgr + 30 s).
	InGrace bool
}

type rawGrantClaims struct {
	JTI   string          `json:"jti"`
	SID   string          `json:"sid"`
	Sub   string          `json:"sub"`
	App   string          `json:"app"`
	CG    string          `json:"cg"`
	IAT   string          `json:"iat"`
	EXP   string          `json:"exp"`
	Ctx   string          `json:"ctx"`
	DGR   json.RawMessage `json:"dgr"`
	Flags *struct {
		Clipboard    *bool `json:"clipboard"`
		FileTransfer *bool `json:"file_transfer"`
	} `json:"flags"`
}

// GrantPolicy is the verifier state the grant is checked against: the
// verification keys and the allow-list from the signed ray
// configuration, and the revocation list from Revoke messages.
type GrantPolicy struct {
	// Keys are the current and previous grant verification keys.
	Keys []*commonv1.GrantKey
	// GroupID is the ray's own group.
	GroupID string
	// Allowed reports whether an application is in the allow-list.
	Allowed func(applicationID string) bool
	// Revoked reports whether the revocation list covers the grant; nil
	// means an empty list.
	Revoked func(*GrantClaims) bool
	// Grace allows the degraded grace period of the grant's dgr claim
	// (IF-5 section 2.3, ADR-0042).
	Grace bool
	// ConfigBound applies the ray rule to Grace: a grant may use its
	// grace period only when ConfigIssuedAt, the newest issued_at of the
	// control-plane-signed configurations the ray accepted, is set and
	// not after the grant's exp (no sign of the control plane since the
	// grant expired). The ray always sets it.
	ConfigBound    bool
	ConfigIssuedAt time.Time
}

// GrantKeyID derives the key ID of an Ed25519 public key (IF-5 section 1.1).
func GrantKeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

// VerifyGrant applies the nine checks of api/spec/access-grant.md section 3
// in order and returns the claims, or the rejection code of the first check
// that fails. The token itself is never logged or returned in an error.
func VerifyGrant(token string, now time.Time, p GrantPolicy) (*GrantClaims, tunnelv1.StreamRejectCode) {
	// Steps 1 and 2: shape and footer.
	if len(token) > grantMaxTokenLen || !strings.HasPrefix(token, grantHeader) {
		return nil, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_MALFORMED
	}
	parts := strings.Split(strings.TrimPrefix(token, grantHeader), ".")
	if len(parts) != 2 {
		return nil, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_MALFORMED
	}
	body, err := grantB64.DecodeString(parts[0])
	if err != nil || len(body) < ed25519.SignatureSize {
		return nil, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_MALFORMED
	}
	footer, err := grantB64.DecodeString(parts[1])
	if err != nil || len(footer) == 0 || len(footer) > grantMaxFooterLen {
		return nil, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_MALFORMED
	}
	kid, ok := footerKID(footer)
	if !ok {
		return nil, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_MALFORMED
	}
	ft := struct{ KID string }{kid}
	// Step 3: a key we hold.
	var key *commonv1.GrantKey
	for _, k := range p.Keys {
		if k.GetKeyId() == ft.KID {
			key = k
			break
		}
	}
	if key == nil || len(key.GetPublicKey()) != ed25519.PublicKeySize {
		return nil, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNKNOWN_KEY
	}
	// Step 4: inside the key's validity window.
	if now.Before(key.GetNotBefore().AsTime().Add(-GrantSkew)) || now.After(key.GetNotAfter().AsTime().Add(GrantSkew)) {
		return nil, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_KEY_NOT_VALID
	}
	// Step 5: signature over PAE with the implicit assertion.
	msg, sig := body[:len(body)-ed25519.SignatureSize], body[len(body)-ed25519.SignatureSize:]
	if !ed25519.Verify(key.GetPublicKey(), pae([]byte(grantHeader), msg, footer, []byte(grantImplicit)), sig) {
		return nil, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_BAD_SIGNATURE
	}
	// Step 6: claims.
	var rc rawGrantClaims
	if err := json.Unmarshal(msg, &rc); err != nil {
		return nil, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_INVALID_CLAIMS
	}
	for _, id := range []string{rc.JTI, rc.SID, rc.Sub, rc.App, rc.CG} {
		if !grantUUIDPattern.MatchString(id) {
			return nil, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_INVALID_CLAIMS
		}
	}
	if !grantCtxPattern.MatchString(rc.Ctx) || rc.Flags == nil || rc.Flags.Clipboard == nil || rc.Flags.FileTransfer == nil {
		return nil, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_INVALID_CLAIMS
	}
	dgr, ok := parseDegradedGrace(rc.DGR)
	if !ok {
		return nil, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_INVALID_CLAIMS
	}
	iat, err1 := time.Parse(time.RFC3339, rc.IAT)
	exp, err2 := time.Parse(time.RFC3339, rc.EXP)
	if err1 != nil || err2 != nil || !exp.After(iat) || exp.Sub(iat) > GrantMaxLifetime || iat.After(now.Add(GrantSkew)) {
		return nil, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_INVALID_CLAIMS
	}
	// Step 7: expiry with skew, or inside the degraded grace period for a
	// verifier that may use it (section 2.3, ADR-0042).
	inGrace := false
	if now.After(exp.Add(GrantSkew)) {
		graceOK := p.Grace && dgr > 0 && (!p.ConfigBound || (!p.ConfigIssuedAt.IsZero() && !p.ConfigIssuedAt.After(exp)))
		if !graceOK || now.After(exp.Add(dgr+GrantSkew)) {
			return nil, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_EXPIRED
		}
		inGrace = true
	}
	c := &GrantClaims{
		JTI: rc.JTI, SessionID: rc.SID, UserID: rc.Sub, AppID: rc.App, GroupID: rc.CG,
		IssuedAt: iat, ExpiresAt: exp, Clipboard: *rc.Flags.Clipboard, FileTransfer: *rc.Flags.FileTransfer,
		DegradedGrace: dgr, InGrace: inGrace,
	}
	// Step 8: application binding and ray group (FR-CON-04).
	if p.Allowed == nil || !p.Allowed(c.AppID) || p.GroupID == "" || c.GroupID != p.GroupID {
		return nil, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_APPLICATION_NOT_ALLOWED
	}
	// Step 9: revocation list.
	if p.Revoked != nil && p.Revoked(c) {
		return nil, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_REVOKED
	}
	return c, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSPECIFIED
}

// parseDegradedGrace parses the optional dgr claim: absent means 0;
// otherwise a JSON integer literal from 0 to 300 seconds.
func parseDegradedGrace(raw json.RawMessage) (time.Duration, bool) {
	if len(raw) == 0 {
		return 0, true
	}
	lit := string(raw)
	if !grantDgrPattern.MatchString(lit) {
		return 0, false
	}
	n := 0
	for _, d := range lit {
		n = n*10 + int(d-'0')
	}
	if n > GrantMaxDegradedGrace {
		return 0, false
	}
	return time.Duration(n) * time.Second, true
}

// pae is the PASETO pre-authentication encoding.
func pae(pieces ...[]byte) []byte {
	var out []byte
	out = binary.LittleEndian.AppendUint64(out, uint64(len(pieces)))
	for _, p := range pieces {
		out = binary.LittleEndian.AppendUint64(out, uint64(len(p))&^(1<<63))
		out = append(out, p...)
	}
	return out
}

// footerKID parses the footer, which must be a JSON object with exactly one
// member, a non-empty string "kid" (IF-5 section 1.1); a duplicate or any
// other member is malformed.
func footerKID(footer []byte) (string, bool) {
	dec := json.NewDecoder(bytes.NewReader(footer))
	want := func(d json.Delim) bool {
		tok, err := dec.Token()
		return err == nil && tok == d
	}
	if !want('{') {
		return "", false
	}
	if key, err := dec.Token(); err != nil || key != "kid" {
		return "", false
	}
	val, err := dec.Token()
	kid, isStr := val.(string)
	if err != nil || !isStr || kid == "" {
		return "", false
	}
	if !want('}') {
		return "", false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return "", false
	}
	return kid, true
}
