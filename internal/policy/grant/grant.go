// Package grant issues and verifies IF-5 access grants (specification
// section 6.5, api/spec/access-grant.md): PASETO v4.public tokens signed with
// Ed25519 over the pre-authentication encoding, with the implicit assertion
// "zeroray/access-grant/v1" and a footer naming the key.
//
// The package is pure: it performs no I/O and holds no keys itself. The
// issuer (WS3) signs through a Signer; verifiers (the WS3 self-check, the
// data plane and the ray) pass the keys, allow-list and revocation list
// they hold.
package grant

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Format constants of api/spec/access-grant.md.
const (
	Header            = "v4.public."
	ImplicitAssertion = "zeroray/access-grant/v1"
	ContextDomain     = "zeroray/ctx/v1"
	Lifetime          = 300 * time.Second
	Skew              = 30 * time.Second
	MaxTokenLength    = 4096
	MaxFooterLength   = 256
	// MaxDegradedGrace is the largest dgr claim (section 2.3, ADR-0042).
	MaxDegradedGrace = 300 * time.Second
	// ScopeRetention is how long a session, user or application revocation
	// stays in effect after revoked_at: the longest grant lifetime, the
	// longest degraded grace and the skew (section 3, ADR-0042).
	ScopeRetention = Lifetime + MaxDegradedGrace + Skew
	// GrantRetention is how long after a grant's exp a revocation of its
	// jti stays in effect: the longest degraded grace plus the skew,
	// whatever the grant's own dgr (section 3, ADR-0042).
	GrantRetention = MaxDegradedGrace + Skew
)

var (
	b64         = base64.RawURLEncoding.Strict()
	uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	ctxPattern  = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	// dgrPattern is a JSON integer from 0 to 999 written without sign,
	// fraction or exponent; the range check follows.
	dgrPattern = regexp.MustCompile(`^(0|[1-9][0-9]{0,2})$`)
)

// Flags are the remote session feature switches (section 2.2).
type Flags struct {
	Clipboard    bool `json:"clipboard"`
	FileTransfer bool `json:"file_transfer"`
}

// Claims are the grant claims (section 2).
type Claims struct {
	JTI   string
	SID   string
	Sub   string
	App   string
	CG    string
	IAT   time.Time
	EXP   time.Time
	Ctx   string
	Flags Flags
	// DGR is the degraded grace (section 2.3): nil when the claim is
	// absent, which means 0. The issuer sets it from the control plane
	// setting grant_degraded_grace.
	DGR *time.Duration
	// Grace is set by Verify when the grant was accepted in its grace
	// period (exp + 30 s < now <= exp + dgr + 30 s); verifiers log and
	// count such streams with the jti.
	Grace bool
}

// DegradedGrace returns the dgr claim, 0 when absent.
func (c *Claims) DegradedGrace() time.Duration {
	if c.DGR == nil {
		return 0
	}
	return *c.DGR
}

// wireClaims fixes the member order of section 2 for the issuer and
// detects missing members for the verifier.
type wireClaims struct {
	JTI   string `json:"jti"`
	SID   string `json:"sid"`
	Sub   string `json:"sub"`
	App   string `json:"app"`
	CG    string `json:"cg"`
	IAT   string `json:"iat"`
	EXP   string `json:"exp"`
	Ctx   string `json:"ctx"`
	Flags *struct {
		Clipboard    *bool `json:"clipboard"`
		FileTransfer *bool `json:"file_transfer"`
	} `json:"flags"`
	DGR json.RawMessage `json:"dgr,omitempty"`
}

// KeyID derives the key ID from a public key (section 1.1).
func KeyID(pub ed25519.PublicKey) string {
	s := sha256.Sum256(pub)
	return b64.EncodeToString(s[:16])
}

// ContextHash computes the ctx claim (section 2.1). ip must be a valid IP
// address; IPv4-mapped IPv6 addresses are converted to IPv4 and zones are
// dropped.
func ContextHash(ip, userAgent string) (string, error) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return "", fmt.Errorf("grant: client IP: %w", err)
	}
	addr = addr.Unmap().WithZone("")
	h := sha256.New()
	h.Write([]byte(ContextDomain))
	h.Write([]byte{0})
	h.Write([]byte(addr.String()))
	h.Write([]byte{0})
	h.Write([]byte(strings.Trim(userAgent, " \t")))
	return b64.EncodeToString(h.Sum(nil)), nil
}

func le64(n uint64) []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, n&^(uint64(1)<<63))
	return b
}

// pae is the PASETO pre-authentication encoding.
func pae(pieces ...[]byte) []byte {
	out := le64(uint64(len(pieces)))
	for _, p := range pieces {
		out = append(out, le64(uint64(len(p)))...)
		out = append(out, p...)
	}
	return out
}

// Signer signs with the current grant signing key. The private key may live
// in a PKCS#11 token; Sign receives the complete message to sign.
type Signer interface {
	KeyID() string
	Sign(ctx context.Context, message []byte) ([]byte, error)
}

// Ed25519Signer is a Signer over an in-memory key.
type Ed25519Signer struct {
	Key ed25519.PrivateKey
}

// KeyID implements Signer.
func (s Ed25519Signer) KeyID() string { return KeyID(s.Key.Public().(ed25519.PublicKey)) }

// Sign implements Signer.
func (s Ed25519Signer) Sign(_ context.Context, message []byte) ([]byte, error) {
	return ed25519.Sign(s.Key, message), nil
}

// Issue signs the claims into a token. IAT and EXP are written in UTC with
// second precision; the caller sets EXP = IAT + Lifetime.
func Issue(ctx context.Context, s Signer, c Claims) (string, error) {
	payload, err := Payload(c)
	if err != nil {
		return "", err
	}
	return SignPayload(ctx, s, payload)
}

// Payload validates the claims and returns the JSON payload of the token,
// the input of contracts.GrantSigner.SignGrant.
func Payload(c Claims) ([]byte, error) {
	if !c.EXP.After(c.IAT) || c.EXP.Sub(c.IAT) > Lifetime {
		return nil, errors.New("grant: exp must be after iat and at most 300 s later")
	}
	for _, id := range []string{c.JTI, c.SID, c.Sub, c.App, c.CG} {
		if !uuidPattern.MatchString(id) {
			return nil, fmt.Errorf("grant: %q is not a canonical UUID", id)
		}
	}
	if !ctxPattern.MatchString(c.Ctx) {
		return nil, errors.New("grant: invalid ctx")
	}
	if c.DGR != nil && (*c.DGR < 0 || *c.DGR > MaxDegradedGrace || *c.DGR%time.Second != 0) {
		return nil, errors.New("grant: dgr must be whole seconds from 0 to 300")
	}
	clip, ft := c.Flags.Clipboard, c.Flags.FileTransfer
	w := wireClaims{
		JTI: c.JTI, SID: c.SID, Sub: c.Sub, App: c.App, CG: c.CG,
		IAT: c.IAT.UTC().Truncate(time.Second).Format(time.RFC3339),
		EXP: c.EXP.UTC().Truncate(time.Second).Format(time.RFC3339),
		Ctx: c.Ctx,
	}
	w.Flags = &struct {
		Clipboard    *bool `json:"clipboard"`
		FileTransfer *bool `json:"file_transfer"`
	}{&clip, &ft}
	if c.DGR != nil {
		w.DGR = json.RawMessage(fmt.Sprint(int64(*c.DGR / time.Second)))
	}
	return marshal(w)
}

// SignPayload signs a payload built by Payload with s: it writes the footer
// {"kid":...} for s and returns the complete v4.public token. It is what a
// contracts.GrantSigner implementation does with its key.
func SignPayload(ctx context.Context, s Signer, payload []byte) (string, error) {
	footer, err := marshal(struct {
		KID string `json:"kid"`
	}{s.KeyID()})
	if err != nil {
		return "", err
	}
	sig, err := s.Sign(ctx, pae([]byte(Header), payload, footer, []byte(ImplicitAssertion)))
	if err != nil {
		return "", fmt.Errorf("grant: sign: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return "", errors.New("grant: signer returned a signature of the wrong size")
	}
	return Header + b64.EncodeToString(append(payload, sig...)) + "." + b64.EncodeToString(footer), nil
}

func marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// Rejection codes of section 3, in check order.
const (
	CodeMalformed             = "malformed"
	CodeUnknownKey            = "unknown_key"
	CodeKeyNotValid           = "key_not_valid"
	CodeBadSignature          = "bad_signature"
	CodeInvalidClaims         = "invalid_claims"
	CodeExpired               = "expired"
	CodeApplicationNotAllowed = "application_not_allowed"
	CodeRevoked               = "revoked"
)

// RejectError is a failed verification with its rejection code.
type RejectError struct {
	Code string
	KID  string // when the footer was readable
	JTI  string // when the claims were readable
}

func (e *RejectError) Error() string { return "grant: rejected: " + e.Code }

// Key is a verification key the verifier holds.
type Key struct {
	KID       string
	Public    ed25519.PublicKey
	NotBefore time.Time
	NotAfter  time.Time
}

// RevocationList answers step 9 of section 3.
type RevocationList interface {
	// RevokedJTI reports a revoked grant ID.
	RevokedJTI(jti string) bool
	// SessionRevoked reports a session scope for the session record ID.
	SessionRevoked(sid string) bool
	// UserRevokedAt and ApplicationRevokedAt return the latest revoked_at
	// of a user or application scope, if any.
	UserRevokedAt(sub string) (time.Time, bool)
	ApplicationRevokedAt(app string) (time.Time, bool)
}

// Verifier checks grants in the order of section 3.
type Verifier struct {
	Keys []Key
	// ExpectedGroup returns the ray group a grant for app must name,
	// or false when app is not in the local allow-list.
	ExpectedGroup func(app string) (string, bool)
	// Revocations may be nil (no revocations).
	Revocations RevocationList
	// AllowGrace reports whether this verifier may accept the grant in its
	// grace period (step 7, section 2.3): the ray while its newest
	// signed configuration was issued at or before the grant's exp, the
	// data plane while it cannot reach the control plane. Nil never allows
	// grace.
	AllowGrace func(c *Claims) bool
}

// footerKID parses the footer exactly as IF-5 section 1.1 requires and as
// the ray does: one object with the single member "kid" (exact
// name, so no case-insensitive match and no duplicate member) holding a
// non-empty string, followed by nothing but white space.
func footerKID(footer []byte) (string, bool) {
	dec := json.NewDecoder(bytes.NewReader(footer))
	delim := func(d json.Delim) bool {
		tok, err := dec.Token()
		return err == nil && tok == d
	}
	if !delim('{') {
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
	if !delim('}') {
		return "", false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return "", false
	}
	return kid, true
}

// Verify verifies token at time now and returns its claims, or a
// *RejectError.
func (v *Verifier) Verify(token string, now time.Time) (*Claims, error) {
	reject := func(code, kid, jti string) (*Claims, error) {
		return nil, &RejectError{Code: code, KID: kid, JTI: jti}
	}
	// Steps 1 and 2.
	if len(token) > MaxTokenLength || !strings.HasPrefix(token, Header) {
		return reject(CodeMalformed, "", "")
	}
	parts := strings.Split(strings.TrimPrefix(token, Header), ".")
	if len(parts) != 2 {
		return reject(CodeMalformed, "", "")
	}
	body, err := b64.DecodeString(parts[0])
	if err != nil || len(body) < ed25519.SignatureSize {
		return reject(CodeMalformed, "", "")
	}
	footer, err := b64.DecodeString(parts[1])
	if err != nil || len(footer) == 0 || len(footer) > MaxFooterLength {
		return reject(CodeMalformed, "", "")
	}
	kid, ok := footerKID(footer)
	if !ok {
		return reject(CodeMalformed, "", "")
	}
	// Steps 3 and 4.
	var key *Key
	for i := range v.Keys {
		if v.Keys[i].KID == kid {
			key = &v.Keys[i]
			break
		}
	}
	if key == nil {
		return reject(CodeUnknownKey, kid, "")
	}
	if now.Before(key.NotBefore.Add(-Skew)) || now.After(key.NotAfter.Add(Skew)) {
		return reject(CodeKeyNotValid, kid, "")
	}
	// Step 5.
	msg, sig := body[:len(body)-ed25519.SignatureSize], body[len(body)-ed25519.SignatureSize:]
	if len(key.Public) != ed25519.PublicKeySize ||
		!ed25519.Verify(key.Public, pae([]byte(Header), msg, footer, []byte(ImplicitAssertion)), sig) {
		return reject(CodeBadSignature, kid, "")
	}
	// Step 6.
	var w wireClaims
	if err := json.Unmarshal(msg, &w); err != nil {
		return reject(CodeInvalidClaims, kid, "")
	}
	for _, id := range []string{w.JTI, w.SID, w.Sub, w.App, w.CG} {
		if !uuidPattern.MatchString(id) {
			return reject(CodeInvalidClaims, kid, "")
		}
	}
	if !ctxPattern.MatchString(w.Ctx) || w.Flags == nil || w.Flags.Clipboard == nil || w.Flags.FileTransfer == nil {
		return reject(CodeInvalidClaims, kid, w.JTI)
	}
	iat, err1 := time.Parse(time.RFC3339, w.IAT)
	exp, err2 := time.Parse(time.RFC3339, w.EXP)
	if err1 != nil || err2 != nil || !exp.After(iat) || exp.Sub(iat) > Lifetime || iat.After(now.Add(Skew)) {
		return reject(CodeInvalidClaims, kid, w.JTI)
	}
	var dgr *time.Duration
	if w.DGR != nil {
		raw := string(w.DGR)
		if !dgrPattern.MatchString(raw) {
			return reject(CodeInvalidClaims, kid, w.JTI)
		}
		n, err := strconv.Atoi(raw)
		d := time.Duration(n) * time.Second
		if err != nil || d > MaxDegradedGrace {
			return reject(CodeInvalidClaims, kid, w.JTI)
		}
		dgr = &d
	}
	claims := &Claims{
		JTI: w.JTI, SID: w.SID, Sub: w.Sub, App: w.App, CG: w.CG, IAT: iat, EXP: exp, Ctx: w.Ctx,
		Flags: Flags{Clipboard: *w.Flags.Clipboard, FileTransfer: *w.Flags.FileTransfer}, DGR: dgr,
	}
	// Step 7, with the grace period of section 2.3.
	if now.After(exp.Add(Skew)) {
		if now.After(exp.Add(claims.DegradedGrace()+Skew)) || v.AllowGrace == nil || !v.AllowGrace(claims) {
			return reject(CodeExpired, kid, w.JTI)
		}
		claims.Grace = true
	}
	// Step 8.
	if v.ExpectedGroup == nil {
		return reject(CodeApplicationNotAllowed, kid, w.JTI)
	}
	if cg, ok := v.ExpectedGroup(w.App); !ok || cg != w.CG {
		return reject(CodeApplicationNotAllowed, kid, w.JTI)
	}
	// Step 9.
	if r := v.Revocations; r != nil {
		if r.RevokedJTI(w.JTI) || r.SessionRevoked(w.SID) {
			return reject(CodeRevoked, kid, w.JTI)
		}
		if at, ok := r.UserRevokedAt(w.Sub); ok && !iat.After(at) {
			return reject(CodeRevoked, kid, w.JTI)
		}
		if at, ok := r.ApplicationRevokedAt(w.App); ok && !iat.After(at) {
			return reject(CodeRevoked, kid, w.JTI)
		}
	}
	return claims, nil
}

// MemoryRevocations is a simple RevocationList for tests and small
// verifiers.
type MemoryRevocations struct {
	JTIs         map[string]bool
	Sessions     map[string]bool
	Users        map[string]time.Time
	Applications map[string]time.Time
}

// RevokedJTI implements RevocationList.
func (m *MemoryRevocations) RevokedJTI(jti string) bool { return m.JTIs[jti] }

// SessionRevoked implements RevocationList.
func (m *MemoryRevocations) SessionRevoked(sid string) bool { return m.Sessions[sid] }

// UserRevokedAt implements RevocationList.
func (m *MemoryRevocations) UserRevokedAt(sub string) (time.Time, bool) {
	t, ok := m.Users[sub]
	return t, ok
}

// ApplicationRevokedAt implements RevocationList.
func (m *MemoryRevocations) ApplicationRevokedAt(app string) (time.Time, bool) {
	t, ok := m.Applications[app]
	return t, ok
}
