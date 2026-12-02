package api

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// This file holds the IF-5 access grant test vectors (api/spec/access-grant.md):
// a reproducible generator and a small, independent reference verifier.
// The verifier implements PASETO v4.public directly on crypto/ed25519 and the
// pre-authentication encoding (PAE), so the vectors do not depend on any
// third-party PASETO library.
//
// Regenerate the vectors with:
//
//	go test ./api -run TestAccessGrantVectors -args -update-grant-vectors

var updateGrantVectors = flag.Bool("update-grant-vectors", false, "rewrite api/spec/testdata/access-grant/vectors.json")

const (
	grantHeader          = "v4.public."
	grantImplicit        = "zeroray/access-grant/v1"
	grantCtxDomain       = "zeroray/ctx/v1"
	grantSkew            = 30 * time.Second
	grantMaxLifetime     = 300 * time.Second
	grantMaxDGR          = 300 // seconds, section 2.3
	grantMaxTokenLen     = 4096
	grantMaxFooterLen    = 256
	grantVectorsPath     = "spec/testdata/access-grant/vectors.json"
	grantTestSeedLabel   = "zeroray TEST-ONLY access-grant key: "
	grantVectorGroup     = "0193a6f0-0000-7000-8000-00000000c001"
	grantVectorApp       = "0193a6f0-0000-7000-8000-00000000a001"
	grantVectorOtherApp  = "0193a6f0-0000-7000-8000-00000000a999"
	grantVectorOtherCG   = "0193a6f0-0000-7000-8000-00000000c999"
	grantVectorRevokedID = "0193a6f0-0000-7000-8000-0000000000ff"

	grantVectorRevokedSID  = "0193a6f0-0000-7000-8000-00000000d0ff"
	grantVectorEarlierSID  = "0193a6f0-0000-7000-8000-00000000d0fe"
	grantVectorSameTimeSub = "0193a6f0-0000-7000-8000-00000000e0fe"
	grantVectorEarlierSub  = "0193a6f0-0000-7000-8000-00000000e0fd"
	grantVectorRevokedSub  = "0193a6f0-0000-7000-8000-00000000e0ff"
	grantVectorRevokedApp  = "0193a6f0-0000-7000-8000-00000000a0ff"
)

var (
	grantB64         = base64.RawURLEncoding.Strict()
	grantUUIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	grantCtxPattern  = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	grantDGRPattern  = regexp.MustCompile(`^(0|[1-9][0-9]{0,2})$`)
	grantRejects     = map[string]bool{
		"malformed": true, "invalid_claims": true, "unknown_key": true, "key_not_valid": true, "bad_signature": true,
		"expired": true, "application_not_allowed": true, "revoked": true,
	}
)

// le64 encodes n as the PASETO LE64 (little endian, most significant bit cleared).
func grantLE64(n uint64) []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, n&^(uint64(1)<<63))
	return b
}

// pae is the PASETO pre-authentication encoding.
func grantPAE(pieces ...[]byte) []byte {
	out := grantLE64(uint64(len(pieces)))
	for _, p := range pieces {
		out = append(out, grantLE64(uint64(len(p)))...)
		out = append(out, p...)
	}
	return out
}

func grantKID(pub ed25519.PublicKey) string {
	s := sha256.Sum256(pub)
	return grantB64.EncodeToString(s[:16])
}

// grantCtx computes the ctx claim from a client IP and User-Agent value.
func grantCtx(ip, userAgent string) (string, error) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return "", err
	}
	addr = addr.Unmap().WithZone("")
	h := sha256.New()
	h.Write([]byte(grantCtxDomain))
	h.Write([]byte{0})
	h.Write([]byte(addr.String()))
	h.Write([]byte{0})
	h.Write([]byte(strings.Trim(userAgent, " \t")))
	return grantB64.EncodeToString(h.Sum(nil)), nil
}

func signV4Public(priv ed25519.PrivateKey, header string, payload, footer, implicit []byte) string {
	sig := ed25519.Sign(priv, grantPAE([]byte(header), payload, footer, implicit))
	tok := header + grantB64.EncodeToString(append(append([]byte{}, payload...), sig...))
	if len(footer) > 0 {
		tok += "." + grantB64.EncodeToString(footer)
	}
	return tok
}

// ---- generator ----

type grantFlags struct {
	Clipboard    *bool `json:"clipboard"`
	FileTransfer *bool `json:"file_transfer"`
}

type grantClaims struct {
	JTI   string      `json:"jti"`
	SID   string      `json:"sid"`
	Sub   string      `json:"sub"`
	App   string      `json:"app"`
	CG    string      `json:"cg"`
	IAT   string      `json:"iat"`
	EXP   string      `json:"exp"`
	Ctx   string      `json:"ctx"`
	Flags *grantFlags `json:"flags"`
	// DGR is the optional degraded grace (section 2.3, ADR-0042), kept raw so
	// that vectors can carry values of the wrong type.
	DGR json.RawMessage `json:"dgr,omitempty"`
}

type grantVectorKey struct {
	Name         string `json:"name"`
	SeedHex      string `json:"seed_hex"`
	PublicKeyHex string `json:"public_key_hex"`
	KID          string `json:"kid"`
}

type grantVectorCtx struct {
	IP        string `json:"ip"`
	UserAgent string `json:"user_agent"`
	Ctx       string `json:"ctx"`
}

type grantVectorCase struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Token       string `json:"token"`
	Now         string `json:"now"`
	Grace       bool   `json:"grace,omitempty"`
	// Ray marks a ray verifier (section 2.3).
	Ray bool `json:"ray,omitempty"`
	// ConfigIssuedAt is, for a ray, the issued_at of the signed
	// RayConfig it applies; grace applies only when it is present and
	// not after exp. A ray without it holds no configuration.
	ConfigIssuedAt string       `json:"config_issued_at,omitempty"`
	Expected       string       `json:"expected"`
	Claims         *grantClaims `json:"claims,omitempty"`
}

// grantVectorHeldKey is a key the verifier holds with its validity window,
// as GrantKey carries it in IF-2 and IF-3.
type grantVectorHeldKey struct {
	KID       string `json:"kid"`
	NotBefore string `json:"not_before"`
	NotAfter  string `json:"not_after"`
}

type grantVectorVerifier struct {
	Keys                []grantVectorHeldKey `json:"keys"`
	RayGroup            string               `json:"ray_group"`
	AllowedApplications []string             `json:"allowed_applications"`
	RevokedJTIs         []string             `json:"revoked_jtis"`
	RevokedScopes       []grantVectorScope   `json:"revoked_scopes"`
}

// grantVectorScope is a revocation of every grant of a session, user or
// application issued at or before revoked_at (IF-2 Revocation, IF-3
// RevokedScope).
type grantVectorScope struct {
	Kind      string `json:"kind"`
	ID        string `json:"id"`
	RevokedAt string `json:"revoked_at"`
}

type grantVectorFile struct {
	Warning           string              `json:"warning"`
	Specification     string              `json:"specification"`
	ImplicitAssertion string              `json:"implicit_assertion"`
	Keys              []grantVectorKey    `json:"keys"`
	Verifier          grantVectorVerifier `json:"verifier"`
	ContextHashes     []grantVectorCtx    `json:"context_hashes"`
	Cases             []grantVectorCase   `json:"cases"`
	// DegradedCases exercise the degraded grace (section 2.3, ADR-0042). They
	// are a separate list so that verifiers written before ADR-0042, which
	// iterate cases only, keep passing until they implement dgr.
	DegradedCases []grantVectorCase `json:"degraded_cases"`
}

func grantTestKey(name string) (ed25519.PrivateKey, grantVectorKey) {
	seed := sha256.Sum256([]byte(grantTestSeedLabel + name))
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)
	return priv, grantVectorKey{Name: name, SeedHex: hex.EncodeToString(seed[:]), PublicKeyHex: hex.EncodeToString(pub), KID: grantKID(pub)}
}

func grantBoolp(b bool) *bool { return &b }

func generateGrantVectors(t *testing.T) []byte {
	t.Helper()
	curPriv, cur := grantTestKey("current")
	prevPriv, prev := grantTestKey("previous")
	retPriv, ret := grantTestKey("retired")

	ctxIn := []grantVectorCtx{
		{IP: "203.0.113.7", UserAgent: "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"},
		{IP: "2001:db8::42", UserAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 15_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.1 Safari/605.1.15"},
		{IP: "2001:0DB8:0000:0000:0000:0000:0000:0042", UserAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 15_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.1 Safari/605.1.15"},
		{IP: "::ffff:203.0.113.7", UserAgent: "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"},
		{IP: "198.51.100.20", UserAgent: ""},
	}
	for i := range ctxIn {
		c, err := grantCtx(ctxIn[i].IP, ctxIn[i].UserAgent)
		if err != nil {
			t.Fatal(err)
		}
		ctxIn[i].Ctx = c
	}

	base := func() grantClaims {
		return grantClaims{
			JTI: "0193a6f0-0000-7000-8000-000000000001",
			SID: "0193a6f0-0000-7000-8000-00000000d001",
			Sub: "0193a6f0-0000-7000-8000-00000000e001",
			App: grantVectorApp,
			CG:  grantVectorGroup,
			IAT: "2026-11-23T10:00:00Z",
			EXP: "2026-11-23T10:05:00Z",
			Ctx: ctxIn[0].Ctx,
			Flags: &grantFlags{
				Clipboard:    grantBoolp(true),
				FileTransfer: grantBoolp(false),
			},
		}
	}
	footer := func(kid string) []byte { return []byte(`{"kid":"` + kid + `"}`) }
	sign := func(priv ed25519.PrivateKey, kid string, c grantClaims) string {
		p, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		return signV4Public(priv, grantHeader, p, footer(kid), []byte(grantImplicit))
	}

	var cases, degraded []grantVectorCase
	add := func(name, desc, token, now, expected string, c *grantClaims) {
		cases = append(cases, grantVectorCase{Name: name, Description: desc, Token: token, Now: now, Expected: expected, Claims: c})
	}

	valid := base()
	add("valid", "Signed with the current key, inside its lifetime.", sign(curPriv, cur.KID, valid), "2026-11-23T10:02:00Z", "valid", &valid)

	prevClaims := base()
	prevClaims.JTI = "0193a6f0-0000-7000-8000-000000000002"
	add("valid_previous_key", "Signed with the previous key, which verifiers still hold after a rotation.", sign(prevPriv, prev.KID, prevClaims), "2026-11-23T10:02:00Z", "valid", &prevClaims)

	tok := sign(curPriv, cur.KID, base())
	body, _ := grantB64.DecodeString(strings.SplitN(strings.TrimPrefix(tok, grantHeader), ".", 2)[0])
	body[len(body)-1] ^= 0x01
	bad := grantHeader + grantB64.EncodeToString(body) + "." + grantB64.EncodeToString(footer(cur.KID))
	add("bad_signature", "Last signature byte flipped.", bad, "2026-11-23T10:02:00Z", "bad_signature", nil)

	tampered := base()
	tampered.App = grantVectorOtherApp
	tp, _ := json.Marshal(tampered)
	origBody, _ := grantB64.DecodeString(strings.SplitN(strings.TrimPrefix(tok, grantHeader), ".", 2)[0])
	sig := origBody[len(origBody)-64:]
	add("payload_tampered", "Payload changed after signing; the original signature is kept.",
		grantHeader+grantB64.EncodeToString(append(tp, sig...))+"."+grantB64.EncodeToString(footer(cur.KID)),
		"2026-11-23T10:02:00Z", "bad_signature", nil)

	add("kid_mismatch", "Signed with the current key, but the footer names the previous key.",
		sign(curPriv, prev.KID, base()), "2026-11-23T10:02:00Z", "bad_signature", nil)

	noImplicit, _ := json.Marshal(base())
	add("missing_implicit_assertion", "Signed with the current key without the implicit assertion.",
		signV4Public(curPriv, grantHeader, noImplicit, footer(cur.KID), nil), "2026-11-23T10:02:00Z", "bad_signature", nil)

	add("expired", "Ten minutes after exp.", sign(curPriv, cur.KID, base()), "2026-11-23T10:15:00Z", "expired", nil)
	add("outside_skew", "31 seconds after exp, one second beyond the allowed skew.", sign(curPriv, cur.KID, base()), "2026-11-23T10:05:31Z", "expired", nil)
	in := base()
	add("inside_skew", "Exactly 30 seconds after exp: still accepted.", sign(curPriv, cur.KID, in), "2026-11-23T10:05:30Z", "valid", &in)

	wrongApp := base()
	wrongApp.App = grantVectorOtherApp
	add("wrong_application", "app is not in the verifier's allow-list.", sign(curPriv, cur.KID, wrongApp), "2026-11-23T10:02:00Z", "application_not_allowed", nil)

	wrongCG := base()
	wrongCG.CG = grantVectorOtherCG
	add("wrong_ray_group", "cg is not the verifying ray's group.", sign(curPriv, cur.KID, wrongCG), "2026-11-23T10:02:00Z", "application_not_allowed", nil)

	revoked := base()
	revoked.JTI = grantVectorRevokedID
	add("revoked_jti", "jti is in the revocation list.", sign(curPriv, cur.KID, revoked), "2026-11-23T10:02:00Z", "revoked", nil)

	scoped := func(name, desc string, mutate func(*grantClaims), expected string) {
		c := base()
		mutate(&c)
		var cp *grantClaims
		if expected == "valid" {
			cp = &c
		}
		add(name, desc, sign(curPriv, cur.KID, c), "2026-11-23T10:02:00Z", expected, cp)
	}
	scoped("revoked_session", "sid is revoked after the grant was issued.", func(c *grantClaims) { c.SID = grantVectorRevokedSID }, "revoked")
	scoped("revoked_user", "sub is revoked after the grant was issued.", func(c *grantClaims) { c.Sub = grantVectorRevokedSub }, "revoked")
	scoped("revoked_application", "app is revoked after the grant was issued.", func(c *grantClaims) { c.App = grantVectorRevokedApp }, "revoked")
	scoped("session_revoked_before_issue", "The session was revoked a minute before iat: a session scope ignores iat.", func(c *grantClaims) { c.SID = grantVectorEarlierSID }, "revoked")
	scoped("revoked_at_issue_time", "The user revocation's revoked_at equals iat: revoked.", func(c *grantClaims) { c.Sub = grantVectorSameTimeSub }, "revoked")
	scoped("issued_after_revocation", "The user was revoked one second before iat; a user scope covers only earlier grants.", func(c *grantClaims) { c.Sub = grantVectorEarlierSub }, "valid")

	add("unknown_kid", "Signed with a retired key the verifier no longer holds.", sign(retPriv, ret.KID, base()), "2026-11-23T10:02:00Z", "unknown_key", nil)

	early := base()
	early.IAT = "2026-11-23T08:58:00Z"
	early.EXP = "2026-11-23T09:03:00Z"
	add("key_not_yet_valid", "Signed with the current key 2 minutes before its not_before, beyond the 30-second skew.", sign(curPriv, cur.KID, early), "2026-11-23T08:58:00Z", "key_not_valid", nil)

	late := base()
	late.IAT = "2026-11-24T09:00:00Z"
	late.EXP = "2026-11-24T09:05:00Z"
	add("key_expired", "Signed with the previous key, checked 60 seconds after its not_after, beyond the 30-second skew.", sign(prevPriv, prev.KID, late), "2026-11-24T09:01:00Z", "key_not_valid", nil)

	long := base()
	long.EXP = "2026-11-23T10:10:00Z"
	add("lifetime_too_long", "exp - iat is 600 seconds.", sign(curPriv, cur.KID, long), "2026-11-23T10:02:00Z", "invalid_claims", nil)

	future := base()
	future.IAT = "2026-11-23T10:01:00Z"
	future.EXP = "2026-11-23T10:06:00Z"
	add("issued_in_future", "iat is 60 seconds after the verifier's clock.", sign(curPriv, cur.KID, future), "2026-11-23T10:00:00Z", "invalid_claims", nil)

	noFlags := base()
	noFlags.Flags = nil
	add("missing_flags", "The flags claim is absent.", sign(curPriv, cur.KID, noFlags), "2026-11-23T10:02:00Z", "invalid_claims", nil)

	v3 := base()
	v3p, _ := json.Marshal(v3)
	add("wrong_version", "Header v3.public. instead of v4.public.",
		signV4Public(curPriv, "v3.public.", v3p, footer(cur.KID), []byte(grantImplicit)), "2026-11-23T10:02:00Z", "malformed", nil)

	nf, _ := json.Marshal(base())
	add("missing_footer", "No footer, so no key ID.",
		signV4Public(curPriv, grantHeader, nf, nil, []byte(grantImplicit)), "2026-11-23T10:02:00Z", "malformed", nil)

	// Degraded grace (section 2.3, ADR-0042, NFR-HA-02).
	addGraceCfg := func(name, desc, dgr, now, configIssuedAt, expected string) {
		c := base()
		c.DGR = json.RawMessage(dgr)
		var cp *grantClaims
		if expected == "valid" {
			cp = &c
		}
		degraded = append(degraded, grantVectorCase{Name: name, Description: desc, Token: sign(curPriv, cur.KID, c), Now: now, Grace: true, Ray: true, ConfigIssuedAt: configIssuedAt, Expected: expected, Claims: cp})
	}
	addGrace := func(name, desc string, dgr string, mutate func(*grantClaims), now string, grace bool, expected string) {
		c := base()
		if dgr != "" {
			c.DGR = json.RawMessage(dgr)
		}
		if mutate != nil {
			mutate(&c)
		}
		var cp *grantClaims
		if expected == "valid" {
			cp = &c
		}
		degraded = append(degraded, grantVectorCase{Name: name, Description: desc, Token: sign(curPriv, cur.KID, c), Now: now, Grace: grace, Expected: expected, Claims: cp})
	}
	addGrace("grace_live", "dgr 300 inside the lifetime, verifier without grace: a live grant needs no grace.", "300", nil, "2026-11-23T10:02:00Z", false, "valid")
	addGrace("grace_within", "dgr 300, 5 minutes after exp, verifier may use grace.", "300", nil, "2026-11-23T10:10:00Z", true, "valid")
	addGrace("grace_end", "dgr 300, exactly exp + dgr + 30 s: still accepted.", "300", nil, "2026-11-23T10:10:30Z", true, "valid")
	addGrace("grace_beyond", "dgr 300, one second after exp + dgr + 30 s.", "300", nil, "2026-11-23T10:10:31Z", true, "expired")
	addGrace("grace_not_allowed", "dgr 300, 60 seconds after exp, data plane that reaches the control plane (no grace).", "300", nil, "2026-11-23T10:06:00Z", false, "expired")
	addGrace("grace_without_dgr", "No dgr claim, 60 seconds after exp, verifier may use grace.", "", nil, "2026-11-23T10:06:00Z", true, "expired")
	addGrace("grace_partial", "dgr 120, 151 seconds after exp: one second beyond its grace.", "120", nil, "2026-11-23T10:07:31Z", true, "expired")
	addGrace("grace_revoked", "dgr 300, inside the grace period, jti revoked: revocation still applies.", "300",
		func(c *grantClaims) { c.JTI = grantVectorRevokedID }, "2026-11-23T10:08:00Z", true, "revoked")
	addGrace("grace_zero", "dgr 0, 60 seconds after exp, verifier may use grace: no grace.", "0", nil, "2026-11-23T10:06:00Z", true, "expired")
	addGrace("grace_scope_revoked", "dgr 300, inside the grace period, the user was revoked after iat: scopes still apply.", "300",
		func(c *grantClaims) { c.Sub = grantVectorRevokedSub }, "2026-11-23T10:08:00Z", true, "revoked")
	addGraceCfg("grace_older_config", "Ray, dgr 300, 2 minutes after exp, newest signed configuration issued 30 s before exp.", "300", "2026-11-23T10:07:00Z", "2026-11-23T10:04:30Z", "valid")
	addGraceCfg("grace_config_at_exp", "Ray, newest signed configuration issued exactly at exp: grace still applies.", "300", "2026-11-23T10:07:00Z", "2026-11-23T10:05:00Z", "valid")
	addGraceCfg("grace_newer_config", "Ray, newest signed configuration issued 1 s after exp: the control plane is alive, no grace.", "300", "2026-11-23T10:07:00Z", "2026-11-23T10:05:01Z", "expired")
	addGraceCfg("grace_no_config", "Ray without any configuration (never accepted one, or lost its persisted state): no grace.", "300", "2026-11-23T10:07:00Z", "", "expired")
	addGrace("grace_negative", "dgr -1 is below the minimum of 0.", "-1", nil, "2026-11-23T10:02:00Z", true, "invalid_claims")
	addGrace("grace_exponent", "dgr 3e2 is not an integer literal.", "3e2", nil, "2026-11-23T10:02:00Z", true, "invalid_claims")
	addGrace("grace_fraction", "dgr 300.0 is not an integer literal.", "300.0", nil, "2026-11-23T10:02:00Z", true, "invalid_claims")
	addGrace("grace_too_long", "dgr 301 is above the maximum of 300.", "301", nil, "2026-11-23T10:02:00Z", true, "invalid_claims")
	addGrace("grace_not_integer", "dgr is the string \"300\", not a JSON integer.", `"300"`, nil, "2026-11-23T10:02:00Z", true, "invalid_claims")

	f := grantVectorFile{
		Warning:           "TEST ONLY. The seeds below are derived from public labels and must never be used outside tests.",
		Specification:     "api/spec/access-grant.md",
		ImplicitAssertion: grantImplicit,
		Keys:              []grantVectorKey{cur, prev, ret},
		Verifier: grantVectorVerifier{
			Keys: []grantVectorHeldKey{
				{KID: cur.KID, NotBefore: "2026-11-23T09:00:00Z", NotAfter: "2026-11-25T09:00:00Z"},
				{KID: prev.KID, NotBefore: "2026-11-22T09:00:00Z", NotAfter: "2026-11-24T09:00:00Z"},
			},
			RayGroup:            grantVectorGroup,
			AllowedApplications: []string{grantVectorApp, "0193a6f0-0000-7000-8000-00000000a002", grantVectorRevokedApp},
			RevokedJTIs:         []string{grantVectorRevokedID},
			RevokedScopes: []grantVectorScope{
				{Kind: "session", ID: grantVectorRevokedSID, RevokedAt: "2026-11-23T10:01:00Z"},
				{Kind: "user", ID: grantVectorRevokedSub, RevokedAt: "2026-11-23T10:01:00Z"},
				{Kind: "application", ID: grantVectorRevokedApp, RevokedAt: "2026-11-23T10:01:00Z"},
				{Kind: "session", ID: grantVectorEarlierSID, RevokedAt: "2026-11-23T09:59:00Z"},
				{Kind: "user", ID: grantVectorSameTimeSub, RevokedAt: "2026-11-23T10:00:00Z"},
				{Kind: "user", ID: grantVectorEarlierSub, RevokedAt: "2026-11-23T09:59:59Z"},
			},
		},
		ContextHashes: ctxIn,
		Cases:         cases,
		DegradedCases: degraded,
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

// ---- reference verifier ----

type grantHeldKey struct {
	pub                 ed25519.PublicKey
	notBefore, notAfter time.Time
}

type grantVerifier struct {
	keys    map[string]grantHeldKey
	allowed map[string]bool
	group   string
	revoked map[string]bool
	// scopes maps "kind/id" to revoked_at.
	scopes map[string]time.Time
}

// grantDGR parses the optional dgr claim: absent is 0; otherwise a JSON
// integer literal from 0 to 300 (no sign, fraction or exponent).
func grantDGR(raw json.RawMessage) (time.Duration, bool) {
	if len(raw) == 0 {
		return 0, true
	}
	if !grantDGRPattern.Match(raw) {
		return 0, false
	}
	n, err := strconv.Atoi(string(raw))
	if err != nil || n > grantMaxDGR {
		return 0, false
	}
	return time.Duration(n) * time.Second, true
}

// verify returns the claims and "" on success, or a rejection code. grace
// says whether the verifier's role allows the degraded grace (section 2.3);
// for a ray, configIssuedAt is the issued_at of the configuration it
// applies (nil when it holds none), and grace applies only when it is set
// and not after exp.
func (v *grantVerifier) verify(token string, now time.Time, grace, ray bool, configIssuedAt *time.Time) (*grantClaims, string) {
	if len(token) > grantMaxTokenLen || !strings.HasPrefix(token, grantHeader) {
		return nil, "malformed"
	}
	parts := strings.Split(strings.TrimPrefix(token, grantHeader), ".")
	if len(parts) != 2 {
		return nil, "malformed"
	}
	body, err := grantB64.DecodeString(parts[0])
	if err != nil || len(body) < ed25519.SignatureSize {
		return nil, "malformed"
	}
	footer, err := grantB64.DecodeString(parts[1])
	if err != nil || len(footer) == 0 || len(footer) > grantMaxFooterLen {
		return nil, "malformed"
	}
	var ft struct {
		KID string `json:"kid"`
	}
	dec := json.NewDecoder(bytes.NewReader(footer))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ft); err != nil || ft.KID == "" {
		return nil, "malformed"
	}
	key, ok := v.keys[ft.KID]
	if !ok {
		return nil, "unknown_key"
	}
	if now.Before(key.notBefore.Add(-grantSkew)) || now.After(key.notAfter.Add(grantSkew)) {
		return nil, "key_not_valid"
	}
	msg, sig := body[:len(body)-ed25519.SignatureSize], body[len(body)-ed25519.SignatureSize:]
	if !ed25519.Verify(key.pub, grantPAE([]byte(grantHeader), msg, footer, []byte(grantImplicit)), sig) {
		return nil, "bad_signature"
	}
	var c grantClaims
	if err := json.Unmarshal(msg, &c); err != nil {
		return nil, "invalid_claims"
	}
	for _, id := range []string{c.JTI, c.SID, c.Sub, c.App, c.CG} {
		if !grantUUIDPattern.MatchString(id) {
			return nil, "invalid_claims"
		}
	}
	if !grantCtxPattern.MatchString(c.Ctx) || c.Flags == nil || c.Flags.Clipboard == nil || c.Flags.FileTransfer == nil {
		return nil, "invalid_claims"
	}
	iat, err1 := time.Parse(time.RFC3339, c.IAT)
	exp, err2 := time.Parse(time.RFC3339, c.EXP)
	if err1 != nil || err2 != nil || !exp.After(iat) || exp.Sub(iat) > grantMaxLifetime || iat.After(now.Add(grantSkew)) {
		return nil, "invalid_claims"
	}
	dgr, ok := grantDGR(c.DGR)
	if !ok {
		return nil, "invalid_claims"
	}
	limit := exp.Add(grantSkew)
	if grace && (!ray || (configIssuedAt != nil && !configIssuedAt.After(exp))) {
		limit = limit.Add(dgr)
	}
	if now.After(limit) {
		return nil, "expired"
	}
	if !v.allowed[c.App] || c.CG != v.group {
		return nil, "application_not_allowed"
	}
	if v.revoked[c.JTI] {
		return nil, "revoked"
	}
	if _, ok := v.scopes["session/"+c.SID]; ok {
		return nil, "revoked"
	}
	for _, k := range []string{"user/" + c.Sub, "application/" + c.App} {
		if at, ok := v.scopes[k]; ok && !iat.After(at) {
			return nil, "revoked"
		}
	}
	return &c, ""
}

// TestAccessGrantVectors checks the IF-5 vectors (NFR-SEC-03, NFR-HA-02, FR-CON-04, and the scope revocations of FR-IDN-06 and FR-IDN-07): the
// committed file is exactly what the generator produces, and the reference
// verifier reaches every case's expected outcome.
func TestAccessGrantVectors(t *testing.T) {
	gen := generateGrantVectors(t)
	if *updateGrantVectors {
		if err := os.MkdirAll(filepath.Dir(grantVectorsPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(grantVectorsPath, gen, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(grantVectorsPath)
	if err != nil {
		t.Fatalf("%v (run with -args -update-grant-vectors)", err)
	}
	if !bytes.Equal(data, gen) {
		t.Fatalf("%s is not reproducible from the generator; run with -args -update-grant-vectors", grantVectorsPath)
	}

	var f grantVectorFile
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	if f.ImplicitAssertion != grantImplicit {
		t.Fatalf("implicit assertion %q", f.ImplicitAssertion)
	}
	byKID := map[string]ed25519.PublicKey{}
	for _, k := range f.Keys {
		pub, err := hex.DecodeString(k.PublicKeyHex)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			t.Fatalf("key %s: bad public key", k.Name)
		}
		seed, _ := hex.DecodeString(k.SeedHex)
		if !bytes.Equal(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey), pub) {
			t.Fatalf("key %s: seed does not match public key", k.Name)
		}
		if grantKID(pub) != k.KID {
			t.Fatalf("key %s: kid %s, want %s", k.Name, k.KID, grantKID(pub))
		}
		byKID[k.KID] = pub
	}
	v := &grantVerifier{keys: map[string]grantHeldKey{}, allowed: map[string]bool{}, revoked: map[string]bool{}, scopes: map[string]time.Time{}, group: f.Verifier.RayGroup}
	if len(f.Verifier.Keys) != 2 {
		t.Fatalf("verifier must hold exactly two keys, has %d", len(f.Verifier.Keys))
	}
	for _, k := range f.Verifier.Keys {
		nb, err1 := time.Parse(time.RFC3339, k.NotBefore)
		na, err2 := time.Parse(time.RFC3339, k.NotAfter)
		if err1 != nil || err2 != nil || !na.After(nb) || na.Sub(nb) > 48*time.Hour {
			t.Fatalf("key %s: bad validity window %s..%s", k.KID, k.NotBefore, k.NotAfter)
		}
		v.keys[k.KID] = grantHeldKey{pub: byKID[k.KID], notBefore: nb, notAfter: na}
	}
	for _, a := range f.Verifier.AllowedApplications {
		v.allowed[a] = true
	}
	for _, j := range f.Verifier.RevokedJTIs {
		v.revoked[j] = true
	}
	for _, sc := range f.Verifier.RevokedScopes {
		at, err := time.Parse(time.RFC3339, sc.RevokedAt)
		if err != nil || !grantUUIDPattern.MatchString(sc.ID) {
			t.Fatalf("revoked scope %+v: bad id or revoked_at", sc)
		}
		switch sc.Kind {
		case "session", "user", "application":
		default:
			t.Fatalf("revoked scope %+v: unknown kind", sc)
		}
		v.scopes[sc.Kind+"/"+sc.ID] = at
	}

	for _, c := range f.ContextHashes {
		got, err := grantCtx(c.IP, c.UserAgent)
		if err != nil || got != c.Ctx {
			t.Errorf("ctx(%q, %q) = %q, %v; want %q", c.IP, c.UserAgent, got, err, c.Ctx)
		}
	}

	seen := map[string]bool{}
	for _, c := range append(f.Cases, f.DegradedCases...) {
		t.Run(c.Name, func(t *testing.T) {
			if c.Expected != "valid" && !grantRejects[c.Expected] {
				t.Fatalf("unknown expected outcome %q", c.Expected)
			}
			seen[c.Expected] = true
			now, err := time.Parse(time.RFC3339, c.Now)
			if err != nil {
				t.Fatal(err)
			}
			var cfg *time.Time
			if c.ConfigIssuedAt != "" {
				at, err := time.Parse(time.RFC3339, c.ConfigIssuedAt)
				if err != nil {
					t.Fatal(err)
				}
				cfg = &at
			}
			claims, code := v.verify(c.Token, now, c.Grace, c.Ray, cfg)
			got := code
			if got == "" {
				got = "valid"
			}
			if got != c.Expected {
				t.Fatalf("got %s, want %s", got, c.Expected)
			}
			if c.Expected == "valid" {
				want, _ := json.Marshal(c.Claims)
				have, _ := json.Marshal(claims)
				if !bytes.Equal(want, have) {
					t.Fatalf("claims %s, want %s", have, want)
				}
			}
		})
	}
	for code := range grantRejects {
		if !seen[code] {
			t.Errorf("no vector exercises rejection code %s", code)
		}
	}
}
