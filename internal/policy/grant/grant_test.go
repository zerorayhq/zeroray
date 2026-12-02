package grant

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

type vectorFile struct {
	Keys []struct {
		Name         string `json:"name"`
		SeedHex      string `json:"seed_hex"`
		PublicKeyHex string `json:"public_key_hex"`
		KID          string `json:"kid"`
	} `json:"keys"`
	Verifier struct {
		Keys []struct {
			KID       string    `json:"kid"`
			NotBefore time.Time `json:"not_before"`
			NotAfter  time.Time `json:"not_after"`
		} `json:"keys"`
		RayGroup            string   `json:"ray_group"`
		AllowedApplications []string `json:"allowed_applications"`
		RevokedJTIs         []string `json:"revoked_jtis"`
		RevokedScopes       []struct {
			Kind      string    `json:"kind"`
			ID        string    `json:"id"`
			RevokedAt time.Time `json:"revoked_at"`
		} `json:"revoked_scopes"`
	} `json:"verifier"`
	ContextHashes []struct {
		IP        string `json:"ip"`
		UserAgent string `json:"user_agent"`
		Ctx       string `json:"ctx"`
	} `json:"context_hashes"`
	Cases         []vectorCase `json:"cases"`
	DegradedCases []vectorCase `json:"degraded_cases"`
}

type vectorCase struct {
	Name     string    `json:"name"`
	Token    string    `json:"token"`
	Now      time.Time `json:"now"`
	Expected string    `json:"expected"`
	// Grace and ConfigIssuedAt describe the verifier of a degraded case
	// (section 2.3): whether its role may use grace, and for a ray
	// the issued_at of its newest signed configuration.
	Grace          bool       `json:"grace"`
	Ray            bool       `json:"ray"`
	ConfigIssuedAt *time.Time `json:"config_issued_at"`
	Claims         *struct {
		JTI   string    `json:"jti"`
		SID   string    `json:"sid"`
		Sub   string    `json:"sub"`
		App   string    `json:"app"`
		CG    string    `json:"cg"`
		IAT   time.Time `json:"iat"`
		EXP   time.Time `json:"exp"`
		Ctx   string    `json:"ctx"`
		Flags Flags     `json:"flags"`
		DGR   *int      `json:"dgr"`
	} `json:"claims"`
}

func loadVectors(t *testing.T) *vectorFile {
	t.Helper()
	data, err := os.ReadFile("../../../api/spec/testdata/access-grant/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f vectorFile
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	return &f
}

func vectorVerifier(t *testing.T, f *vectorFile) *Verifier {
	t.Helper()
	pubs := map[string]ed25519.PublicKey{}
	for _, k := range f.Keys {
		b, _ := hex.DecodeString(k.PublicKeyHex)
		pubs[k.KID] = b
		if KeyID(b) != k.KID {
			t.Fatalf("key %s: KeyID %s, want %s", k.Name, KeyID(b), k.KID)
		}
	}
	v := &Verifier{}
	for _, k := range f.Verifier.Keys {
		v.Keys = append(v.Keys, Key{KID: k.KID, Public: pubs[k.KID], NotBefore: k.NotBefore, NotAfter: k.NotAfter})
	}
	allowed := map[string]bool{}
	for _, a := range f.Verifier.AllowedApplications {
		allowed[a] = true
	}
	v.ExpectedGroup = func(app string) (string, bool) { return f.Verifier.RayGroup, allowed[app] }
	r := &MemoryRevocations{JTIs: map[string]bool{}, Sessions: map[string]bool{}, Users: map[string]time.Time{}, Applications: map[string]time.Time{}}
	for _, j := range f.Verifier.RevokedJTIs {
		r.JTIs[j] = true
	}
	for _, s := range f.Verifier.RevokedScopes {
		switch s.Kind {
		case "session":
			r.Sessions[s.ID] = true
		case "user":
			r.Users[s.ID] = s.RevokedAt
		case "application":
			r.Applications[s.ID] = s.RevokedAt
		}
	}
	v.Revocations = r
	return v
}

// TestVectors verifies every IF-5 test vector in Go, including expired,
// wrong-application and wrong-key grants (NFR-SEC-03, FR-POL-04).
func TestVectors(t *testing.T) {
	f := loadVectors(t)
	v := vectorVerifier(t, f)
	if len(f.Cases) < 26 {
		t.Fatalf("only %d cases", len(f.Cases))
	}
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) { checkCase(t, v, c) })
	}
}

// TestDegradedVectors_NFR_HA_02 verifies the degraded_cases of the IF-5 vectors: the
// grace period boundaries, verifiers that may not use grace, a ray
// with a configuration newer than exp, grants without or with zero dgr,
// revocations inside the grace period and malformed dgr values (section
// 2.3, ADR-0042; NFR-HA-02, NFR-SEC-03).
func TestDegradedVectors_NFR_HA_02(t *testing.T) {
	f := loadVectors(t)
	if len(f.DegradedCases) < 18 {
		t.Fatalf("only %d degraded cases", len(f.DegradedCases))
	}
	for _, c := range f.DegradedCases {
		t.Run(c.Name, func(t *testing.T) {
			v := vectorVerifier(t, f)
			if c.Grace {
				v.AllowGrace = func(cl *Claims) bool {
					// A ray may use grace only while its newest signed
					// configuration was issued at or before exp; without any
					// configuration it may not. A data plane that cannot reach
					// the control plane may.
					if c.Ray || c.ConfigIssuedAt != nil {
						return c.ConfigIssuedAt != nil && !c.ConfigIssuedAt.After(cl.EXP)
					}
					return true
				}
			}
			claims := checkCase(t, v, c)
			if claims != nil {
				inGrace := c.Now.After(claims.EXP.Add(Skew))
				if claims.Grace != inGrace {
					t.Errorf("Grace = %v, want %v", claims.Grace, inGrace)
				}
			}
		})
	}
}

// checkCase verifies one vector and returns the claims of a valid one.
func checkCase(t *testing.T, v *Verifier, c vectorCase) *Claims {
	t.Helper()
	claims, err := v.Verify(c.Token, c.Now)
	if c.Expected == "valid" {
		if err != nil {
			t.Fatalf("rejected: %v", err)
		}
		if w := c.Claims; w != nil {
			if claims.JTI != w.JTI || claims.SID != w.SID || claims.Sub != w.Sub || claims.App != w.App ||
				claims.CG != w.CG || !claims.IAT.Equal(w.IAT) || !claims.EXP.Equal(w.EXP) || claims.Ctx != w.Ctx || claims.Flags != w.Flags {
				t.Errorf("claims %+v, want %+v", claims, w)
			}
			if (w.DGR == nil) != (claims.DGR == nil) || (w.DGR != nil && *claims.DGR != time.Duration(*w.DGR)*time.Second) {
				t.Errorf("dgr %v, want %v", claims.DGR, w.DGR)
			}
		}
		return claims
	}
	var re *RejectError
	if !errors.As(err, &re) || re.Code != c.Expected {
		t.Fatalf("got %v, want %s", err, c.Expected)
	}
	return nil
}

// TestIssueReproducesVector checks that the issuer writes the exact bytes of
// the specification: issuing the claims of the "valid" vector with the
// "current" test key yields the vector token (NFR-SEC-03).
func TestIssueReproducesVector(t *testing.T) {
	f := loadVectors(t)
	seed := sha256.Sum256([]byte("zeroray TEST-ONLY access-grant key: current"))
	if hex.EncodeToString(seed[:]) != f.Keys[0].SeedHex {
		t.Fatal("seed derivation differs from the vector file")
	}
	s := Ed25519Signer{Key: ed25519.NewKeyFromSeed(seed[:])}
	found := 0
	for _, c := range append(f.Cases, f.DegradedCases...) {
		// "valid" has no dgr; "grace_live" carries dgr 300 (ADR-0042).
		if c.Name != "valid" && c.Name != "grace_live" {
			continue
		}
		found++
		w := c.Claims
		cl := Claims{JTI: w.JTI, SID: w.SID, Sub: w.Sub, App: w.App, CG: w.CG, IAT: w.IAT, EXP: w.EXP, Ctx: w.Ctx, Flags: w.Flags}
		if w.DGR != nil {
			d := time.Duration(*w.DGR) * time.Second
			cl.DGR = &d
		}
		tok, err := Issue(context.Background(), s, cl)
		if err != nil {
			t.Fatal(err)
		}
		if tok != c.Token {
			t.Fatalf("%s: issued\n%s\nwant\n%s", c.Name, tok, c.Token)
		}
	}
	if found != 2 {
		t.Fatalf("found %d of the 2 issuer cases", found)
	}
}

func TestContextHashVectors(t *testing.T) {
	f := loadVectors(t)
	for _, c := range f.ContextHashes {
		got, err := ContextHash(c.IP, c.UserAgent)
		if err != nil || got != c.Ctx {
			t.Errorf("ctx(%q, %q) = %q, %v; want %q", c.IP, c.UserAgent, got, err, c.Ctx)
		}
	}
	if _, err := ContextHash("not-an-ip", ""); err == nil {
		t.Error("invalid IP accepted")
	}
}

// TestIssueRejectsBadClaims keeps the issuer from minting tokens verifiers
// would refuse.
func TestIssueRejectsBadClaims(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	s := Ed25519Signer{Key: priv}
	now := time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC)
	ok := Claims{
		JTI: "0193a6f0-0000-7000-8000-000000000001", SID: "0193a6f0-0000-7000-8000-00000000d001",
		Sub: "0193a6f0-0000-7000-8000-00000000e001", App: "0193a6f0-0000-7000-8000-00000000a001",
		CG: "0193a6f0-0000-7000-8000-00000000c001", IAT: now, EXP: now.Add(Lifetime),
		Ctx: strings.Repeat("A", 43),
	}
	if _, err := Issue(context.Background(), s, ok); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*Claims){
		"too long":     func(c *Claims) { c.EXP = c.IAT.Add(Lifetime + time.Second) },
		"no life":      func(c *Claims) { c.EXP = c.IAT },
		"bad jti":      func(c *Claims) { c.JTI = "x" },
		"bad ctx":      func(c *Claims) { c.Ctx = "short" },
		"dgr too long": func(c *Claims) { d := MaxDegradedGrace + time.Second; c.DGR = &d },
		"dgr negative": func(c *Claims) { d := -time.Second; c.DGR = &d },
		"dgr fraction": func(c *Claims) { d := 1500 * time.Millisecond; c.DGR = &d },
	} {
		c := ok
		mut(&c)
		if _, err := Issue(context.Background(), s, c); err == nil {
			t.Errorf("%s: issued", name)
		}
	}
}

// TestFooterTrailingData: a correctly signed grant whose footer has data
// after the JSON object, such as {"kid":"..."}} or {"kid":"..."}], a
// member name other than exactly "kid" ({"KID":...}), a duplicate kid
// member or any other member is malformed (IF-5 section 1.1), so every verifier, including one that reads the footer with
// json.Unmarshal, sees the same key ID; trailing white space is accepted
// like json.Unmarshal accepts it (IF-5 step 2, NFR-SEC-03).
func TestFooterTrailingData(t *testing.T) {
	seed := sha256.Sum256([]byte("zeroray TEST-ONLY footer test key"))
	s := Ed25519Signer{Key: ed25519.NewKeyFromSeed(seed[:])}
	kid := s.KeyID()
	now := time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC)
	id := "0193a6f0-0000-7000-8000-000000000001"
	ctxHash, err := ContextHash("198.51.100.23", "test")
	if err != nil {
		t.Fatal(err)
	}
	payload, err := Payload(Claims{JTI: id, SID: id, Sub: id, App: id, CG: id, IAT: now, EXP: now.Add(Lifetime), Ctx: ctxHash})
	if err != nil {
		t.Fatal(err)
	}
	token := func(footer string) string {
		sig := ed25519.Sign(s.Key, pae([]byte(Header), payload, []byte(footer), []byte(ImplicitAssertion)))
		return Header + b64.EncodeToString(append(append([]byte(nil), payload...), sig...)) + "." + b64.EncodeToString([]byte(footer))
	}
	v := &Verifier{
		Keys:          []Key{{KID: kid, Public: s.Key.Public().(ed25519.PublicKey), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}},
		ExpectedGroup: func(app string) (string, bool) { return id, app == id },
	}
	good := `{"kid":"` + kid + `"}`
	for _, f := range []string{good, good + " \n"} {
		if _, err := v.Verify(token(f), now); err != nil {
			t.Fatalf("footer %q: %v", f, err)
		}
	}
	bad := []string{
		good + "}", good + "]", good + `{"kid":"x"}`, good + " x", good + ",",
		`{"KID":"` + kid + `"}`, `{"Kid":"` + kid + `"}`, // exact member name only
		`{"kid":"x","kid":"` + kid + `"}`, `{"kid":"` + kid + `","kid":"x"}`, // no duplicate members
		`{"kid":"` + kid + `","alg":"EdDSA"}`, `{"kid":""}`, `{"kid":1}`, `["kid"]`, `{}`,
	}
	for _, f := range bad {
		var re *RejectError
		if _, err := v.Verify(token(f), now); !errors.As(err, &re) || re.Code != CodeMalformed {
			t.Fatalf("footer %q: %v, want %s", f, err, CodeMalformed)
		}
	}
}
