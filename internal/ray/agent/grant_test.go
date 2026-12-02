package agent

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
)

type grantVectors struct {
	Keys []struct {
		Name      string `json:"name"`
		PublicKey string `json:"public_key_hex"`
		KID       string `json:"kid"`
	} `json:"keys"`
	Verifier struct {
		Keys []struct {
			KID       string    `json:"kid"`
			NotBefore time.Time `json:"not_before"`
			NotAfter  time.Time `json:"not_after"`
		} `json:"keys"`
		Group   string   `json:"ray_group"`
		Allowed []string `json:"allowed_applications"`
		JTIs    []string `json:"revoked_jtis"`
		Scopes  []struct {
			Kind      string    `json:"kind"`
			ID        string    `json:"id"`
			RevokedAt time.Time `json:"revoked_at"`
		} `json:"revoked_scopes"`
	} `json:"verifier"`
	Cases         []grantVectorCase `json:"cases"`
	DegradedCases []grantVectorCase `json:"degraded_cases"`
}

type grantVectorCase struct {
	Name     string    `json:"name"`
	Token    string    `json:"token"`
	Now      time.Time `json:"now"`
	Expected string    `json:"expected"`
	// Grace, Ray and ConfigIssuedAt are set in degraded_cases
	// (ADR-0042). Ray applies the configuration bound; without
	// ConfigIssuedAt a ray gets no grace.
	Grace          bool       `json:"grace"`
	Ray            bool       `json:"ray"`
	ConfigIssuedAt *time.Time `json:"config_issued_at"`
	Claims         *struct {
		JTI string `json:"jti"`
		App string `json:"app"`
	} `json:"claims"`
}

var vectorCodes = map[string]tunnelv1.StreamRejectCode{
	"valid":                   tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSPECIFIED,
	"malformed":               tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_MALFORMED,
	"invalid_claims":          tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_INVALID_CLAIMS,
	"unknown_key":             tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNKNOWN_KEY,
	"key_not_valid":           tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_KEY_NOT_VALID,
	"bad_signature":           tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_BAD_SIGNATURE,
	"expired":                 tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_EXPIRED,
	"application_not_allowed": tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_APPLICATION_NOT_ALLOWED,
	"revoked":                 tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_REVOKED,
}

// TestGrantVectors_FR_CON_04 runs every IF-5 test vector through the
// ray's grant verifier (FR-CON-04, NFR-SEC-03): signature, key window,
// expiry with skew, application and group binding, jti and scope
// revocations, each with its own StreamRejectCode.
func TestGrantVectors_FR_CON_04(t *testing.T) {
	raw, err := os.ReadFile("../../../api/spec/testdata/access-grant/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v grantVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	pubs := map[string][]byte{}
	for _, k := range v.Keys {
		b, _ := hex.DecodeString(k.PublicKey)
		pubs[k.KID] = b
		if GrantKeyID(b) != k.KID {
			t.Errorf("key %s: GrantKeyID %s, vector %s", k.Name, GrantKeyID(b), k.KID)
		}
	}
	var keys []*commonv1.GrantKey
	for _, k := range v.Verifier.Keys {
		keys = append(keys, &commonv1.GrantKey{KeyId: k.KID, PublicKey: pubs[k.KID], NotBefore: timestamppb.New(k.NotBefore), NotAfter: timestamppb.New(k.NotAfter)})
	}
	allowed := map[string]bool{}
	for _, a := range v.Verifier.Allowed {
		allowed[a] = true
	}
	rl := NewRevocationList()
	rev := &tunnelv1.Revoke{}
	far := timestamppb.New(time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC))
	for _, j := range v.Verifier.JTIs {
		rev.Grants = append(rev.Grants, &tunnelv1.RevokedGrant{Jti: j, KeepUntil: far})
	}
	for _, s := range v.Verifier.Scopes {
		sc := &tunnelv1.RevokedScope{RevokedAt: timestamppb.New(s.RevokedAt), KeepUntil: far}
		switch s.Kind {
		case "session":
			sc.Target = &tunnelv1.RevokedScope_SessionId{SessionId: s.ID}
		case "user":
			sc.Target = &tunnelv1.RevokedScope_UserId{UserId: s.ID}
		case "application":
			sc.Target = &tunnelv1.RevokedScope_ApplicationId{ApplicationId: s.ID}
		}
		rev.Scopes = append(rev.Scopes, sc)
	}
	if err := rl.Apply(rev, time.Date(2026, 11, 23, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	policy := GrantPolicy{Keys: keys, GroupID: v.Verifier.Group, Allowed: func(id string) bool { return allowed[id] }, Revoked: rl.Covers}
	if len(v.Cases) < 26 {
		t.Fatalf("only %d vector cases", len(v.Cases))
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) { runGrantVector(t, c, policy) })
	}
	// Degraded grace (IF-5 section 2.3, ADR-0042, NFR-HA-02): the ray
	// passes the separate list too.
	if len(v.DegradedCases) < 18 {
		t.Fatalf("only %d degraded vector cases", len(v.DegradedCases))
	}
	for _, c := range v.DegradedCases {
		t.Run("degraded/"+c.Name, func(t *testing.T) {
			p := policy
			p.Grace = c.Grace
			// Older vector files mark ray cases only by
			// config_issued_at.
			p.ConfigBound = c.Ray || c.ConfigIssuedAt != nil
			if c.ConfigIssuedAt != nil {
				p.ConfigIssuedAt = *c.ConfigIssuedAt
			}
			runGrantVector(t, c, p)
		})
	}
}

func runGrantVector(t *testing.T, c grantVectorCase, policy GrantPolicy) {
	t.Helper()
	want, ok := vectorCodes[c.Expected]
	if !ok {
		t.Fatalf("unknown expectation %q", c.Expected)
	}
	claims, got := VerifyGrant(c.Token, c.Now, policy)
	if got != want {
		t.Fatalf("code %s, want %s", got, want)
	}
	if c.Claims != nil && got == tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSPECIFIED {
		if claims.JTI != c.Claims.JTI || claims.AppID != c.Claims.App {
			t.Errorf("claims %+v, want jti %s app %s", claims, c.Claims.JTI, c.Claims.App)
		}
	}
}

// TestGrantShape covers NFR-SEC-03 input hardening: oversized and
// malformed tokens are rejected before any decoding work.
func TestGrantShape_NFR_SEC_03(t *testing.T) {
	p := GrantPolicy{Allowed: func(string) bool { return true }, GroupID: "g"}
	for name, tok := range map[string]string{
		"empty":     "",
		"too long":  "v4.public." + strings.Repeat("A", 5000),
		"v2":        "v2.public.AAAA.AAAA",
		"no footer": "v4.public." + strings.Repeat("A", 100),
		"padding":   "v4.public." + strings.Repeat("A", 100) + "=.e30",
		// Footer must be exactly one member "kid" (IF-5 section 1.1).
		"duplicate kid": "v4.public." + strings.Repeat("A", 100) + ".eyJraWQiOiJhIiwia2lkIjoiYiJ9",
		"extra member":  "v4.public." + strings.Repeat("A", 100) + ".eyJraWQiOiJhIiwieCI6MX0",
		"kid not text":  "v4.public." + strings.Repeat("A", 100) + ".eyJraWQiOjF9",
		"trailing data": "v4.public." + strings.Repeat("A", 100) + ".eyJraWQiOiJhIn17fQ",
	} {
		if _, code := VerifyGrant(tok, time.Now(), p); code != tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_MALFORMED {
			t.Errorf("%s: code %s, want MALFORMED", name, code)
		}
	}
}
