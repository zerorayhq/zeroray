package edge

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/policy/grant"
)

// grantVectors is the part of the IF-5 test vectors the data plane needs.
type grantVectors struct {
	Keys []struct {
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
	Cases         []grantVector `json:"cases"`
	DegradedCases []grantVector `json:"degraded_cases"`
}

type grantVector struct {
	Name           string     `json:"name"`
	Token          string     `json:"token"`
	Now            time.Time  `json:"now"`
	Expected       string     `json:"expected"`
	Grace          bool       `json:"grace"`
	Ray            bool       `json:"ray"`
	ConfigIssuedAt *time.Time `json:"config_issued_at"`
	Claims         *struct {
		JTI string `json:"jti"`
	} `json:"claims"`
}

// vectorPEP is a PEP whose keys, allow-list and revocations are those of
// the vectors' verifier; revocations arrive through ApplyRevocations, the
// way WatchRevocations delivers them.
func vectorPEP(t *testing.T) (*PEP, *grantVectors) {
	t.Helper()
	data, err := os.ReadFile("../../../api/spec/testdata/access-grant/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f grantVectors
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	pubs := map[string]ed25519.PublicKey{}
	for _, k := range f.Keys {
		b, err := hex.DecodeString(k.PublicKeyHex)
		if err != nil {
			t.Fatal(err)
		}
		pubs[k.KID] = b
	}
	var keys []grant.Key
	for _, k := range f.Verifier.Keys {
		keys = append(keys, grant.Key{KID: k.KID, Public: pubs[k.KID], NotBefore: k.NotBefore, NotAfter: k.NotAfter})
	}
	allowed := map[string]bool{}
	for _, a := range f.Verifier.AllowedApplications {
		allowed[a] = true
	}
	at := time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC)
	p := &PEP{
		now:           func() time.Time { return at },
		Keys:          func() []grant.Key { return keys },
		ExpectedGroup: func(app string) (string, bool) { return f.Verifier.RayGroup, allowed[app] },
	}
	keep := timestamppb.New(at.Add(24 * time.Hour))
	var revs []*edgev1.Revocation
	for _, j := range f.Verifier.RevokedJTIs {
		revs = append(revs, &edgev1.Revocation{Target: &edgev1.Revocation_GrantJti{GrantJti: j}, RevokedAt: timestamppb.New(at), KeepUntil: keep})
	}
	for _, s := range f.Verifier.RevokedScopes {
		r := &edgev1.Revocation{RevokedAt: timestamppb.New(s.RevokedAt), KeepUntil: keep}
		switch s.Kind {
		case "session":
			r.Target, r.SessionId = &edgev1.Revocation_SessionTokenSha256{SessionTokenSha256: make([]byte, 32)}, s.ID
		case "user":
			r.Target = &edgev1.Revocation_UserId{UserId: s.ID}
		case "application":
			r.Target = &edgev1.Revocation_ApplicationId{ApplicationId: s.ID}
		default:
			t.Fatalf("unknown revocation scope %q", s.Kind)
		}
		revs = append(revs, r)
	}
	p.ApplyRevocations(revs)
	return p, &f
}

func checkGrantVector(t *testing.T, p *PEP, c grantVector, allowGrace func(*grant.Claims) bool) {
	t.Helper()
	claims, err := p.verifyGrant(c.Token, c.Now, allowGrace)
	if c.Expected == "valid" {
		if err != nil {
			t.Fatalf("rejected: %v", err)
		}
		if c.Claims != nil && claims.JTI != c.Claims.JTI {
			t.Fatalf("jti %s, want %s", claims.JTI, c.Claims.JTI)
		}
		if inGrace := c.Now.After(claims.EXP.Add(grant.Skew)); claims.Grace != inGrace {
			t.Fatalf("Grace = %v, want %v", claims.Grace, inGrace)
		}
		return
	}
	var re *grant.RejectError
	if !errors.As(err, &re) || re.Code != c.Expected {
		t.Fatalf("got %v, want %s", err, c.Expected)
	}
}

// TestGrantVectorsDataPlane runs every IF-5 test vector through the data
// plane's grant verification (access-grant.md section 3, data plane use):
// the PEP's keys, allow-list and WatchRevocations revocations, without
// grace (NFR-SEC-03, FR-POL-04).
func TestGrantVectorsDataPlane(t *testing.T) {
	p, f := vectorPEP(t)
	if len(f.Cases) < 26 {
		t.Fatalf("only %d cases", len(f.Cases))
	}
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) { checkGrantVector(t, p, c, nil) })
	}
}

// TestDegradedGrantVectorsDataPlane runs the degraded_cases of the IF-5
// vectors through the data plane's grant verification (section 2.3,
// ADR-0042; NFR-HA-02). The vector's verifier role decides whether grace
// may be used, standing in for "the control plane is unreachable". Cases
// for a ray verifier are evaluated with ray semantics: grace
// only with a newest signed configuration issued at or before exp, never
// without a configuration time.
func TestDegradedGrantVectorsDataPlane(t *testing.T) {
	p, f := vectorPEP(t)
	if len(f.DegradedCases) < 18 {
		t.Fatalf("only %d degraded cases", len(f.DegradedCases))
	}
	for _, c := range f.DegradedCases {
		t.Run(c.Name, func(t *testing.T) {
			var allow func(*grant.Claims) bool
			switch {
			case c.Grace && (c.Ray || c.ConfigIssuedAt != nil):
				// A configuration time only makes sense for a ray.
				allow = func(cl *grant.Claims) bool { return c.ConfigIssuedAt != nil && !c.ConfigIssuedAt.After(cl.EXP) }
			case c.Grace:
				allow = func(*grant.Claims) bool { return true }
			}
			checkGrantVector(t, p, c, allow)
		})
	}
}
