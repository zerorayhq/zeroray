package raytrust_test

import (
	"crypto/x509"
	"encoding/json"
	"strings"
	"testing"
	"time"

	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/contracttest"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	"github.com/zerorayhq/zeroray/internal/contracts/raytrust"
)

// TestReferencePassesRayTrustSuite runs the ADR-0094 conformance suite
// against the reference rules (FR-CON-02, FR-CON-05, NFR-SEC-03).
func TestReferencePassesRayTrustSuite_NFR_SEC_03_FR_CRT_05(t *testing.T) {
	contracttest.RunRayTrust(t, contracttest.ReferenceRayTrust())
}

func TestParseFingerprints_FR_CON_02(t *testing.T) {
	a := strings.Repeat("ab", 32)
	b := strings.Repeat("0C", 32)
	got, err := raytrust.ParseFingerprints(a + ",\u00a0" + b + "\r\n" + a)
	if err != nil || len(got) != 2 || got[0] != a || got[1] != strings.ToLower(b) {
		t.Fatalf("got %v, %v", got, err)
	}
	if got, err := raytrust.ParseFingerprints(""); err != nil || len(got) != 0 {
		t.Fatalf("empty: %v, %v", got, err)
	}
	for _, bad := range []string{"abc", strings.Repeat("zz", 32), a + "," + b + "," + strings.Repeat("11", 32)} {
		if _, err := raytrust.ParseFingerprints(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// TestAnchorsJSONRoundTrip checks that persisted anchors keep the applied
// rotation state, so phases only move forward after a restart (FR-CON-02).
func TestAnchorsJSONRoundTrip_FR_CON_02(t *testing.T) {
	now := time.Now()
	ca, next := fakes.NewComponentCA(t, "A"), fakes.NewComponentCA(t, "B")
	a, err := raytrust.NewAnchors([]*x509.Certificate{ca.Root}).ApplyRootRotation(ca.RootRotation(next, tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_PUBLISHED, now), now)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	var back raytrust.Anchors
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if !back.Has(next.Fingerprint()) || back.Applied[next.Fingerprint()].Phase != tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_PUBLISHED {
		t.Fatalf("round trip lost state: %s", raw)
	}
	if _, err := back.ApplyRootRotation(ca.RootRotation(next, tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_PUBLISHED, now), now); err == nil {
		t.Fatal("replay accepted after the round trip")
	}
}
