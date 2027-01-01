package agent_test

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
	"time"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/ray/agent"
	"github.com/zerorayhq/zeroray/internal/ray/agent/agenttest"
)

// apply applies root rotations to the harness state and fails on any error
// except a stale entry.
func apply(t *testing.T, st *agent.State, ms ...*commonv1.SignedMessage) {
	t.Helper()
	if _, errs := st.ApplyRootRotations(ms, time.Now()); len(errs) > 0 {
		t.Fatalf("apply root rotations: %v", errs)
	}
}

func switchPending(st *agent.State) string {
	root, _ := st.RootSwitch()
	return root
}

func woken(st *agent.State) bool {
	select {
	case <-st.RootSwitched():
		return true
	default:
		return false
	}
}

// TestRootSwitchRecorded_FR_CRT_05 covers the trigger of the early renewal
// after a root switch (FR-CRT-05, ADR-0095): applying a SWITCHED whose new
// root is not the root of the ray's certificate records the switch,
// persisted and with a wake-up, emergency or not; a PUBLISHED does not, a
// repeated or re-signed SWITCHED does not record it again once cleared,
// and clearing another root leaves it pending.
func TestRootSwitchRecorded_FR_CRT_05(t *testing.T) {
	for _, emergency := range []bool{false, true} {
		name := "planned"
		if emergency {
			name = "emergency"
		}
		t.Run(name, func(t *testing.T) {
			h := enrolledHarness(t)
			next := agenttest.NewPKI(t)
			at := time.Now().Add(-time.Minute)
			apply(t, h.state, h.pki.RootRotation(t, next, published, at.Add(-time.Hour), h.pki))
			if root := switchPending(h.state); root != "" || woken(h.state) {
				t.Fatalf("PUBLISHED recorded a root switch to %q", root)
			}
			sw := h.pki.RootRotation(t, next, switched, at, h.pki)
			if emergency {
				sw = h.pki.EmergencySwitch(t, next, at, h.pki)
			}
			apply(t, h.state, sw)
			if root := switchPending(h.state); root != next.Fingerprint() {
				t.Fatalf("pending root switch %q, want the new root %s", root, next.Fingerprint())
			}
			if !woken(h.state) {
				t.Fatal("RootSwitched not woken")
			}
			if got := h.state.CertificateRoot(); got != h.pki.Fingerprint() {
				t.Fatalf("certificate root %q, want the enrollment root", got)
			}

			// Persisted: a restarted ray still renews early.
			st2, err := agent.OpenState(h.state.Dir)
			if err != nil {
				t.Fatal(err)
			}
			if err := st2.Load(); err != nil {
				t.Fatal(err)
			}
			if root := switchPending(st2); root != next.Fingerprint() {
				t.Fatalf("after a restart the pending root switch is %q", root)
			}

			h.state.ClearRootSwitch(agenttest.NewPKI(t).Fingerprint())
			if switchPending(h.state) == "" {
				t.Fatal("clearing another root cleared the pending switch")
			}
			h.state.ClearRootSwitch(next.Fingerprint())
			if root := switchPending(h.state); root != "" {
				t.Fatalf("still pending after clearing: %q", root)
			}
			if _, err := os.Stat(filepath.Join(h.state.Dir, "root-switch.json")); !os.IsNotExist(err) {
				t.Fatalf("root-switch.json after clearing: %v", err)
			}
			// The same phase again, re-signed later: no new switch.
			apply(t, h.state, h.pki.RootRotation(t, next, switched, at.Add(time.Minute), h.pki))
			if root := switchPending(h.state); root != "" {
				t.Fatalf("a re-signed SWITCHED recorded a switch again to %q", root)
			}
		})
	}
}

// TestRootSwitchToOwnRoot_FR_CRT_05 covers a switch to the root the ray's
// certificate already comes from, as after a renewal during the publish
// window from a root that signs early: nothing is recorded (FR-CRT-05).
func TestRootSwitchToOwnRoot_FR_CRT_05(t *testing.T) {
	h := enrolledHarness(t)
	next := agenttest.NewPKI(t)
	at := time.Now().Add(-time.Minute)
	apply(t, h.state, h.pki.RootRotation(t, next, published, at.Add(-time.Hour), h.pki))
	h.enroll.SetRogueIssuer(next)
	defer h.enroll.SetRogueIssuer(nil)
	if err := h.enroller().Renew(t.Context(), h.state, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := h.state.CertificateRoot(); got != next.Fingerprint() {
		t.Fatalf("certificate root %q, want the new root", got)
	}
	apply(t, h.state, h.pki.RootRotation(t, next, switched, at, h.pki))
	if root := switchPending(h.state); root != "" || woken(h.state) {
		t.Fatalf("a switch to the certificate's own root was recorded: %q", root)
	}
}

// TestRootSwitchFirstSeenRetired_FR_CRT_05 covers a ray that missed the
// SWITCHED and first applies the RETIRED of the rotation, which drops the
// root of its certificate: the switch is recorded (FR-CRT-05).
func TestRootSwitchFirstSeenRetired_FR_CRT_05(t *testing.T) {
	h := enrolledHarness(t)
	next := agenttest.NewPKI(t)
	at := time.Now().Add(-time.Minute)
	apply(t, h.state, h.pki.RootRotation(t, next, published, at.Add(-time.Hour), h.pki))
	keep := sha256.Sum256(next.CA.Cert.Raw)
	retired := h.pki.RootRotation(t, next, tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_RETIRED, at, next, keep[:])
	apply(t, h.state, retired)
	if root := switchPending(h.state); root != next.Fingerprint() {
		t.Fatalf("pending root switch %q after a first-seen RETIRED, want %s", root, next.Fingerprint())
	}
}

// TestEnrollmentClearsRootSwitch_FR_CRT_05: a new enrollment issues from
// the current root, so a recorded switch of the earlier identity goes.
func TestEnrollmentClearsRootSwitch_FR_CRT_05(t *testing.T) {
	h := enrolledHarness(t)
	next := agenttest.NewPKI(t)
	at := time.Now().Add(-time.Minute)
	apply(t, h.state, h.pki.RootRotation(t, next, published, at.Add(-time.Hour), h.pki), h.pki.RootRotation(t, next, switched, at, h.pki))
	if switchPending(h.state) == "" {
		t.Fatal("no switch recorded")
	}
	h.enroll.AddToken("oset_TESTONLY_token_1111111111111111111111")
	if err := h.enroller().Enroll(t.Context(), "oset_TESTONLY_token_1111111111111111111111", h.state, time.Now()); err != nil {
		t.Fatal(err)
	}
	if root := switchPending(h.state); root != "" {
		t.Fatalf("switch %q still pending after a new enrollment", root)
	}
	if _, err := os.Stat(filepath.Join(h.state.Dir, "root-switch.json")); !os.IsNotExist(err) {
		t.Fatalf("root-switch.json after a new enrollment: %v", err)
	}
}
