package agent_test

import (
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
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

// switchPending returns the recorded roots, joined, or "".
func switchPending(st *agent.State) string {
	sw, ok := st.RootSwitchPending()
	if !ok {
		return ""
	}
	return strings.Join(sw.Roots, ",")
}

func woken(st *agent.State) bool {
	select {
	case <-st.TrustChanged():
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
			if root := switchPending(h.state); root != "" {
				t.Fatalf("PUBLISHED recorded a root switch to %q", root)
			}
			_ = woken(h.state) // the anchors changed
			msg := h.pki.RootRotation(t, next, switched, at, h.pki)
			if emergency {
				msg = h.pki.EmergencySwitch(t, next, at, h.pki)
			}
			apply(t, h.state, msg)
			if root := switchPending(h.state); root != next.Fingerprint() {
				t.Fatalf("pending root switch %q, want the new root %s", root, next.Fingerprint())
			}
			if !woken(h.state) {
				t.Fatal("TrustChanged not woken")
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

			sw, _ := h.state.RootSwitchPending()
			h.state.ClearRootSwitch(sw.Gen + 1)
			if switchPending(h.state) == "" {
				t.Fatal("clearing another generation cleared the pending switch")
			}
			h.state.ClearRootSwitch(sw.Gen)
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
	if root := switchPending(h.state); root != "" {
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

// TestRootSwitchMerged_FR_CRT_05 covers switches recorded while one is
// pending (FR-CRT-05, ADR-0095): the roots are added, the due time drawn
// at the first switch stays (also after a restart), and clearing the
// generation taken before the second switch, as a renewal that was in
// flight during it does, leaves the switch pending. Roots switched to in
// one update are all recorded, whatever their issued_at order.
func TestRootSwitchMerged_FR_CRT_05(t *testing.T) {
	h := enrolledHarness(t)
	h.state.SwitchDelay = func() time.Duration { return time.Hour }
	n1, n2, n3 := agenttest.NewPKI(t), agenttest.NewPKI(t), agenttest.NewPKI(t)
	at := time.Now().Add(-10 * time.Minute)
	apply(t, h.state, h.pki.RootRotation(t, n1, switched, at, h.pki))
	first, ok := h.state.RootSwitchPending()
	if !ok || !first.Has(n1.Fingerprint()) {
		t.Fatalf("first switch %+v", first)
	}
	if d := time.Until(first.DueAt); d < 50*time.Minute || d > time.Hour {
		t.Fatalf("due in %s, want the drawn delay of 1h", d)
	}
	h.state.SwitchDelay = func() time.Duration { return 0 }
	// Two roots in one update, the later one issued first.
	apply(t, h.state, h.pki.RootRotation(t, n3, switched, at.Add(2*time.Minute), h.pki), h.pki.RootRotation(t, n2, switched, at.Add(time.Minute), h.pki))
	merged, _ := h.state.RootSwitchPending()
	if !merged.Has(n1.Fingerprint()) || !merged.Has(n2.Fingerprint()) || !merged.Has(n3.Fingerprint()) {
		t.Fatalf("merged roots %v, want all three", merged.Roots)
	}
	if !merged.DueAt.Equal(first.DueAt) || !merged.SeenAt.Equal(first.SeenAt) {
		t.Fatalf("a later switch moved the due time from %s to %s", first.DueAt, merged.DueAt)
	}
	if merged.Gen == first.Gen {
		t.Fatal("generation not advanced by the merge")
	}
	h.state.ClearRootSwitch(first.Gen)
	if _, ok := h.state.RootSwitchPending(); !ok {
		t.Fatal("clearing the generation of an in-flight renewal dropped a later switch")
	}
	st2, _ := agent.OpenState(h.state.Dir)
	if err := st2.Load(); err != nil {
		t.Fatal(err)
	}
	if got, ok := st2.RootSwitchPending(); !ok || !got.DueAt.Equal(first.DueAt) {
		t.Fatalf("after a restart %+v, want the due time %s kept", got, first.DueAt)
	}
	mode(t, filepath.Join(h.state.Dir, "root-switch.json"))
}

// mode checks that path has mode 0600.
func mode(t *testing.T, path string) {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("%s has mode %v, want 0600", filepath.Base(path), fi.Mode().Perm())
	}
}

// TestRootSwitchUnreadableRecord_FR_CRT_05: a damaged or unreadable
// root-switch.json does not block the start; it counts as a switch to
// unknown roots that is due now, and Load notes it for the log.
func TestRootSwitchUnreadableRecord_FR_CRT_05(t *testing.T) {
	for name, spoil := range map[string]func(path string) error{
		"damaged":    func(p string) error { return os.WriteFile(p, []byte("{"), 0o600) },
		"unreadable": func(p string) error { return os.Mkdir(p, 0o700) },
	} {
		t.Run(name, func(t *testing.T) {
			h := enrolledHarness(t)
			if err := spoil(filepath.Join(h.state.Dir, "root-switch.json")); err != nil {
				t.Fatal(err)
			}
			st, _ := agent.OpenState(h.state.Dir)
			if err := st.Load(); err != nil {
				t.Fatalf("Load: %v", err)
			}
			sw, ok := st.RootSwitchPending()
			if !ok || time.Until(sw.DueAt) > 0 {
				t.Fatalf("switch %+v, want one due now", sw)
			}
			if n := st.Notes(); len(n) != 1 || !strings.Contains(n[0], "root-switch.json") {
				t.Fatalf("notes %v", n)
			} else if wantByHand := name == "unreadable"; strings.Contains(n[0], "remove it by hand") != wantByHand {
				t.Fatalf("note %q: want a remove-by-hand hint: %v", n[0], wantByHand)
			}
			st.ClearRootSwitch(sw.Gen)
			if _, ok := st.RootSwitchPending(); ok {
				t.Fatal("not cleared")
			}
		})
	}
}

// TestPendingRenewal_FR_CRT_05 covers a renewal that the control plane
// answered from a root the ray does not hold yet, as when its regular
// renewal falls between rotate-ca -emergency and the TrustUpdate: the
// certificate and its keys are kept (mode 0600, across a restart) instead
// of being discarded, since the previous certificate is superseded, and
// adopted once the signed SWITCHED adds the root (FR-CRT-05, NFR-SEC-03).
func TestPendingRenewal_FR_CRT_05(t *testing.T) {
	h := enrolledHarness(t)
	next := agenttest.NewPKI(t)
	h.enroll.SetRogueIssuer(next)
	defer h.enroll.SetRogueIssuer(nil)
	err := h.enroller().Renew(t.Context(), h.state, time.Now())
	if !errors.Is(err, agent.ErrRenewalPending) || !errors.Is(err, agent.ErrUntrustedCertificate) {
		t.Fatalf("renewal from an unknown root: %v, want ErrRenewalPending", err)
	}
	if !h.state.HasPendingRenewal() || h.state.CertificateRoot() != h.pki.Fingerprint() {
		t.Fatal("the renewal was not kept, or it replaced the certificate")
	}
	mode(t, filepath.Join(h.state.Dir, "renewal-pending.json"))

	st, _ := agent.OpenState(h.state.Dir)
	if err := st.Load(); err != nil {
		t.Fatal(err)
	}
	if !st.HasPendingRenewal() {
		t.Fatal("the pending renewal did not survive a restart")
	}
	if ok, err := st.AdoptPendingRenewal(time.Now()); ok || err != nil {
		t.Fatalf("adopted before its root was added: %v %v", ok, err)
	}
	apply(t, st, h.pki.RootRotation(t, next, switched, time.Now().Add(-time.Minute), h.pki))
	if ok, err := st.AdoptPendingRenewal(time.Now()); !ok || err != nil {
		t.Fatalf("not adopted after the switch: %v %v", ok, err)
	}
	if got := st.CertificateRoot(); got != next.Fingerprint() {
		t.Fatalf("certificate root %q, want the new root", got)
	}
	if st.HasPendingRenewal() {
		t.Fatal("still pending after adoption")
	}
	if _, err := os.Stat(filepath.Join(h.state.Dir, "renewal-pending.json")); !os.IsNotExist(err) {
		t.Fatalf("renewal-pending.json after adoption: %v", err)
	}
}

// TestPendingRenewalDamaged_FR_CRT_05: a damaged renewal-pending.json is
// dropped and noted; it does not block the start.
func TestPendingRenewalDamaged_FR_CRT_05(t *testing.T) {
	h := enrolledHarness(t)
	if err := os.WriteFile(filepath.Join(h.state.Dir, "renewal-pending.json"), []byte(`{"key_pem":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	st, _ := agent.OpenState(h.state.Dir)
	if err := st.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if st.HasPendingRenewal() {
		t.Fatal("damaged pending renewal kept")
	}
	if n := st.Notes(); len(n) != 1 || !strings.Contains(n[0], "renewal-pending.json") {
		t.Fatalf("notes %v", n)
	}
}

// TestPendingRenewalNotAdoptedByForgedRotation_FR_CRT_05: a kept renewal
// is adopted only after a signed rotation from a held root adds its root.
// An unsigned rotation, one signed by an unknown key and one from an
// unknown root never lead to adoption (FR-CRT-05, NFR-SEC-03).
func TestPendingRenewalNotAdoptedByForgedRotation_FR_CRT_05(t *testing.T) {
	h := enrolledHarness(t)
	next := agenttest.NewPKI(t)
	h.enroll.SetRogueIssuer(next)
	defer h.enroll.SetRogueIssuer(nil)
	if err := h.enroller().Renew(t.Context(), h.state, time.Now()); !errors.Is(err, agent.ErrRenewalPending) {
		t.Fatalf("renewal from an unknown root: %v, want ErrRenewalPending", err)
	}
	other := agenttest.NewPKI(t)
	unsigned := h.pki.RootRotation(t, next, switched, time.Now().Add(-time.Minute), h.pki)
	unsigned.Signature = nil
	for name, msg := range map[string]*commonv1.SignedMessage{
		"unsigned":          unsigned,
		"unknown signer":    h.pki.RootRotation(t, next, switched, time.Now().Add(-time.Minute), next),
		"from unknown root": other.RootRotation(t, next, switched, time.Now().Add(-time.Minute), other),
	} {
		t.Run(name, func(t *testing.T) {
			if _, errs := h.state.ApplyRootRotations([]*commonv1.SignedMessage{msg}, time.Now()); len(errs) == 0 {
				t.Fatal("rotation applied")
			}
			if ok, err := h.state.AdoptPendingRenewal(time.Now()); ok || err != nil {
				t.Fatalf("adopted: %v %v", ok, err)
			}
			if !h.state.HasPendingRenewal() || h.state.CertificateRoot() != h.pki.Fingerprint() {
				t.Fatal("pending renewal lost or certificate replaced")
			}
		})
	}
}

// TestPendingRenewalExpiredDropped_FR_CRT_05: a kept renewal whose
// certificate expired before its root was added is dropped, with its key.
func TestPendingRenewalExpiredDropped_FR_CRT_05(t *testing.T) {
	h := enrolledHarness(t)
	next := agenttest.NewPKI(t)
	h.enroll.SetRogueIssuer(next)
	defer h.enroll.SetRogueIssuer(nil)
	if err := h.enroller().Renew(t.Context(), h.state, time.Now()); !errors.Is(err, agent.ErrRenewalPending) {
		t.Fatalf("renewal from an unknown root: %v, want ErrRenewalPending", err)
	}
	notAfter, ok := h.state.PendingRenewalNotAfter()
	if !ok {
		t.Fatal("no pending renewal")
	}
	adopted, err := h.state.AdoptPendingRenewal(notAfter.Add(time.Second))
	if adopted || !errors.Is(err, agent.ErrPendingDropped) {
		t.Fatalf("expired pending renewal: %v %v, want dropped", adopted, err)
	}
	if h.state.HasPendingRenewal() {
		t.Fatal("still pending")
	}
	if _, err := os.Stat(filepath.Join(h.state.Dir, "renewal-pending.json")); !os.IsNotExist(err) {
		t.Fatalf("renewal-pending.json after the drop: %v", err)
	}
}

// TestPendingRenewalClockBehind_FR_CRT_05: a ray clock up to issueSkew
// behind the CA does not lose a kept renewal. The certificate's NotBefore
// lies two minutes ahead; it is kept, not refused, and adopted after the
// switch like Store would accept it (FR-CRT-05, ADR-0095).
func TestPendingRenewalClockBehind_FR_CRT_05(t *testing.T) {
	h := enrolledHarness(t)
	next := agenttest.NewPKI(t)
	next.NotBeforeAhead = 2 * time.Minute
	h.enroll.SetRogueIssuer(next)
	defer h.enroll.SetRogueIssuer(nil)
	if err := h.enroller().Renew(t.Context(), h.state, time.Now()); !errors.Is(err, agent.ErrRenewalPending) {
		t.Fatalf("renewal with NotBefore ahead: %v, want ErrRenewalPending", err)
	}
	if ok, err := h.state.AdoptPendingRenewal(time.Now()); ok || err != nil {
		t.Fatalf("before the rotation: %v %v, want not adopted and no error", ok, err)
	}
	if !h.state.HasPendingRenewal() {
		t.Fatal("pending renewal dropped before the rotation")
	}
	apply(t, h.state, h.pki.RootRotation(t, next, switched, time.Now().Add(-time.Minute), h.pki))
	if ok, err := h.state.AdoptPendingRenewal(time.Now()); !ok || err != nil {
		t.Fatalf("not adopted with NotBefore two minutes ahead: %v %v", ok, err)
	}
	if got := h.state.CertificateRoot(); got != next.Fingerprint() {
		t.Fatalf("certificate root %q, want the new root", got)
	}
}

// TestPendingRenewalNotPersisted_FR_CRT_05: when renewal-pending.json
// cannot be written, the renewal is still kept in memory, the error says so
// (ErrPendingNotPersisted), and the process can adopt it.
func TestPendingRenewalNotPersisted_FR_CRT_05(t *testing.T) {
	h := enrolledHarness(t)
	if err := os.Mkdir(filepath.Join(h.state.Dir, "renewal-pending.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	next := agenttest.NewPKI(t)
	h.enroll.SetRogueIssuer(next)
	defer h.enroll.SetRogueIssuer(nil)
	err := h.enroller().Renew(t.Context(), h.state, time.Now())
	if !errors.Is(err, agent.ErrRenewalPending) || !errors.Is(err, agent.ErrPendingNotPersisted) {
		t.Fatalf("renewal that cannot be written: %v, want ErrRenewalPending and ErrPendingNotPersisted", err)
	}
	if !h.state.HasPendingRenewal() {
		t.Fatal("renewal lost")
	}
	apply(t, h.state, h.pki.RootRotation(t, next, switched, time.Now().Add(-time.Minute), h.pki))
	if ok, err := h.state.AdoptPendingRenewal(time.Now()); !ok || err != nil {
		t.Fatalf("not adopted: %v %v", ok, err)
	}
}
