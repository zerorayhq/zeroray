package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/platform/app/apptest"
	"github.com/zerorayhq/zeroray/internal/ray/agent"
	"github.com/zerorayhq/zeroray/internal/ray/agent/agenttest"
)

// switchFixture is a data plane stand-in whose control plane can switch to
// a new root, with a ray enrolled from the old one.
type switchFixture struct {
	dp       *dataPlane
	next     *agenttest.PKI
	stateDir string
	env      map[string]string
	p        *apptest.Process
	bundle   *edgev1.TrustBundle
}

func newSwitchFixture(t *testing.T) *switchFixture {
	t.Helper()
	old := rootSwitchJitter
	rootSwitchJitter = 2 * time.Second
	t.Cleanup(func() { rootSwitchJitter = old })
	f := &switchFixture{dp: startDataPlane(t, startEcho(t)), next: agenttest.NewPKI(t)}
	// Before any ray connects: the data plane trusts the new root for
	// tunnels and renewals too, as a trust bundle with both roots makes it.
	f.dp.pki.CA.Pool.AddCert(f.next.CA.Cert)
	f.stateDir = filepath.Join(t.TempDir(), "state")
	f.env = rayEnv(f.dp, f.stateDir)
	return f
}

// start runs the ray and waits until its state is stored and it holds two
// tunnels.
func (f *switchFixture) start(t *testing.T) *agent.State {
	t.Helper()
	f.p = apptest.Start(t, run, f.env)
	st, err := agent.OpenState(f.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "state stored", 10*time.Second, func() bool { return st.Load() == nil })
	g := f.group(st.Identity().RayID)
	f.dp.srv.ApplyConfig(&edgev1.ConfigSnapshot{RayGroups: []*edgev1.RayGroup{g}, TrustBundle: f.bundle})
	waitFor(t, "two tunnels", 15*time.Second, func() bool { return len(f.dp.srv.Tunnels()) == 2 })
	return st
}

func (f *switchFixture) group(rayID string) *edgev1.RayGroup {
	return &edgev1.RayGroup{RayGroupId: f.dp.group, RayConfig: f.dp.signed,
		Rays: []*edgev1.Ray{{RayId: rayID, State: edgev1.RayState_RAY_STATE_ACTIVE}}}
}

// publishSwitch lists the emergency SWITCHED to the new root in the trust
// bundle, which the data plane relays to the ray's tunnels.
func (f *switchFixture) publishSwitch(t *testing.T, rayID string) {
	t.Helper()
	f.bundle = &edgev1.TrustBundle{RayRootRotations: []*commonv1.SignedMessage{
		f.dp.pki.EmergencySwitch(t, f.next, time.Now().Add(-time.Second), f.dp.pki)}}
	f.dp.srv.ApplyConfig(&edgev1.ConfigSnapshot{RayGroups: []*edgev1.RayGroup{f.group(rayID)}, TrustBundle: f.bundle})
}

// certRoot is the root of the certificate stored on disk.
func (f *switchFixture) certRoot() string {
	st, err := agent.OpenState(f.stateDir)
	if err != nil || st.Load() != nil {
		return ""
	}
	return st.CertificateRoot()
}

func (f *switchFixture) noFile(name string) func() bool {
	return func() bool {
		_, err := os.Stat(filepath.Join(f.stateDir, name))
		return os.IsNotExist(err)
	}
}

// TestEarlyRenewalAfterRootSwitch_FR_CRT_05 runs the ray binary through an
// emergency root switch (FR-CRT-05, ADR-0047 decision 7, ADR-0095): once the
// data plane relays the signed SWITCHED, the ray renews long before
// renew_after, within the jitter bound, gets a certificate from the new
// root, clears the record and does not renew again.
func TestEarlyRenewalAfterRootSwitch_FR_CRT_05(t *testing.T) {
	f := newSwitchFixture(t)
	st := f.start(t)
	if ra := st.Identity().RenewAfter; time.Until(ra) < 24*time.Hour {
		t.Fatalf("renew_after %s is too close for this test", ra)
	}
	f.dp.enroll.SetSwitchedIssuer(f.next)
	switchedAt := time.Now()
	f.publishSwitch(t, st.Identity().RayID)
	waitFor(t, "early renewal", 2*time.Second+10*time.Second, func() bool { return f.dp.enroll.RenewCount() == 1 })
	renewedAfter := time.Since(switchedAt)
	waitFor(t, "renewed certificate stored", 10*time.Second, func() bool { return f.certRoot() == f.next.Fingerprint() })
	waitFor(t, "root switch record cleared", 10*time.Second, f.noFile("root-switch.json"))
	time.Sleep(time.Second)
	if n := f.dp.enroll.RenewCount(); n != 1 {
		t.Fatalf("%d renewals, want exactly one early renewal", n)
	}
	if !strings.Contains(f.p.Logs.String(), "renewing early") {
		t.Errorf("no log line about the early renewal:\n%s", f.p.Logs.String())
	}
	t.Logf("renewed %s after the switch", renewedAfter.Round(time.Millisecond))
}

// TestRenewalAfterOfflineSwitch_FR_CRT_05 covers a ray that was offline
// during an emergency rotation and past its renew_after (FR-CRT-05,
// ADR-0095): at start it holds its renewal until a tunnel has delivered the
// data plane's trust state, so it applies the SWITCHED first and accepts
// the certificate from the new root in a single renewal.
func TestRenewalAfterOfflineSwitch_FR_CRT_05(t *testing.T) {
	f := newSwitchFixture(t)
	st := f.start(t)
	rayID := st.Identity().RayID
	if err := f.p.Stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
	// Offline: the control plane switches, and renew_after passes.
	f.dp.enroll.SetSwitchedIssuer(f.next)
	f.publishSwitch(t, rayID)
	path := filepath.Join(f.stateDir, "identity.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	id := map[string]any{}
	if err := json.Unmarshal(raw, &id); err != nil {
		t.Fatal(err)
	}
	id["renew_after"] = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	raw, _ = json.Marshal(id)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	f.p = apptest.Start(t, run, f.env)
	waitFor(t, "renewed certificate from the new root", 20*time.Second, func() bool { return f.certRoot() == f.next.Fingerprint() })
	time.Sleep(time.Second)
	if n := f.dp.enroll.RenewCount(); n != 1 {
		t.Fatalf("%d renewals, want one", n)
	}
	if logs := f.p.Logs.String(); strings.Contains(logs, "renewal refused") || strings.Contains(logs, "does not hold yet") {
		t.Fatalf("the renewal was refused or kept pending instead of accepted at once:\n%s", logs)
	}
	waitFor(t, "root switch record cleared", 10*time.Second, f.noFile("root-switch.json"))
}

// TestPendingRenewalAdoptedAfterSwitch_FR_CRT_05 covers an online ray whose
// regular renewal falls between rotate-ca -emergency and the TrustUpdate
// (FR-CRT-05, ADR-0095): the control plane answers from the new root and
// supersedes the old certificate, the ray keeps the answer instead of
// discarding it, and adopts it when the SWITCHED arrives, without another
// renewal.
func TestPendingRenewalAdoptedAfterSwitch_FR_CRT_05(t *testing.T) {
	f := newSwitchFixture(t)
	f.dp.enroll.SetEnrollRenewAfter(4 * time.Second)
	f.dp.enroll.SetSwitchedIssuer(f.next) // the switch, before the ray has heard of it
	st := f.start(t)
	rayID := st.Identity().RayID
	waitFor(t, "regular renewal", 15*time.Second, func() bool { return f.dp.enroll.RenewCount() == 1 })
	waitFor(t, "renewal kept", 10*time.Second, func() bool { return !f.noFile("renewal-pending.json")() })
	if got := f.certRoot(); got != f.dp.pki.Fingerprint() {
		t.Fatalf("certificate root %q before the switch arrived, want the old root", got)
	}
	f.publishSwitch(t, rayID)
	waitFor(t, "pending certificate adopted", 10*time.Second, func() bool { return f.certRoot() == f.next.Fingerprint() })
	waitFor(t, "pending file removed", 10*time.Second, f.noFile("renewal-pending.json"))
	waitFor(t, "root switch record cleared", 10*time.Second, f.noFile("root-switch.json"))
	time.Sleep(time.Second)
	if n := f.dp.enroll.RenewCount(); n != 1 {
		t.Fatalf("%d renewals, want the one that was kept\n%s", n, f.p.Logs.String())
	}
	if !strings.Contains(f.p.Logs.String(), "pending renewed certificate adopted") {
		t.Errorf("no log line about the adoption:\n%s", f.p.Logs.String())
	}
}

// TestEarlyRenewalStillOldRoot_FR_CRT_05 covers the warn-and-clear path
// (FR-CRT-05, ADR-0095): the early renewal returns a certificate that is
// still not from the switched-to root; the ray logs a warning, clears the
// record and does not renew again.
func TestEarlyRenewalStillOldRoot_FR_CRT_05(t *testing.T) {
	f := newSwitchFixture(t)
	st := f.start(t)
	f.publishSwitch(t, st.Identity().RayID) // the fake keeps issuing from the old root
	waitFor(t, "early renewal", 12*time.Second, func() bool { return f.dp.enroll.RenewCount() == 1 })
	waitFor(t, "root switch record cleared", 10*time.Second, f.noFile("root-switch.json"))
	time.Sleep(time.Second)
	if n := f.dp.enroll.RenewCount(); n != 1 {
		t.Fatalf("%d renewals, want one", n)
	}
	if got := f.certRoot(); got != f.dp.pki.Fingerprint() {
		t.Fatalf("certificate root %q, want the old root", got)
	}
	if !strings.Contains(f.p.Logs.String(), "renewed certificate is not from the switched-to root") {
		t.Errorf("no warning:\n%s", f.p.Logs.String())
	}
}

// TestRootSwitchDelayBounded_FR_CRT_05: the early renewal waits at most
// rootSwitchJitter, five minutes by default, and the delays spread over
// that window (FR-CRT-05, ADR-0095).
func TestRootSwitchDelayBounded_FR_CRT_05(t *testing.T) {
	if rootSwitchJitter != 5*time.Minute {
		t.Fatalf("default jitter %s, want 5m", rootSwitchJitter)
	}
	var lo, hi int
	for range 1000 {
		d := rootSwitchDelay()
		if d < 0 || d >= rootSwitchJitter {
			t.Fatalf("delay %s outside [0, %s)", d, rootSwitchJitter)
		}
		if d < rootSwitchJitter/2 {
			lo++
		} else {
			hi++
		}
	}
	if lo < 400 || hi < 400 {
		t.Fatalf("delays not spread over the window: %d in the first half, %d in the second", lo, hi)
	}
}
