package main

import (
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

// TestEarlyRenewalAfterRootSwitch_FR_CRT_05 runs the ray binary through an
// emergency root switch (FR-CRT-05, ADR-0047 decision 7, ADR-0095): once the
// data plane relays the signed SWITCHED, the ray renews long before
// renew_after, within the jitter bound, gets a certificate from the new
// root, clears the record and does not renew again.
func TestEarlyRenewalAfterRootSwitch_FR_CRT_05(t *testing.T) {
	old := rootSwitchJitter
	rootSwitchJitter = 2 * time.Second
	t.Cleanup(func() { rootSwitchJitter = old })

	echoPort := startEcho(t)
	dp := startDataPlane(t, echoPort)
	next := agenttest.NewPKI(t)
	// The data plane trusts the new root for the ray's tunnels too, as a
	// trust bundle with both roots makes it.
	dp.pki.CA.Pool.AddCert(next.CA.Cert)

	stateDir := filepath.Join(t.TempDir(), "state")
	p := apptest.Start(t, run, rayEnv(dp, stateDir))
	st, err := agent.OpenState(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "enrollment stored", 10*time.Second, func() bool { return st.Load() == nil })
	if ra := st.Identity().RenewAfter; time.Until(ra) < 24*time.Hour {
		t.Fatalf("renew_after %s is too close for this test", ra)
	}
	rayID := st.Identity().RayID
	g := &edgev1.RayGroup{RayGroupId: dp.group, RayConfig: dp.signed,
		Rays: []*edgev1.Ray{{RayId: rayID, State: edgev1.RayState_RAY_STATE_ACTIVE}}}
	dp.srv.ApplyConfig(&edgev1.ConfigSnapshot{RayGroups: []*edgev1.RayGroup{g}})
	waitFor(t, "two tunnels", 15*time.Second, func() bool { return len(dp.srv.Tunnels()) == 2 })

	// The control plane now issues from the emergency root.
	dp.enroll.SetRogueIssuer(next)
	switchedAt := time.Now()
	dp.srv.ApplyConfig(&edgev1.ConfigSnapshot{RayGroups: []*edgev1.RayGroup{g}, TrustBundle: &edgev1.TrustBundle{
		RayRootRotations: []*commonv1.SignedMessage{dp.pki.EmergencySwitch(t, next, switchedAt.Add(-time.Second), dp.pki)},
	}})
	waitFor(t, "early renewal", 2*time.Second+10*time.Second, func() bool { return dp.enroll.RenewCount() == 1 })
	renewedAfter := time.Since(switchedAt)

	waitFor(t, "renewed certificate stored", 10*time.Second, func() bool {
		st2, _ := agent.OpenState(stateDir)
		return st2.Load() == nil && st2.CertificateRoot() == next.Fingerprint()
	})
	waitFor(t, "root switch record cleared", 10*time.Second, func() bool {
		_, err := os.Stat(filepath.Join(stateDir, "root-switch.json"))
		return os.IsNotExist(err)
	})
	time.Sleep(time.Second)
	if n := dp.enroll.RenewCount(); n != 1 {
		t.Fatalf("%d renewals, want exactly one early renewal", n)
	}
	if !strings.Contains(p.Logs.String(), "renewing early") {
		t.Errorf("no log line about the early renewal:\n%s", p.Logs.String())
	}
	t.Logf("renewed %s after the switch", renewedAfter.Round(time.Millisecond))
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
