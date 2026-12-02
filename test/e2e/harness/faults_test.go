package harness

import (
	"context"
	"errors"
	"testing"
	"time"
)

// The fault hooks of the drills (NFR-HA-01, NFR-HA-02) are optional; the
// control plane hooks go together, and the outage hold defaults to the 5
// minutes of NFR-HA-02.
func TestFaultHookConfig(t *testing.T) {
	c, err := LoadConfig(liveEnv(map[string]string{"ZERORAY_E2E_TOTP_FILE": "/tmp/t"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.OutageHold != 5*time.Minute || c.DataPlaneReplicas != 0 || c.ControlPlaneStopCmd != "" {
		t.Errorf("defaults: hold %s, replicas %d, stop %q", c.OutageHold, c.DataPlaneReplicas, c.ControlPlaneStopCmd)
	}
	l := &live{c: c}
	if l.CanStopControlPlane() || l.CanKillDataPlaneReplica() || l.CanKillDatabasePrimary() {
		t.Error("faults reported without hooks")
	}
	if err := l.KillDataPlaneReplica(context.Background()); !errors.Is(err, errNoHook) {
		t.Errorf("kill without a hook: %v", err)
	}

	if _, err := LoadConfig(liveEnv(map[string]string{"ZERORAY_E2E_TOTP_FILE": "/tmp/t",
		"ZERORAY_E2E_CONTROLPLANE_STOP_CMD": "true"})); err == nil {
		t.Error("a stop hook without a start hook was accepted")
	}
	for _, bad := range []map[string]string{
		{"ZERORAY_E2E_DATAPLANE_REPLICAS": "two"},
		{"ZERORAY_E2E_OUTAGE_HOLD": "0s"},
	} {
		bad["ZERORAY_E2E_TOTP_FILE"] = "/tmp/t"
		if _, err := LoadConfig(liveEnv(bad)); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}

	c, err = LoadConfig(liveEnv(map[string]string{"ZERORAY_E2E_TOTP_FILE": "/tmp/t",
		"ZERORAY_E2E_CONTROLPLANE_STOP_CMD": "true", "ZERORAY_E2E_CONTROLPLANE_START_CMD": "true",
		"ZERORAY_E2E_DATAPLANE_KILL_CMD": "exit 3", "ZERORAY_E2E_DATAPLANE_REPLICAS": "2",
		"ZERORAY_E2E_OUTAGE_HOLD": "90s", "ZERORAY_E2E_DATABASE_KILL_CMD": "true"}))
	if err != nil {
		t.Fatal(err)
	}
	l = &live{c: c}
	if !l.CanStopControlPlane() || !l.CanKillDataPlaneReplica() || !l.CanKillDatabasePrimary() || l.DataPlaneReplicas() != 2 || l.OutageHold() != 90*time.Second {
		t.Errorf("configured hooks not reported: %+v", c)
	}
	if err := l.StopControlPlane(context.Background()); err != nil {
		t.Errorf("stop hook: %v", err)
	}
	if err := l.KillDataPlaneReplica(context.Background()); err == nil {
		t.Error("a failing kill hook reported success")
	}
}
