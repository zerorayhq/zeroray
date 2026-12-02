// Package e2e holds the end-to-end scenarios of WS13 (specification sections
// 4.3, 4.5, 10 WS13 and 11). They run against the simulated system by
// default and against a real installation with ZERORAY_E2E_TARGET=live;
// see README.md.
package e2e

import (
	"context"
	"testing"
	"time"

	"github.com/zerorayhq/zeroray/test/e2e/harness"
	"github.com/zerorayhq/zeroray/test/e2e/harness/sim"
)

// newSystem returns the system under test and logs its mode, which the
// traceability report reads to tell live evidence from simulated runs.
func newSystem(t *testing.T) harness.System {
	t.Helper()
	cfg, err := harness.LoadConfig(harness.EnvFromOS)
	if err != nil {
		t.Fatal(err)
	}
	var sys harness.System
	if cfg.Mode == harness.ModeLive {
		if sys, err = harness.NewLive(cfg); err != nil {
			t.Fatal(err)
		}
	} else {
		sys = sim.New(t)
	}
	t.Log(harness.TargetMarker + string(sys.Mode()))
	return sys
}

func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	t.Cleanup(cancel)
	return ctx
}
