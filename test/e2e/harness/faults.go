package harness

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"
)

// Faults injects the failures of the WS13 drills (section 10 WS13 "fault
// injection", NFR-HA-01, NFR-HA-02). A System that supports none of them
// does not implement it.
type Faults interface {
	// CanStopControlPlane reports whether StopControlPlane works.
	CanStopControlPlane() bool
	// StopControlPlane makes the control plane unreachable for the data
	// plane and returns once it is.
	StopControlPlane(ctx context.Context) error
	// StartControlPlane ends the outage and returns once the control plane
	// serves again.
	StartControlPlane(ctx context.Context) error
	// OutageHold is how long the control plane drill keeps the outage.
	OutageHold() time.Duration

	// DataPlaneReplicas is the number of data plane replicas behind the
	// public address; 0 when unknown.
	DataPlaneReplicas() int
	// CanKillDataPlaneReplica reports whether KillDataPlaneReplica works.
	CanKillDataPlaneReplica() bool
	// KillDataPlaneReplica kills one data plane replica without a graceful
	// shutdown, so its connections drop as on a node failure.
	KillDataPlaneReplica(ctx context.Context) error

	// CanKillDatabasePrimary reports whether KillDatabasePrimary works.
	CanKillDatabasePrimary() bool
	// KillDatabasePrimary kills the PostgreSQL primary without a graceful
	// shutdown (NFR-HA-03).
	KillDatabasePrimary(ctx context.Context) error
}

// FaultsOf returns the fault injector of sys, if it has one.
func FaultsOf(sys System) (Faults, bool) {
	f, ok := sys.(Faults)
	return f, ok
}

// errNoHook is returned by a fault the configuration has no hook for.
var errNoHook = errors.New("no fault injection hook configured")

func (l *live) CanStopControlPlane() bool { return l.c.ControlPlaneStopCmd != "" }
func (l *live) OutageHold() time.Duration { return l.c.OutageHold }
func (l *live) DataPlaneReplicas() int    { return l.c.DataPlaneReplicas }

func (l *live) CanKillDataPlaneReplica() bool { return l.c.DataPlaneKillCmd != "" }

func (l *live) CanKillDatabasePrimary() bool { return l.c.DatabaseKillCmd != "" }

func (l *live) KillDatabasePrimary(ctx context.Context) error {
	return l.hook(ctx, "kill the PostgreSQL primary", l.c.DatabaseKillCmd)
}

func (l *live) StopControlPlane(ctx context.Context) error {
	return l.hook(ctx, "stop the control plane", l.c.ControlPlaneStopCmd)
}

func (l *live) StartControlPlane(ctx context.Context) error {
	return l.hook(ctx, "start the control plane", l.c.ControlPlaneStartCmd)
}

func (l *live) KillDataPlaneReplica(ctx context.Context) error {
	return l.hook(ctx, "kill a data plane replica", l.c.DataPlaneKillCmd)
}

// hook runs an operator-supplied fault command with every secret redacted
// from its output.
func (l *live) hook(ctx context.Context, what, script string) error {
	if script == "" {
		return fmt.Errorf("%s: %w", what, errNoHook)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	if err := runShell(ctx, script, os.Environ(), l.c.AdminToken, l.c.PolicyAdminToken, l.c.Allowed.Password, l.c.Denied.Password); err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	return nil
}

var _ Faults = (*live)(nil)
