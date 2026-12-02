package sim

import (
	"context"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// outageConn is the data plane's connection to the simulated control
// plane. During an outage every call fails with Unavailable, as a dropped
// link does, and open streams (configuration, revocations, tunnel reports)
// break with Unavailable; the edge then takes its degraded path
// (NFR-HA-02). The model keeps running behind it.
type outageConn struct {
	inner grpc.ClientConnInterface

	mu   sync.Mutex
	down bool
	cut  chan struct{} // closed when the current outage starts
}

func newOutageConn(inner grpc.ClientConnInterface) *outageConn {
	return &outageConn{inner: inner, cut: make(chan struct{})}
}

var errOutage = status.Error(codes.Unavailable, "simulated control plane outage")

func (c *outageConn) state() (bool, chan struct{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.down, c.cut
}

func (c *outageConn) setDown(down bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case down && !c.down:
		close(c.cut)
	case !down && c.down:
		c.cut = make(chan struct{})
	}
	c.down = down
}

// Invoke implements grpc.ClientConnInterface.
func (c *outageConn) Invoke(ctx context.Context, method string, args, reply any, opts ...grpc.CallOption) error {
	if down, _ := c.state(); down {
		return errOutage
	}
	return c.inner.Invoke(ctx, method, args, reply, opts...)
}

// NewStream implements grpc.ClientConnInterface.
func (c *outageConn) NewStream(ctx context.Context, desc *grpc.StreamDesc, method string, opts ...grpc.CallOption) (grpc.ClientStream, error) {
	down, cut := c.state()
	if down {
		return nil, errOutage
	}
	ctx, cancel := context.WithCancel(ctx)
	cs, err := c.inner.NewStream(ctx, desc, method, opts...)
	if err != nil {
		cancel()
		return nil, err
	}
	go func() {
		select {
		case <-cut:
			cancel()
		case <-ctx.Done():
		}
	}()
	return &outageStream{ClientStream: cs, cut: cut, cancel: cancel}, nil
}

// outageStream reports a stream broken by an outage as Unavailable rather
// than Canceled, as a dropped link would.
type outageStream struct {
	grpc.ClientStream
	cut    chan struct{}
	cancel context.CancelFunc
}

func (s *outageStream) cutErr(err error) error {
	if err == nil {
		return nil
	}
	select {
	case <-s.cut:
		s.cancel()
		return errOutage
	default:
		return err
	}
}

func (s *outageStream) SendMsg(m any) error { return s.cutErr(s.ClientStream.SendMsg(m)) }

func (s *outageStream) RecvMsg(m any) error {
	err := s.ClientStream.RecvMsg(m)
	if err != nil {
		defer s.cancel() // the stream is over; stop the watcher
	}
	return s.cutErr(err)
}

// CanStopControlPlane implements harness.Faults.
func (s *System) CanStopControlPlane() bool { return true }

// StopControlPlane implements harness.Faults: the data plane loses its
// control plane connection.
func (s *System) StopControlPlane(context.Context) error {
	s.cpConn.setDown(true)
	return nil
}

// StartControlPlane implements harness.Faults.
func (s *System) StartControlPlane(context.Context) error {
	s.cpConn.setDown(false)
	return nil
}

// OutageHold implements harness.Faults. The simulated grants live for
// grantLifetime, so a short hold shows the drill's mechanics, not the
// degraded grace; the run is no evidence either way (ADR-0012).
func (s *System) OutageHold() time.Duration { return 3 * time.Second }

// DataPlaneReplicas implements harness.Faults: the simulation runs one.
func (s *System) DataPlaneReplicas() int { return 1 }

// CanKillDataPlaneReplica implements harness.Faults.
func (s *System) CanKillDataPlaneReplica() bool { return false }

// KillDataPlaneReplica implements harness.Faults.
func (s *System) KillDataPlaneReplica(context.Context) error {
	return status.Error(codes.Unimplemented, "the simulated installation runs one data plane replica")
}

// CanKillDatabasePrimary implements harness.Faults: the simulated control
// plane has no database.
func (s *System) CanKillDatabasePrimary() bool { return false }

// KillDatabasePrimary implements harness.Faults.
func (s *System) KillDatabasePrimary(context.Context) error {
	return status.Error(codes.Unimplemented, "the simulated control plane has no database")
}
