package tunnelserver

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	dpedge "github.com/zerorayhq/zeroray/internal/dataplane/edge"
)

// gatedLinks stands in for the edge link pool (edge.Links): while it has no
// link, calls fail fast with Unavailable and Wait blocks, like the real pool.
type gatedLinks struct {
	cc grpc.ClientConnInterface

	mu   sync.Mutex
	up   bool
	upCh chan struct{}
}

func newGatedLinks(cc grpc.ClientConnInterface) *gatedLinks {
	return &gatedLinks{cc: cc, upCh: make(chan struct{})}
}

var errTestNoLink = status.Error(codes.Unavailable, "no edge link to the control plane")

func (g *gatedLinks) linkUp() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.up {
		g.up = true
		close(g.upCh)
	}
}

func (g *gatedLinks) isUp() (bool, chan struct{}) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.up, g.upCh
}

func (g *gatedLinks) Wait(ctx context.Context) error {
	up, ch := g.isUp()
	if up {
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-ch:
		return nil
	}
}

func (g *gatedLinks) Invoke(ctx context.Context, method string, args, reply any, opts ...grpc.CallOption) error {
	if up, _ := g.isUp(); !up {
		return errTestNoLink
	}
	return g.cc.Invoke(ctx, method, args, reply, opts...)
}

func (g *gatedLinks) NewStream(ctx context.Context, desc *grpc.StreamDesc, method string, opts ...grpc.CallOption) (grpc.ClientStream, error) {
	if up, _ := g.isUp(); !up {
		return nil, errTestNoLink
	}
	return g.cc.NewStream(ctx, desc, method, opts...)
}

// TestReportAfterLateLink checks that a replica that had no edge link for
// 20 seconds, as after a control plane restart, sends its tunnel report and
// its ComponentState event within about a second of the link coming up,
// instead of after the remaining reconnect backoff (NFR-HA-01, FR-ADM-04,
// FR-CON-03, #203).
func TestReportAfterLateLink_NFR_HA_01_FR_ADM_04(t *testing.T) {
	t.Parallel()
	edge := fakes.StartEdgeAPI(t)
	reports := make(chan struct{}, 100)
	edge.Handle(edgev1.TunnelRegistryService_ReportTunnels_FullMethodName, fakes.ClientStream(func(ctx context.Context, recv func() (*edgev1.ReportTunnelsRequest, error)) (*edgev1.ReportTunnelsResponse, error) {
		for {
			if _, err := recv(); err != nil {
				return &edgev1.ReportTunnelsResponse{}, nil
			}
			reports <- struct{}{}
		}
	}))
	states := make(chan struct{}, 100)
	edge.Handle(edgev1.TelemetryService_ReportEvents_FullMethodName, fakes.ClientStream(func(ctx context.Context, recv func() (*edgev1.ReportEventsRequest, error)) (*edgev1.ReportEventsResponse, error) {
		var n uint64
		for {
			r, err := recv()
			if err != nil {
				return &edgev1.ReportEventsResponse{BatchesPersisted: n}, nil
			}
			n++
			for _, e := range r.GetEvents() {
				if e.GetComponentState() != nil {
					states <- struct{}{}
				}
			}
		}
	}))
	links := newGatedLinks(edge.Conn())
	f := newFixture(t, newID(t))
	f.s.o.EdgeAPI = links
	go func() { _ = f.s.Run(f.ctx) }()

	time.Sleep(20 * time.Second)
	select {
	case <-reports:
		t.Fatal("report without a link")
	default:
	}
	links.linkUp()
	up := time.Now()
	const bound = 1500 * time.Millisecond
	for _, c := range []struct {
		name string
		ch   chan struct{}
	}{{"tunnel report", reports}, {"ComponentState event", states}} {
		select {
		case <-c.ch:
		case <-time.After(bound - time.Since(up)):
			t.Fatalf("no %s within %v of the edge link coming up", c.name, bound)
		}
	}
	t.Logf("tunnel report and state event %v after link-up", time.Since(up))
}

// TestRetryDelay checks the reconnect backoff: doubling from 0.5 s to at
// most 30 s with jitter, so replicas do not reconnect in lockstep (#203).
func TestRetryDelay_NFR_HA_01(t *testing.T) {
	for n, want := range map[int]time.Duration{0: retryBase, 1: 2 * retryBase, 3: 8 * retryBase, 10: retryMax, 100: retryMax} {
		lo, hi := time.Duration(float64(want)*0.8), time.Duration(float64(want)*1.2)
		seen := map[time.Duration]bool{}
		for range 50 {
			d := (&Server{}).retryDelay(n)
			if d < lo || d > hi {
				t.Fatalf("retryDelay(%d) = %v, want within [%v, %v]", n, d, lo, hi)
			}
			seen[d] = true
		}
		if len(seen) < 2 {
			t.Fatalf("retryDelay(%d) has no jitter", n)
		}
	}
}

// TestRejectingControlPlaneBacksOff checks that a control plane that
// rejects every stream, for example while its store is down, sees the
// tunnel report and event relay back off rather than reconnect at the base
// delay: opening a stream and sending on it succeed locally, so they must
// not reset the backoff (NFR-HA-01, #203).
func TestRejectingControlPlaneBacksOff_NFR_HA_01(t *testing.T) {
	t.Parallel()
	edge := fakes.StartEdgeAPI(t)
	var reports, relays atomic.Int64
	edge.Handle(edgev1.TunnelRegistryService_ReportTunnels_FullMethodName, fakes.ClientStream(func(ctx context.Context, recv func() (*edgev1.ReportTunnelsRequest, error)) (*edgev1.ReportTunnelsResponse, error) {
		reports.Add(1)
		return nil, status.Error(codes.Unavailable, "store down")
	}))
	edge.Handle(edgev1.TelemetryService_ReportEvents_FullMethodName, fakes.ClientStream(func(ctx context.Context, recv func() (*edgev1.ReportEventsRequest, error)) (*edgev1.ReportEventsResponse, error) {
		relays.Add(1)
		return nil, status.Error(codes.Unavailable, "store down")
	}))
	links := newGatedLinks(edge.Conn())
	links.linkUp()
	f := newFixture(t, newID(t))
	f.s.o.EdgeAPI = links
	f.s.o.ReportInterval = 200 * time.Millisecond
	// Delays 0.1, 0.2, 0.4, 0.8, 1.6, 2, 2 s: about 7 attempts in 6 s. A
	// backoff reset on every attempt would make 20 to 60.
	f.s.retryBase, f.s.retryMax = 100*time.Millisecond, 2*time.Second
	go func() { _ = f.s.Run(f.ctx) }()
	time.Sleep(6 * time.Second)
	r, e := reports.Load(), relays.Load()
	t.Logf("in 6 s: %d tunnel report and %d event relay attempts", r, e)
	if r < 2 || e < 2 {
		t.Fatalf("no reconnect: %d report and %d relay attempts", r, e)
	}
	if r > 10 || e > 10 {
		t.Fatalf("backoff does not grow: %d report and %d relay attempts in 6 s, want at most 10 each", r, e)
	}
}

// The edge link pool must keep implementing linkWaiter, or retry silently
// stops waiting for a link (#203).
var _ linkWaiter = (*dpedge.Links)(nil)
