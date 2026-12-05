package tunnelserver

import (
	"context"
	"errors"
	"sync"
	"time"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Run reports the tunnel registry (TunnelRegistryService.ReportTunnels) and
// relays ray audit events (TelemetryService.ReportEvents) until ctx
// ends. It reconnects with backoff when the edge link is down.
//
// Run is called once per Server; a second concurrent call returns
// ErrRunning, since the event relay keeps its unacknowledged batches on the
// Server.
func (s *Server) Run(ctx context.Context) error {
	if !s.running.CompareAndSwap(false, true) {
		return ErrRunning
	}
	defer s.running.Store(false)
	if s.o.EdgeAPI == nil {
		<-ctx.Done()
		return nil
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); s.retry(ctx, "tunnel report", s.reportTunnels) }()
	go func() { defer wg.Done(); s.retry(ctx, "event relay", s.relayEvents) }()
	wg.Wait()
	return nil
}

// ErrRunning is returned by Run when it is already running.
var ErrRunning = errors.New("tunnelserver: Run is already running")

func (s *Server) retry(ctx context.Context, what string, fn func(context.Context) error) {
	backoff := 500 * time.Millisecond
	for ctx.Err() == nil {
		start := time.Now()
		err := fn(ctx)
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > time.Minute {
			backoff = 500 * time.Millisecond
		}
		s.log.Warn(what+" stream ended", "error", err)
		select {
		case <-time.After(backoff):
		case <-ctx.Done():
			return
		}
		backoff = min(backoff*2, 30*time.Second)
	}
}

// reportTunnels sends a full report at the start of every stream, on every
// change and at least every ReportInterval (section 5.4). Closed tunnels are
// reported once with TUNNEL_STATE_CLOSED.
func (s *Server) reportTunnels(ctx context.Context) error {
	stream, err := edgev1.NewTunnelRegistryServiceClient(s.o.EdgeAPI).ReportTunnels(ctx)
	if err != nil {
		return err
	}
	// The registry learns this replica's software version from a
	// ComponentState event, sent once per stream so it is back after a
	// control plane restart or after the replica left the registry (#171).
	s.relayEvent(s.stateEvent())
	tick := time.NewTicker(s.o.ReportInterval)
	defer tick.Stop()
	for {
		s.mu.Lock()
		closed := s.closed
		s.closed = nil
		s.mu.Unlock()
		report := &edgev1.ReportTunnelsRequest{
			ObservedAt: timestamppb.New(s.o.Now()),
			Full:       true,
			Tunnels:    append(s.Tunnels(), closed...),
		}
		if s.o.ConfigRevision != nil {
			report.ConfigRevision = s.o.ConfigRevision()
		}
		if err := stream.Send(report); err != nil {
			s.mu.Lock()
			s.closed = append(closed, s.closed...)
			s.mu.Unlock()
			return err
		}
		select {
		case <-ctx.Done():
			_, _ = stream.CloseAndRecv()
			return nil
		case <-tick.C:
		case <-s.changed:
			// Coalesce bursts of changes.
			select {
			case <-time.After(100 * time.Millisecond):
			case <-ctx.Done():
			}
		}
	}
}

// stateEvent is this replica's own ComponentState (IF-3 TelemetryService,
// FR-ADM-04): its ID and software version. The status stays unspecified,
// since the tunnel reports already mark the replica ready.
func (s *Server) stateEvent() *edgev1.TelemetryEvent {
	return &edgev1.TelemetryEvent{Event: &edgev1.TelemetryEvent_ComponentState{ComponentState: &edgev1.ComponentState{
		Kind:        edgev1.ComponentKind_COMPONENT_KIND_DATA_PLANE,
		ComponentId: s.o.ReplicaID,
		Version:     s.o.Version,
		ObservedAt:  timestamppb.New(s.o.Now()),
	}}}
}

func (s *Server) relayEvent(ev *edgev1.TelemetryEvent) {
	select {
	case s.events <- ev:
	default:
		s.log.Warn("ray event queue full, event dropped", "ray_id", ev.GetRelayedFromRayId())
	}
}

// relayEvents sends queued ray events in batches and ends the stream
// at least every 30 seconds to collect the acknowledgement (ADR-0003
// decision 4). Unacknowledged batches are kept on the server and sent again
// on the next stream, also after the stream failed; the control plane
// deduplicates by event ID. Only relayEvents touches s.pendingEvents, and
// it runs in one goroutine.
func (s *Server) relayEvents(ctx context.Context) error {
	for ctx.Err() == nil {
		// Trim only here: batch sequence numbers count from the start of
		// the stream, so nothing may be dropped while it is open.
		pending := s.keepPending(s.pendingEvents)
		sctx, cancel := context.WithCancel(ctx)
		stream, err := edgev1.NewTelemetryServiceClient(s.o.EdgeAPI).ReportEvents(sctx)
		if err != nil {
			cancel()
			return err
		}
		// The answer arrives when the stream ends, from either side; the
		// receiver notices an edge that ended it early (for example on a
		// failure) so the batches are sent again without waiting 30 s.
		type answer struct {
			resp *edgev1.ReportEventsResponse
			err  error
		}
		ended := make(chan answer, 1)
		go func() {
			resp := &edgev1.ReportEventsResponse{}
			err := stream.RecvMsg(resp)
			ended <- answer{resp, err}
		}()
		var seq uint64
		send := func(batch []*edgev1.TelemetryEvent) error {
			err := stream.Send(&edgev1.ReportEventsRequest{BatchSequence: seq, Events: batch})
			seq++
			return err
		}
		failed := false
		for _, b := range pending {
			if err := send(b); err != nil {
				failed = true
				break
			}
		}
		deadline := time.After(30 * time.Second)
		var early *answer
	collect:
		for !failed {
			select {
			case ev := <-s.events:
				batch := []*edgev1.TelemetryEvent{ev}
			drain:
				for len(batch) < 500 {
					select {
					case more := <-s.events:
						batch = append(batch, more)
					default:
						break drain
					}
				}
				pending = append(pending, batch)
				s.pendingEvents = pending
				if err := send(batch); err != nil {
					failed = true
				}
			case <-deadline:
				break collect
			case a := <-ended:
				early = &a
				break collect
			case <-ctx.Done():
				break collect
			}
		}
		if early == nil {
			_ = stream.CloseSend()
			a := <-ended
			early = &a
		}
		cancel()
		if early.err != nil {
			return early.err
		}
		n := int(min(early.resp.GetBatchesPersisted(), uint64(len(pending)))) //nolint:gosec // bounded by len(pending)
		s.pendingEvents = pending[n:]
	}
	return nil
}

// maxPendingEvents bounds the unacknowledged events held while the edge
// link is down; the oldest batches are dropped beyond it.
const maxPendingEvents = 20000

func (s *Server) keepPending(p [][]*edgev1.TelemetryEvent) [][]*edgev1.TelemetryEvent {
	total := 0
	for _, b := range p {
		total += len(b)
	}
	for total > maxPendingEvents && len(p) > 1 {
		total -= len(p[0])
		s.log.Warn("unacknowledged ray events dropped", "events", len(p[0]))
		p = p[1:]
	}
	return p
}
