package edge

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/protocheck"
)

// Event reporter limits.
const (
	// eventStreamMax is how long one ReportEvents stream stays open before
	// it is closed to collect the acknowledgement (ADR-0003 decision 4).
	eventStreamMax = 30 * time.Second
	// eventBatchMax is the largest batch.
	eventBatchMax = 100
	// eventPendingMax bounds the events kept in memory until they are
	// acknowledged; older events are dropped beyond it.
	eventPendingMax = 10000
	// eventFlushTimeout bounds the final flush on shutdown.
	eventFlushTimeout = 3 * time.Second
)

// eventReporter sends the data plane's own audit events (IF-8) to the
// control plane over TelemetryService.ReportEvents with at-least-once
// delivery: batches stay in memory until a stream ends with a response that
// covers them and are sent again on the next stream otherwise; the control
// plane deduplicates on the event ID (IF-2). Ray events are relayed by
// the WS5 tunnel server on its own stream.
type eventReporter struct {
	conn     grpc.ClientConnInterface
	links    *Links
	log      *slog.Logger
	interval time.Duration

	mu      sync.Mutex
	queue   []*edgev1.TelemetryEvent // not yet sent
	pending [][]*edgev1.TelemetryEvent
	// probe counts the pending batches still to be sent one per stream
	// after the control plane refused a stream with InvalidArgument: the
	// refusal does not say which batch it was, so the reporter isolates it
	// (and then the event in it) instead of dropping a good batch.
	probe int
	wake  chan struct{}
}

func newEventReporter(conn grpc.ClientConnInterface, links *Links, log *slog.Logger) *eventReporter {
	return &eventReporter{conn: conn, links: links, log: log, interval: eventStreamMax, wake: make(chan struct{}, 1)}
}

// Emit queues an audit event. It never blocks.
func (r *eventReporter) Emit(rec *commonv1.AuditRecord) {
	if rec == nil {
		return
	}
	ev := &edgev1.TelemetryEvent{Event: &edgev1.TelemetryEvent_Audit{Audit: rec}}
	// An event that violates the contract would be refused with its whole
	// batch on every retransmission: drop it here.
	if err := protocheck.Validate(ev); err != nil {
		r.log.Error("audit event violates the contract, dropped", "event_id", rec.GetEventId(), "error", err)
		return
	}
	r.mu.Lock()
	r.queue = append(r.queue, ev)
	r.trimLocked()
	r.mu.Unlock()
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

// trimLocked drops the oldest events beyond eventPendingMax.
func (r *eventReporter) trimLocked() {
	n := len(r.queue)
	for _, b := range r.pending {
		n += len(b)
	}
	drop := n - eventPendingMax
	if drop <= 0 {
		return
	}
	r.log.Warn("audit event buffer full, dropping oldest events", "dropped", drop)
	for drop > 0 && len(r.pending) > 0 {
		k := min(drop, len(r.pending[0]))
		r.pending[0] = r.pending[0][k:]
		if len(r.pending[0]) == 0 {
			r.pending = r.pending[1:]
		}
		drop -= k
	}
	if drop > 0 {
		r.queue = r.queue[drop:]
	}
}

func (r *eventReporter) idle() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.queue) == 0 && len(r.pending) == 0
}

// run sends events until ctx ends. A stream is open only while there is
// something to send or to acknowledge.
func (r *eventReporter) run(ctx context.Context) {
	for attempt := 0; ctx.Err() == nil; {
		if r.idle() {
			select {
			case <-ctx.Done():
				return
			case <-r.wake:
			}
			continue
		}
		if r.links != nil {
			if err := r.links.Wait(ctx); err != nil {
				return
			}
		}
		sent, first, err := r.stream(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if status.Code(err) == codes.InvalidArgument {
				// The control plane refused a batch (IF-2) and does not say
				// which: find it rather than retransmit it forever or drop
				// a good one.
				r.refused(sent, first)
			}
			r.log.Warn("audit event stream ended", "error", err)
			if !sleepCtx(ctx, backoff(attempt)) {
				return
			}
			attempt++
			continue
		}
		attempt = 0
	}
}

// stream runs one ReportEvents stream: unacknowledged batches first, then
// new events, until the interval ends or ctx ends (final flush). While a
// refused batch is being isolated it sends only the oldest pending batch.
// It returns the number of batches it sent and the first event of the
// first batch (nil when it sent none), which identifies the batch refused
// when probing.
func (r *eventReporter) stream(ctx context.Context) (int, *edgev1.TelemetryEvent, error) {
	sctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	stream, err := edgev1.NewTelemetryServiceClient(r.conn).ReportEvents(sctx)
	if err != nil {
		return 0, nil, err
	}
	r.mu.Lock()
	batches := append([][]*edgev1.TelemetryEvent(nil), r.pending...)
	probing := r.probe > 0 && len(batches) > 0
	if probing {
		batches = batches[:1]
	}
	r.mu.Unlock()
	var seq uint64
	result := func(err error) (int, *edgev1.TelemetryEvent, error) {
		var first *edgev1.TelemetryEvent
		if seq > 0 && len(batches[0]) > 0 {
			first = batches[0][0]
		}
		return int(seq), first, err // #nosec G115 -- seq counts batches sent, at most eventPendingMax.
	}
	for _, b := range batches {
		if err := stream.Send(&edgev1.ReportEventsRequest{BatchSequence: seq, Events: b}); err != nil {
			return result(streamStatus(stream, err))
		}
		seq++
	}
	if probing {
		resp, err := stream.CloseAndRecv()
		if err != nil {
			return result(err)
		}
		r.acknowledge(batches, resp.GetBatchesPersisted())
		r.mu.Lock()
		r.probe = max(0, r.probe-1)
		r.mu.Unlock()
		return result(nil)
	}
	timer := time.NewTimer(r.interval)
	defer timer.Stop()
	for {
		if err := r.sendQueued(stream, &seq, &batches); err != nil {
			return result(streamStatus(stream, err))
		}
		select {
		case <-r.wake:
			continue
		case <-timer.C:
		case <-ctx.Done():
			t := time.AfterFunc(eventFlushTimeout, cancel)
			defer t.Stop()
			_ = r.sendQueued(stream, &seq, &batches)
		}
		resp, err := stream.CloseAndRecv()
		if err != nil {
			return result(err)
		}
		r.acknowledge(batches, resp.GetBatchesPersisted())
		return result(nil)
	}
}

// streamStatus returns the status a failed Send stands for: io.EOF means
// the control plane ended the stream, for example by refusing a batch, and
// the status is read from the stream.
func streamStatus(stream grpc.ClientStreamingClient[edgev1.ReportEventsRequest, edgev1.ReportEventsResponse], err error) error {
	if !errors.Is(err, io.EOF) {
		return err
	}
	if _, rerr := stream.CloseAndRecv(); rerr != nil {
		return rerr
	}
	return err
}

// sendQueued moves queued events into batches, sends them and records them
// as pending.
func (r *eventReporter) sendQueued(stream grpc.ClientStreamingClient[edgev1.ReportEventsRequest, edgev1.ReportEventsResponse], seq *uint64, batches *[][]*edgev1.TelemetryEvent) error {
	for {
		r.mu.Lock()
		n := min(len(r.queue), eventBatchMax)
		if n == 0 {
			r.mu.Unlock()
			return nil
		}
		b := r.queue[:n:n]
		r.queue = r.queue[n:]
		r.pending = append(r.pending, b)
		r.mu.Unlock()
		*batches = append(*batches, b)
		if err := stream.Send(&edgev1.ReportEventsRequest{BatchSequence: *seq, Events: b}); err != nil {
			return err
		}
		*seq++
	}
}

// refused handles an InvalidArgument for a stream that sent sent batches,
// the first starting with event first. A stream of several batches starts
// probing: the next streams carry one batch each. A refused single batch
// of several events is split into single events, which are probed in
// turn. A single event is dropped only when it is refused again on its
// own, so a refusal that does not repeat drops nothing, and one bad event
// never takes good ones with it.
func (r *eventReporter) refused(sent int, first *edgev1.TelemetryEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.pending) == 0 {
		r.probe = 0
		return
	}
	if sent == 0 {
		return // refused before any batch went out
	}
	if sent > 1 && r.probe == 0 {
		r.probe = sent
		r.log.Warn("control plane refused an audit event batch; sending batches one at a time to find it", "batches", sent)
		return
	}
	b := r.pending[0]
	if b[0] != first {
		// trimLocked evicted the refused batch meanwhile (buffer full):
		// nothing left to split or drop.
		r.probe = max(0, r.probe-1)
		return
	}
	if len(b) > 1 {
		singles := make([][]*edgev1.TelemetryEvent, 0, len(b)+len(r.pending)-1)
		for _, ev := range b {
			singles = append(singles, []*edgev1.TelemetryEvent{ev})
		}
		r.pending = append(singles, r.pending[1:]...)
		r.probe = max(r.probe, 1) + len(b) - 1
		return
	}
	if r.probe == 0 {
		// A lone event refused for the first time: send it once more on
		// its own before dropping it.
		r.probe = 1
		return
	}
	r.log.Error("control plane refused an audit event, dropped", "event_id", b[0].GetAudit().GetEventId())
	r.pending = r.pending[1:]
	r.probe--
}

// acknowledge removes the first n batches of a stream from the pending
// batches. Batches dropped by trimLocked meanwhile are matched by identity.
func (r *eventReporter) acknowledge(batches [][]*edgev1.TelemetryEvent, n uint64) {
	n = min(n, uint64(len(batches)))
	acked := map[*edgev1.TelemetryEvent]bool{}
	for _, b := range batches[:n] {
		for _, ev := range b {
			acked[ev] = true
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	keep := r.pending[:0]
	for _, b := range r.pending {
		if len(b) > 0 && acked[b[0]] {
			continue
		}
		keep = append(keep, b)
	}
	r.pending = keep
}
