package edge

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
)

// TestEventReporterRetransmits covers FR-AUD-01 and IF-2 ReportEvents
// (at-least-once): a stream that fails before its acknowledgement leaves
// the batch pending, and the next stream sends it again; an acknowledged
// batch is not sent again.
func TestEventReporterRetransmits(t *testing.T) {
	api := fakes.StartEdgeAPI(t)
	var mu sync.Mutex
	var streams int
	seen := map[string]int{}
	api.Handle(edgev1.TelemetryService_ReportEvents_FullMethodName, fakes.ClientStream(
		func(_ context.Context, recv func() (*edgev1.ReportEventsRequest, error)) (*edgev1.ReportEventsResponse, error) {
			mu.Lock()
			streams++
			first := streams == 1
			mu.Unlock()
			var n uint64
			for {
				req, err := recv()
				if err != nil {
					return &edgev1.ReportEventsResponse{BatchesPersisted: n}, nil
				}
				mu.Lock()
				for _, ev := range req.GetEvents() {
					seen[ev.GetAudit().GetEventId()]++
				}
				mu.Unlock()
				if first {
					return nil, status.Error(codes.Unavailable, "control plane restarting")
				}
				n++
			}
		}))
	r := newEventReporter(api.Conn(), nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	r.interval = 200 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.run(ctx) }()
	defer func() { cancel(); <-done }()

	const evID = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a99"
	r.Emit(&commonv1.AuditRecord{EventId: evID, EventJson: []byte(`{"id":"` + evID + `"}`)})
	deadline := time.Now().Add(5 * time.Second)
	for !r.idle() {
		if time.Now().After(deadline) {
			mu.Lock()
			t.Fatalf("event never acknowledged: streams %d seen %v pending %d queue %d", streams, seen, len(r.pending), len(r.queue))
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	if seen[evID] != 2 {
		t.Fatalf("event sent %d times, want 2 (failed stream, retransmission)", seen[evID])
	}
	mu.Unlock()
	time.Sleep(500 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if seen[evID] != 2 {
		t.Fatalf("acknowledged event sent again: %d times", seen[evID])
	}
}

// TestEventReporterBounded covers the bounded memory buffer of IF-2: beyond
// eventPendingMax the oldest events are dropped.
func TestEventReporterBounded(t *testing.T) {
	r := newEventReporter(nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	r.pending = [][]*edgev1.TelemetryEvent{{{}, {}}}
	for range eventPendingMax {
		r.Emit(&commonv1.AuditRecord{EventId: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a99", EventJson: []byte(`{}`)})
	}
	n := len(r.queue)
	for _, b := range r.pending {
		n += len(b)
	}
	if n != eventPendingMax || len(r.pending) != 0 {
		t.Fatalf("buffer holds %d events and %d pending batches", n, len(r.pending))
	}
}
