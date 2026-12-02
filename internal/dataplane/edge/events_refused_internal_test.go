package edge

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
)

// refusingTelemetry is a ReportEvents fake that persists batches in order
// and refuses the stream with InvalidArgument at the first batch holding
// an event that refuse reports, like the control plane (IF-2): earlier
// batches of the stream are persisted but not acknowledged.
type refusingTelemetry struct {
	mu        sync.Mutex
	refuse    func(id string, stream int) bool
	streams   int
	persisted map[string]int
}

func (f *refusingTelemetry) handler(_ context.Context, recv func() (*edgev1.ReportEventsRequest, error)) (*edgev1.ReportEventsResponse, error) {
	f.mu.Lock()
	f.streams++
	stream := f.streams
	f.mu.Unlock()
	var n uint64
	for {
		req, err := recv()
		if err != nil {
			return &edgev1.ReportEventsResponse{BatchesPersisted: n}, nil
		}
		f.mu.Lock()
		for _, ev := range req.GetEvents() {
			if f.refuse(ev.GetAudit().GetEventId(), stream) {
				f.mu.Unlock()
				return nil, status.Error(codes.InvalidArgument, "batch refused")
			}
		}
		for _, ev := range req.GetEvents() {
			f.persisted[ev.GetAudit().GetEventId()]++
		}
		f.mu.Unlock()
		n++
	}
}

func eventID(i int) string { return fmt.Sprintf("0193a3e5-6c1e-7a40-9b6e-%012d", i) }

// runRefusing emits n events, runs a reporter against f until it is idle
// and returns the IDs f persisted.
func runRefusing(t *testing.T, f *refusingTelemetry, n int) []string {
	t.Helper()
	f.persisted = map[string]int{}
	api := fakes.StartEdgeAPI(t)
	api.Handle(edgev1.TelemetryService_ReportEvents_FullMethodName, fakes.ClientStream(f.handler))
	r := newEventReporter(api.Conn(), nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	r.interval = 50 * time.Millisecond
	for i := range n {
		id := eventID(i)
		r.Emit(&commonv1.AuditRecord{EventId: id, EventJson: []byte(`{"id":"` + id + `"}`)})
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.run(ctx) }()
	defer func() { cancel(); <-done }()
	deadline := time.Now().Add(20 * time.Second)
	for !r.idle() {
		if time.Now().After(deadline) {
			r.mu.Lock()
			defer r.mu.Unlock()
			t.Fatalf("reporter never idle: pending %d queue %d probe %d", len(r.pending), len(r.queue), r.probe)
		}
		time.Sleep(10 * time.Millisecond)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	ids := make([]string, 0, len(f.persisted))
	for id := range f.persisted {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

func wantIDs(n int, except ...int) []string {
	var ids []string
	for i := range n {
		if !slices.Contains(except, i) {
			ids = append(ids, eventID(i))
		}
	}
	return ids
}

// TestEventReporterRefusedEventIsolated covers FR-AUD-01 and IF-2
// ReportEvents: when the control plane refuses a stream of several batches
// without saying which, the reporter finds the refused event and drops
// only it; every other event, in the same batch or in other batches, is
// persisted.
func TestEventReporterRefusedEventIsolated(t *testing.T) {
	bad := eventID(150) // in the second of three batches
	f := &refusingTelemetry{refuse: func(id string, _ int) bool { return id == bad }}
	got := runRefusing(t, f, 2*eventBatchMax+50)
	if want := wantIDs(2*eventBatchMax+50, 150); !slices.Equal(got, want) {
		t.Fatalf("persisted %d events, want %d (all but the refused one)", len(got), len(want))
	}
}

// TestEventReporterRefusedSingleEvent covers FR-AUD-01 and IF-2: a refused
// single event is dropped and the events after it are delivered.
func TestEventReporterRefusedSingleEvent(t *testing.T) {
	bad := eventID(0)
	f := &refusingTelemetry{refuse: func(id string, _ int) bool { return id == bad }}
	got := runRefusing(t, f, 1)
	if len(got) != 0 {
		t.Fatalf("persisted %v, want nothing", got)
	}
	f = &refusingTelemetry{refuse: func(id string, _ int) bool { return id == bad }}
	if got, want := runRefusing(t, f, 3), wantIDs(3, 0); !slices.Equal(got, want) {
		t.Fatalf("persisted %v, want %v", got, want)
	}
}

// TestEventReporterTransientRefusal covers FR-AUD-01 and IF-2: a refusal
// that does not repeat when the batches are sent one at a time drops
// nothing, even for a lone event.
func TestEventReporterTransientRefusal(t *testing.T) {
	f := &refusingTelemetry{refuse: func(_ string, stream int) bool { return stream == 1 }}
	if got, want := runRefusing(t, f, eventBatchMax+20), wantIDs(eventBatchMax+20); !slices.Equal(got, want) {
		t.Fatalf("persisted %d events, want all %d", len(got), len(want))
	}
	// A lone event refused once is sent again, not dropped.
	f = &refusingTelemetry{refuse: func(_ string, stream int) bool { return stream == 1 }}
	if got, want := runRefusing(t, f, 1), wantIDs(1); !slices.Equal(got, want) {
		t.Fatalf("persisted %v, want the lone event", got)
	}
}

// midStreamRefusal is a client connection whose ReportEvents stream takes
// accept batches and then fails Send with io.EOF, as gRPC does once the
// server has ended the stream; the stream's status is InvalidArgument.
type midStreamRefusal struct{ accept int }

func (c *midStreamRefusal) Invoke(context.Context, string, any, any, ...grpc.CallOption) error {
	return errors.New("not used")
}

func (c *midStreamRefusal) NewStream(ctx context.Context, _ *grpc.StreamDesc, _ string, _ ...grpc.CallOption) (grpc.ClientStream, error) {
	return &refusedClientStream{ctx: ctx, accept: c.accept}, nil
}

type refusedClientStream struct {
	ctx    context.Context
	accept int
}

func (s *refusedClientStream) Header() (metadata.MD, error) { return nil, nil }
func (s *refusedClientStream) Trailer() metadata.MD         { return nil }
func (s *refusedClientStream) CloseSend() error             { return nil }
func (s *refusedClientStream) Context() context.Context     { return s.ctx }
func (s *refusedClientStream) SendMsg(any) error {
	if s.accept == 0 {
		return io.EOF
	}
	s.accept--
	return nil
}
func (s *refusedClientStream) RecvMsg(any) error {
	return status.Error(codes.InvalidArgument, "batch refused")
}

// TestEventReporterMidStreamRefusal covers FR-AUD-01 and IF-2
// ReportEvents (review of !243): a refusal that reaches the data plane
// while it is still sending surfaces from Send as io.EOF; the reporter
// reads the stream's status, so the refusal counts as InvalidArgument
// with the number of batches sent, and the probing starts.
func TestEventReporterMidStreamRefusal(t *testing.T) {
	r := newEventReporter(&midStreamRefusal{accept: 2}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	r.interval = time.Hour
	for i := range 3*eventBatchMax + 1 {
		id := eventID(i)
		r.Emit(&commonv1.AuditRecord{EventId: id, EventJson: []byte(`{"id":"` + id + `"}`)})
	}
	sent, first, err := r.stream(context.Background())
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("stream error %v, want InvalidArgument from the stream status", err)
	}
	if sent != 2 || first == nil || first.GetAudit().GetEventId() != eventID(0) {
		t.Fatalf("sent %d first %v, want 2 batches starting with event 0", sent, first)
	}
	r.refused(sent, first)
	if r.probe != 2 {
		t.Fatalf("probe %d after a refused stream of 2 batches, want 2", r.probe)
	}
}

// TestEventReporterRefusedBatchEvicted covers FR-AUD-01 and the bounded
// buffer of IF-2 (review of !243): when the buffer evicted the probed
// event before its refusal arrived, the reporter drops nothing else.
func TestEventReporterRefusedBatchEvicted(t *testing.T) {
	r := newEventReporter(nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ev := func(i int) *edgev1.TelemetryEvent {
		return &edgev1.TelemetryEvent{Event: &edgev1.TelemetryEvent_Audit{Audit: &commonv1.AuditRecord{EventId: eventID(i)}}}
	}
	probed, next := ev(0), ev(1)
	// The probed batch was evicted; next is now the oldest pending event.
	r.pending = [][]*edgev1.TelemetryEvent{{next}}
	r.probe = 2
	r.refused(1, probed)
	if len(r.pending) != 1 || r.pending[0][0] != next || r.probe != 1 {
		t.Fatalf("pending %d probe %d, want the next event kept and one probe fewer", len(r.pending), r.probe)
	}
}
