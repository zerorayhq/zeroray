package configdist

import (
	"context"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
)

// StreamReportInterval is how often a control plane replica rewrites its
// config_streams rows (ADR-0076).
const StreamReportInterval = 5 * time.Second

// StreamFreshness is how recently a config_streams row must have been
// written for its data plane replica to count as connected: three report
// intervals.
const StreamFreshness = 3 * StreamReportInterval

// maxCapabilities bounds the capability tokens kept per stream; a data
// plane advertises a handful.
const maxCapabilities = 16

// Streams tracks the WatchConfig streams this control plane replica holds
// and the capabilities their data plane replicas advertise, and records
// them in config_streams for every replica's challenge publisher
// (ADR-0053 decision 5, ADR-0076).
type Streams struct {
	Pool    *pgxpool.Pool
	Replica string // this control plane replica
	Logger  *slog.Logger
	// Interval overrides StreamReportInterval (tests).
	Interval time.Duration

	mu   sync.Mutex
	held map[string]*heldStream
	kick chan struct{}
	once sync.Once
}

type heldStream struct {
	n    int
	caps []string
}

func (s *Streams) init() {
	s.once.Do(func() {
		s.held = map[string]*heldStream{}
		s.kick = make(chan struct{}, 1)
	})
}

// open records a stream of the data plane replica dp with its advertised
// capabilities and returns the function that records its end. With several
// streams of one replica (a stream moving to a newer link), the latest
// stream's capabilities count.
func (s *Streams) open(dp string, caps []string) func() {
	s.init()
	caps = slices.Clone(caps[:min(len(caps), maxCapabilities)])
	s.mu.Lock()
	h := s.held[dp]
	if h == nil {
		h = &heldStream{}
		s.held[dp] = h
	}
	h.n++
	h.caps = caps
	s.mu.Unlock()
	s.wake()
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			if h := s.held[dp]; h != nil {
				if h.n--; h.n <= 0 {
					delete(s.held, dp)
				}
			}
			s.mu.Unlock()
			s.wake()
		})
	}
}

func (s *Streams) wake() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

func (s *Streams) snapshot() map[string][]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string][]string, len(s.held))
	for dp, h := range s.held {
		out[dp] = slices.Clone(h.caps)
	}
	return out
}

// Run writes the held streams to config_streams at once after every change
// and every interval until ctx ends, then removes this replica's rows.
func (s *Streams) Run(ctx context.Context) {
	s.init()
	logger := s.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	interval := s.Interval
	if interval <= 0 {
		interval = StreamReportInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if err := store.ReportConfigStreams(ctx, s.Pool, s.Replica, s.snapshot()); err != nil && ctx.Err() == nil {
			logger.WarnContext(ctx, "config stream report failed", "error", err)
		}
		select {
		case <-ctx.Done():
			cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			if err := store.ReportConfigStreams(cctx, s.Pool, s.Replica, nil); err != nil {
				logger.WarnContext(cctx, "config stream rows not removed", "error", err)
			}
			cancel()
			return
		case <-t.C:
		case <-s.kick:
		}
	}
}
