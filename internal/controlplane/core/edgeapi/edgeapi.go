// Package edgeapi implements the WS1 services of the Edge API (IF-2,
// section 6.2): TelemetryService and TunnelRegistryService, and assembles
// the gRPC server of the edge link with ConfigService and the services of
// other workstreams.
package edgeapi

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/contracts/protocheck"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/configdist"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/edgelink"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/hostkeys"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
)

// StreamEndGrace is how long the tunnels of a replica stay in the map after
// its report stream ends (section 6.2: "marks the replica's tunnels as
// unknown after 30 seconds").
const StreamEndGrace = 30 * time.Second

// dataPlaneReportInterval is the longest a data plane replica waits
// between two tunnel reports (section 5.5).
const dataPlaneReportInterval = 10 * time.Second

// DefaultTunnelReportRefresh is how long a stream may skip storing a report
// whose tunnel map content did not change (sameTunnelMap). Data plane
// replicas report after every ray health message, which changes only the
// health time (#409, ADR-0091). The next report after the refresh is stored,
// so the stored row can be up to the refresh plus one report interval old
// when the stream ends. ExpireTunnelReport backdates only a row younger than
// configdist.TunnelReportMaxAge - StreamEndGrace (15 s); an older row would
// expire earlier and cut the 30 s grace of section 6.2. The refresh keeps a
// one-second margin below that bound for the time between the commit and
// the expiry (4 s).
const DefaultTunnelReportRefresh = configdist.TunnelReportMaxAge - StreamEndGrace - dataPlaneReportInterval - time.Second

// Register registers the Edge API services on s: the WS1 services and
// the implementations of other workstreams that are plugged in.
func Register(s *grpc.Server, config *configdist.ConfigService, telemetry *TelemetryService, tunnels *TunnelRegistryService, others contracts.EdgeImplementations) {
	edgev1.RegisterConfigServiceServer(s, config)
	edgev1.RegisterTelemetryServiceServer(s, telemetry)
	edgev1.RegisterTunnelRegistryServiceServer(s, tunnels)
	if others.Auth != nil {
		edgev1.RegisterAuthServiceServer(s, others.Auth)
	}
	if others.Access != nil {
		edgev1.RegisterAccessServiceServer(s, others.Access)
	}
	if others.Enrollment != nil {
		edgev1.RegisterEnrollmentServiceServer(s, others.Enrollment)
	}
	if others.Recording != nil {
		edgev1.RegisterRecordingServiceServer(s, others.Recording)
	}
	if others.AccessRequests != nil {
		edgev1.RegisterAccessRequestServiceServer(s, others.AccessRequests)
	}
}

func invalid(err error) error { return status.Error(codes.InvalidArgument, err.Error()) }

func unavailable(msg string) error { return status.Error(codes.Unavailable, msg) }

func replicaOf(ctx context.Context) (string, error) {
	r, ok := edgelink.ReplicaFrom(ctx)
	if !ok || r == "" {
		return "", status.Error(codes.PermissionDenied, "edgeapi: no data plane identity")
	}
	return r, nil
}

// TelemetryService receives audit events and component state from data
// planes and the rays they relay for (section 6.2, ADR-0003
// decision 4). Each batch is durable before the next one is read: audit
// events go to the audit outbox in one transaction (deduplicated on the
// event ID, at-least-once delivery) and the forwarder hands them to the
// audit store (FR-AUD-02, ADR-0016).
type TelemetryService struct {
	edgev1.UnimplementedTelemetryServiceServer
	Store *store.Store
	// States receives component state (WS10); nil drops it.
	States contracts.ComponentStateSink
	// Persisted is called after audit events were stored, to wake the
	// forwarder; may be nil.
	Persisted func()
	// HostKeys handles relayed SSH host key reports (ADR-0050); nil drops
	// them.
	HostKeys HostKeyReports
	Logger   *slog.Logger
}

// HostKeyReports handles an SSH host key report relayed from the ray
// rayID. It never fails the stream: a report that fails a check is
// dropped (ADR-0050 decision 6). *hostkeys.Handler implements it.
type HostKeyReports interface {
	Report(ctx context.Context, rayID string, r *edgev1.SshHostKeyReport) hostkeys.Result
}

// ReportEvents implements the client stream.
func (t *TelemetryService) ReportEvents(stream edgev1.TelemetryService_ReportEventsServer) error {
	ctx := stream.Context()
	replica, err := replicaOf(ctx)
	if err != nil {
		return err
	}
	var persisted uint64
	for {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return stream.SendAndClose(&edgev1.ReportEventsResponse{BatchesPersisted: persisted})
		}
		if err != nil {
			return err
		}
		if err := t.persist(ctx, replica, req); err != nil {
			return err
		}
		persisted++
	}
}

func (t *TelemetryService) persist(ctx context.Context, replica string, req *edgev1.ReportEventsRequest) error {
	if err := protocheck.Validate(req); err != nil {
		return invalid(err)
	}
	var states []*edgev1.ComponentState
	var reports []*edgev1.TelemetryEvent
	var audits int
	for _, ev := range req.Events {
		switch e := ev.Event.(type) {
		case *edgev1.TelemetryEvent_Audit:
			if err := validateReportedAudit(e.Audit.EventId, e.Audit.EventJson, ev.RelayedFromRayId != ""); err != nil {
				return invalid(err)
			}
			audits++
		case *edgev1.TelemetryEvent_ComponentState:
			if e.ComponentState.Kind == edgev1.ComponentKind_COMPONENT_KIND_DATA_PLANE {
				if ev.RelayedFromRayId != "" {
					continue // a ray cannot report data plane state
				}
				// A data plane replica reports only its own state: the ID
				// comes from its certificate, as for tunnel reports.
				e.ComponentState.ComponentId = replica
			}
			states = append(states, e.ComponentState)
		case *edgev1.TelemetryEvent_SshHostKeyReport:
			reports = append(reports, ev)
		}
	}
	if audits > 0 {
		err := t.Store.Tx(ctx, func(tx pgx.Tx) error {
			for _, ev := range req.Events {
				if a := ev.GetAudit(); a != nil {
					if err := store.AppendAudit(ctx, tx, a.EventId, a.EventJson); err != nil {
						return err
					}
				}
			}
			return nil
		})
		if err != nil {
			return unavailable("edgeapi: audit events not persisted")
		}
		if t.Persisted != nil {
			t.Persisted()
		}
	}
	// Host key reports after the batch's audit events: a report is checked
	// against the database and dropped on failure, never failing the batch.
	if t.HostKeys != nil {
		for _, ev := range reports {
			t.HostKeys.Report(ctx, ev.GetRelayedFromRayId(), ev.GetSshHostKeyReport())
		}
	}
	if len(states) > 0 && t.States != nil {
		if err := t.States.ReportComponentState(ctx, states); err != nil {
			return unavailable("edgeapi: component state not accepted")
		}
	}
	return nil
}

// TunnelRegistryService stores the tunnel reports of data plane replicas
// (sections 5.4, 5.5, 6.2, FR-CON-03). Incremental reports are merged into
// the replica's full state, which is stored for every control plane
// replica to build the same tunnel map from (ADR-0017).
type TunnelRegistryService struct {
	edgev1.UnimplementedTunnelRegistryServiceServer
	Store *store.Store
	// Replica is the name of this control plane replica.
	Replica string
	// States receives the reports (WS10); nil drops them.
	States contracts.ComponentStateSink
	// Changed is called after a report was stored; may be nil.
	Changed func()
	Logger  *slog.Logger
	// ReportRefresh overrides DefaultTunnelReportRefresh (tests).
	ReportRefresh time.Duration
}

// ReportTunnels implements the client stream.
func (s *TunnelRegistryService) ReportTunnels(stream edgev1.TunnelRegistryService_ReportTunnelsServer) error {
	ctx := stream.Context()
	replica, err := replicaOf(ctx)
	if err != nil {
		return err
	}
	logger := s.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	stored := false
	defer func() {
		if stored {
			// The tunnels stay for the grace period after the stream ends.
			bg, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if err := store.ExpireTunnelReport(bg, s.Store.Pool, replica, s.Replica, configdist.TunnelReportMaxAge-StreamEndGrace); err != nil {
				logger.Warn("tunnel report expiry failed", "replica", replica, "error", err)
			}
			if s.Changed != nil {
				s.Changed()
			}
		}
	}()
	var processed uint64
	merged := map[string]*edgev1.TunnelStatus{}
	var order []string
	first := true
	// The last stored report of this stream and when it was stored.
	var lastFull *edgev1.ReportTunnelsRequest
	var lastPut time.Time
	refresh := s.ReportRefresh
	if refresh <= 0 {
		refresh = DefaultTunnelReportRefresh
	}
	for {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return stream.SendAndClose(&edgev1.ReportTunnelsResponse{ReportsProcessed: processed})
		}
		if err != nil {
			return err
		}
		if err := protocheck.Validate(req); err != nil {
			return invalid(err)
		}
		if first && !req.Full {
			return status.Error(codes.FailedPrecondition, "edgeapi: the first report on a stream must be full")
		}
		first = false
		if req.Full {
			merged, order = map[string]*edgev1.TunnelStatus{}, nil
		}
		for _, t := range req.Tunnels {
			if _, ok := merged[t.TunnelId]; !ok {
				order = append(order, t.TunnelId)
			}
			merged[t.TunnelId] = t
		}
		full := &edgev1.ReportTunnelsRequest{ObservedAt: req.ObservedAt, Full: true, ConfigRevision: req.ConfigRevision}
		kept := order[:0]
		for _, id := range order {
			t := merged[id]
			if t.State == edgev1.TunnelState_TUNNEL_STATE_CLOSED {
				// Reported once, then omitted (section 6.2).
				delete(merged, id)
				continue
			}
			kept = append(kept, id)
			full.Tunnels = append(full.Tunnels, t)
		}
		order = kept
		if lastFull != nil && sameTunnelMap(lastFull, full) && time.Since(lastPut) < refresh {
			// Nothing for the tunnel map, the rays' last_seen_at (minute
			// granularity) or the ACME publisher; the registry still
			// learns that the replica reported.
			if s.States != nil {
				if err := s.States.ReportTunnels(ctx, replica, req); err != nil {
					logger.WarnContext(ctx, "tunnel report not forwarded to the component registry", "replica", replica, "error", err)
				}
			}
			processed++
			continue
		}
		raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(full)
		if err != nil {
			return status.Error(codes.Internal, err.Error())
		}
		// Taken before the store, so that the row's updated_at (now() in
		// the upsert) is never older than lastPut and the refresh bounds
		// the row's age.
		putAt := time.Now()
		if err := store.PutTunnelReport(ctx, s.Store.Pool, store.TunnelReport{
			ReplicaID: replica, PeerAddress: edgelink.PeerAddress(ctx), Report: raw, ControlPlaneReplica: s.Replica,
			ConfigRevision: req.GetConfigRevision(),
		}); err != nil {
			if errors.Is(err, store.ErrTunnelReportUnannounced) {
				// The row exists: expire it at stream end as usual
				// (section 6.2 grace), not only after TunnelReportMaxAge.
				stored = true
			}
			return unavailable("edgeapi: tunnel report not stored")
		}
		stored = true
		lastFull, lastPut = full, putAt
		// Rays with a tunnel in the report were seen now; the Admin
		// API shows it as last_seen_at (IF-1).
		seen := make([]string, 0, len(full.Tunnels))
		for _, t := range full.Tunnels {
			seen = append(seen, t.RayId)
		}
		if err := store.TouchRaysSeen(ctx, s.Store.Pool, seen, time.Now()); err != nil {
			logger.WarnContext(ctx, "ray last_seen_at not updated", "replica", replica, "error", err)
		}
		if s.Changed != nil {
			s.Changed()
		}
		if s.States != nil {
			if err := s.States.ReportTunnels(ctx, replica, req); err != nil {
				logger.WarnContext(ctx, "tunnel report not forwarded to the component registry", "replica", replica, "error", err)
			}
		}
		processed++
	}
}

// sameTunnelMap reports whether two merged full reports differ only in
// what nothing reads from the stored report, the observation time and the
// tunnels' last health times, or in the open stream counts. The counts are
// a load hint for peer relay (ADR-0039 decision 5) and the Admin API, and
// change with nearly every request under load; a count-only change is
// stored with the next refresh, so a stored count is at most the refresh
// plus one report interval old (ADR-0091 amendment of 2026-12-30).
func sameTunnelMap(a, b *edgev1.ReportTunnelsRequest) bool {
	strip := func(r *edgev1.ReportTunnelsRequest) *edgev1.ReportTunnelsRequest {
		c := proto.Clone(r).(*edgev1.ReportTunnelsRequest)
		c.ObservedAt = nil
		for _, t := range c.Tunnels {
			t.LastHealthAt = nil
			t.OpenStreams = 0
		}
		return c
	}
	return proto.Equal(strip(a), strip(b))
}
