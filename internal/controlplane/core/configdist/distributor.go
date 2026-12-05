package configdist

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/adminapi"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/edgelink"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
)

// PollInterval is how often the distributor checks the revision even
// without a notification, so a lost NOTIFY delays a change by at most this.
const PollInterval = 5 * time.Second

// ResignAfter is the age of the latest revision after which the distributor
// takes a new one, so that every ray group's configuration is signed
// again with a fresh issued_at even when nothing changed. Checked every
// PollInterval, a ray behind a healthy control plane receives a
// configuration at most ResignAfter + PollInterval plus the build time
// after the previous one, within the 60 seconds of ADR-0042 that end the
// degraded grace of an expired grant (api/spec/access-grant.md 2.3).
const ResignAfter = 45 * time.Second

// TunnelReportMaxAge is how long a data plane's tunnel report stays in the
// map without a refresh; data planes report at least every 10 seconds
// (section 5.5).
const TunnelReportMaxAge = 45 * time.Second

// state is one distributable configuration: the snapshot at a revision and
// the tunnel map at a generation.
type state struct {
	snap      *edgev1.ConfigSnapshot // without tunnel map
	revision  uint64
	tunnelMap *edgev1.TunnelMap
	since     map[string]time.Time // see BuildTunnelMap
}

// Distributor keeps the current configuration of this replica and fans it
// out to WatchConfig streams.
type Distributor struct {
	Builder *Builder
	Pool    *pgxpool.Pool
	Logger  *slog.Logger
	// ResignAfter overrides the package ResignAfter (tests); set it before
	// Run. Zero means the default.
	ResignAfter time.Duration

	mu      sync.Mutex
	cur     *state
	subs    map[chan struct{}]struct{}
	ready   chan struct{}
	readyMu sync.Once
	rebuild chan bool // true: configuration, false: tunnel map only
}

// NewDistributor returns a distributor; call Run to start it.
func NewDistributor(b *Builder, pool *pgxpool.Pool, logger *slog.Logger) *Distributor {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &Distributor{
		Builder: b, Pool: pool, Logger: logger,
		subs:    map[chan struct{}]struct{}{},
		ready:   make(chan struct{}),
		rebuild: make(chan bool, 1),
	}
}

// Ready is closed once the first configuration is built.
func (d *Distributor) Ready() <-chan struct{} { return d.ready }

// Revision returns the revision this replica distributes.
func (d *Distributor) Revision() uint64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cur == nil {
		return 0
	}
	return d.cur.revision
}

// Prime builds the first configuration synchronously, so that a replica
// can be ready as soon as it starts; Run builds it otherwise.
func (d *Distributor) Prime(ctx context.Context) error { return d.refresh(ctx, true) }

// Run builds the configuration and keeps it current until ctx ends.
func (d *Distributor) Run(ctx context.Context) error {
	go d.listen(ctx)
	started := time.Now()
	poll := time.NewTicker(PollInterval)
	defer poll.Stop()
	for {
		if err := d.refresh(ctx, true); err != nil && ctx.Err() == nil {
			d.Logger.WarnContext(ctx, "configuration build failed", "error", err)
		}
		for {
			var full bool
			select {
			case <-ctx.Done():
				return nil
			case full = <-d.rebuild:
			case <-poll.C:
				d.resign(ctx, started)
				rev, err := store.CurrentRevision(ctx, d.Pool)
				full = err == nil && rev != d.Revision()
				if !full {
					if err := d.refresh(ctx, false); err != nil && ctx.Err() == nil {
						d.Logger.WarnContext(ctx, "tunnel map build failed", "error", err)
					}
					continue
				}
			}
			if err := d.refresh(ctx, full); err != nil && ctx.Err() == nil {
				d.Logger.WarnContext(ctx, "configuration build failed", "error", err)
			}
		}
	}
}

// resign takes a new revision when the latest one is older than
// ResignAfter (ADR-0042). The revision is picked up by the revision check
// that follows and by the NOTIFY of every replica.
func (d *Distributor) resign(ctx context.Context, started time.Time) {
	after := d.ResignAfter
	if after <= 0 {
		after = ResignAfter
	}
	if rev, bumped, err := store.BumpRevisionIfOlder(ctx, d.Pool, after, started); err != nil {
		if ctx.Err() == nil {
			d.Logger.WarnContext(ctx, "periodic re-sign revision failed", "error", err)
		}
	} else if bumped {
		d.Logger.DebugContext(ctx, "periodic re-sign revision", "revision", rev)
	}
}

// Trigger asks for a rebuild; full rebuilds the configuration, otherwise
// only the tunnel map.
func (d *Distributor) Trigger(full bool) {
	select {
	case d.rebuild <- full:
	default:
		if full {
			// A pending tunnel-only rebuild is upgraded.
			select {
			case <-d.rebuild:
			default:
			}
			select {
			case d.rebuild <- true:
			default:
			}
		}
	}
}

// listen turns NOTIFY messages into rebuilds, reconnecting on errors.
func (d *Distributor) listen(ctx context.Context) {
	for ctx.Err() == nil {
		err := d.listenOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		d.Logger.WarnContext(ctx, "configuration notifications interrupted", "error", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

func (d *Distributor) listenOnce(ctx context.Context) error {
	conn, err := d.Pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	for _, ch := range []string{store.ConfigChannel, store.TunnelChannel} {
		if _, err := conn.Exec(ctx, `LISTEN `+ch); err != nil {
			return err
		}
	}
	defer func() {
		// Return a clean connection to the pool.
		_, _ = conn.Exec(context.WithoutCancel(ctx), `UNLISTEN *`)
	}()
	// A change committed before LISTEN took effect sent its NOTIFY to
	// nobody; rebuild once now so it is not left to the next poll.
	d.Trigger(true)
	for {
		n, err := conn.Conn().WaitForNotification(ctx)
		if err != nil {
			return err
		}
		d.Trigger(n.Channel == store.ConfigChannel)
	}
}

// refresh rebuilds the configuration (full) and the tunnel map and wakes
// subscribers when anything changed.
func (d *Distributor) refresh(ctx context.Context, full bool) error {
	d.mu.Lock()
	cur := d.cur
	d.mu.Unlock()
	next := &state{}
	if cur != nil {
		*next = *cur
	}
	if full || cur == nil {
		snap, rev, err := d.Builder.Build(ctx)
		if err != nil {
			return err
		}
		next.snap, next.revision = snap, rev
	}
	tm, since, err := BuildTunnelMap(ctx, d.Pool)
	if err != nil {
		return err
	}
	next.tunnelMap, next.since = tm, since
	if cur != nil && cur.revision == next.revision && proto.Equal(cur.tunnelMap, next.tunnelMap) && sameConfig(cur.snap, next.snap) {
		return nil
	}
	d.mu.Lock()
	d.cur = next
	for ch := range d.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	d.mu.Unlock()
	d.readyMu.Do(func() { close(d.ready) })
	return nil
}

// sameConfig compares two snapshots ignoring generated_at.
func sameConfig(a, b *edgev1.ConfigSnapshot) bool {
	if a == nil || b == nil {
		return a == b
	}
	ac, bc := proto.Clone(a).(*edgev1.ConfigSnapshot), proto.Clone(b).(*edgev1.ConfigSnapshot)
	ac.GeneratedAt, bc.GeneratedAt = nil, nil
	return proto.Equal(ac, bc)
}

func (d *Distributor) latest() *state {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cur
}

// RevokedSerials returns the revoked certificate serials of the trust
// bundle this replica distributes (lowercase hex as WS11 stores them), or
// nil before the first build. The edge link falls back to it when the
// state of a data plane certificate cannot be read (ADR-0049 decision 3).
func (d *Distributor) RevokedSerials() []string {
	s := d.latest()
	if s == nil {
		return nil
	}
	return s.snap.GetTrustBundle().GetRevokedCertificateSerials()
}

// Changes returns a channel that receives a value after every new
// configuration this replica builds (coalesced), and a function that ends
// the subscription. The edge link uses it to check its links when a
// renewal, revocation or root retirement publishes a revision (#128, #130).
func (d *Distributor) Changes() (<-chan struct{}, func()) { return d.subscribe() }

func (d *Distributor) subscribe() (chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	d.mu.Lock()
	d.subs[ch] = struct{}{}
	d.mu.Unlock()
	return ch, func() {
		d.mu.Lock()
		delete(d.subs, ch)
		d.mu.Unlock()
	}
}

// snapshot returns the full snapshot of a state, with the tunnel map.
func (s *state) snapshot() *edgev1.ConfigSnapshot {
	snap := proto.Clone(s.snap).(*edgev1.ConfigSnapshot)
	snap.TunnelMap = s.tunnelMap
	return snap
}

// RayTunnels implements adminapi.RayRuntime from the tunnel map.
func (d *Distributor) RayTunnels(rayID string) []adminapi.RayTunnel {
	s := d.latest()
	if s == nil || s.tunnelMap == nil {
		return nil
	}
	var out []adminapi.RayTunnel
	for _, e := range s.tunnelMap.Entries {
		if e.RayId == rayID && e.TunnelCount > 0 {
			out = append(out, adminapi.RayTunnel{
				ReplicaID:   e.ReplicaId,
				Since:       unixOrZero(s.since[sinceKey(e.ReplicaId, e.RayId)]),
				Draining:    e.Status == commonv1.ComponentStatus_COMPONENT_STATUS_DRAINING,
				OpenStreams: int(e.OpenStreams),
			})
		}
	}
	return out
}

// ConfigService serves WatchConfig (IF-2).
type ConfigService struct {
	edgev1.UnimplementedConfigServiceServer
	D *Distributor
	// ReadyTimeout bounds how long a stream waits for the first build.
	ReadyTimeout time.Duration
	// Streams records the streams of identified data plane replicas and
	// their capabilities (ADR-0076); nil records nothing.
	Streams *Streams
}

// WatchConfig sends a full snapshot, then a delta for every change: a
// configuration change carries the new revision, a tunnel map change alone
// keeps it (section 6.2).
//
// ACME challenges reach only a data plane that advertises
// CapabilityAcmeChallenges; for any other they are left out of snapshots
// and deltas (ADR-0053 decisions 5 and 6).
func (c *ConfigService) WatchConfig(req *edgev1.WatchConfigRequest, stream edgev1.ConfigService_WatchConfigServer) error {
	ctx := stream.Context()
	acme := slices.Contains(req.GetCapabilities(), CapabilityAcmeChallenges)
	if c.Streams != nil {
		if dp, ok := edgelink.ReplicaFrom(ctx); ok && dp != "" {
			defer c.Streams.open(dp, req.GetCapabilities())()
		}
	}
	timeout := c.ReadyTimeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	ch, unsubscribe := c.D.subscribe()
	defer unsubscribe()
	select {
	case <-c.D.Ready():
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(timeout):
		return status.Error(codes.Unavailable, "configuration is not ready yet")
	}
	sent := c.D.latest()
	first := sent.snapshot()
	if !acme {
		first.AcmeChallenges = nil
	}
	if err := stream.Send(&edgev1.WatchConfigResponse{
		Revision: sent.revision,
		Update:   &edgev1.WatchConfigResponse_Snapshot{Snapshot: first},
	}); err != nil {
		return err
	}
	for {
		select {
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.Canceled) {
				return nil
			}
			return ctx.Err()
		case <-ch:
		}
		next := c.D.latest()
		changes := Diff(sent, next)
		if !acme {
			changes = slices.DeleteFunc(changes, isAcmeChange)
		}
		if len(changes) == 0 && next.revision == sent.revision {
			continue
		}
		// A revision that changes nothing the data plane holds is still
		// announced (an empty delta), so the revision it reports follows.
		if err := stream.Send(&edgev1.WatchConfigResponse{
			Revision: next.revision,
			Update:   &edgev1.WatchConfigResponse_Delta{Delta: &edgev1.ConfigDelta{Changes: changes}},
		}); err != nil {
			return err
		}
		sent = next
	}
}

func unixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}
