// Package agent is the ray's enforcement logic (specification sections
// 4.2, 5.5, 8.1): it verifies the access grant and the target allow-list of
// every stream before dialing a target (FR-CON-04, NFR-SEC-03), applies the
// control-plane-signed configuration and revocations, reports health and
// target probes, enrolls and renews its certificate (FR-CON-02) and drains on
// shutdown. The tunnel transport is package tunnelclient.
package agent

import (
	"context"
	"crypto/ecdh"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/raytrust"
	"github.com/zerorayhq/zeroray/internal/contracts/tunnelframe"
	"github.com/zerorayhq/zeroray/internal/platform/metrics"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
	"github.com/zerorayhq/zeroray/internal/ray/tunnelclient"
)

// Capabilities this ray always announces in Hello: TCP streams and
// TrustUpdate with signed root rotations (raytrust.Capability, ADR-0094).
var Capabilities = []string{"stream.tcp", raytrust.Capability}

// CapabilityRemote is announced in Hello when Options.Remote is set
// (IF-7 section 3, ADR-0029).
const CapabilityRemote = "stream.remote"

// RemoteSession is a prepared remote session (WS6 internal/ray/remote).
// Run owns conn, closes it and ends when ctx is cancelled.
type RemoteSession interface {
	Run(ctx context.Context, conn net.Conn)
}

// RemotePreparer verifies the signed remote connection parameters of a
// STREAM_TYPE_REMOTE stream against the verified grant and the target from
// the signed configuration, and opens stored credentials (section 5.6). A
// code other than UNSPECIFIED rejects the stream with that code.
type RemotePreparer func(params *commonv1.SignedMessage, claims *GrantClaims, app *tunnelv1.RayApplication) (RemoteSession, tunnelv1.StreamRejectCode, string)

var requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// Options configures an Agent.
type Options struct {
	State       *State
	Config      *ConfigStore
	Revocations *RevocationList
	Version     string
	Hostname    string
	Logger      *slog.Logger
	// DialTarget dials a target; nil uses net.Dialer.
	DialTarget func(ctx context.Context, network, addr string) (net.Conn, error)
	// MaxStreams limits concurrent streams; 0 means 4096.
	MaxStreams int
	// DialTimeout bounds a target dial and TLS handshake; 0 means 10 s.
	DialTimeout time.Duration
	// HeaderTimeout bounds reading the StreamOpen frame; 0 means 15 s.
	HeaderTimeout time.Duration
	// ProbeInterval is the target probe period; 0 means 10 s.
	ProbeInterval time.Duration
	// Now returns the time; nil uses time.Now.
	Now func() time.Time
	// Metrics is the ray metric set (api/spec/observability.md); nil
	// uses an unregistered set.
	Metrics *metrics.Ray
	// Remote handles STREAM_TYPE_REMOTE streams for RDP, VNC, SSH and
	// telnet applications; nil rejects them as unsupported and leaves
	// stream.remote out of Hello.
	Remote RemotePreparer
}

// Agent implements tunnelclient.Handler.
type Agent struct {
	o   Options
	log *slog.Logger

	draining atomic.Bool
	revoked  atomic.Bool

	mu      sync.Mutex
	streams map[*stream]struct{}
	probes  map[string]*commonv1.TargetProbe
	sink    func([]*commonv1.AuditRecord)

	supersededLog logThrottle // "host key report skipped" lines
}

// stream is a registered stream. target and closed are guarded by Agent.mu;
// cancel aborts a dial in progress.
type stream struct {
	kind   string // stream_type label
	claims *GrantClaims
	conn   net.Conn
	cancel context.CancelFunc
	target net.Conn
	closed tunnelv1.StreamRejectCode // why it was closed; UNSPECIFIED while open
	// configRevision is the revision of the configuration the stream's
	// application entry was taken from (ADR-0050 decision 12).
	configRevision uint64
}

// New returns an agent.
func New(o Options) *Agent {
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	if o.DialTarget == nil {
		d := &net.Dialer{}
		o.DialTarget = d.DialContext
	}
	if o.MaxStreams <= 0 {
		o.MaxStreams = 4096
	}
	if o.DialTimeout <= 0 {
		o.DialTimeout = 10 * time.Second
	}
	if o.HeaderTimeout <= 0 {
		o.HeaderTimeout = 15 * time.Second
	}
	if o.ProbeInterval <= 0 {
		o.ProbeInterval = 10 * time.Second
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Metrics == nil {
		o.Metrics = metrics.NewRay(prometheus.NewRegistry())
	}
	o.Metrics.ConfigRevision.Set(float64(o.Config.Revision()))
	return &Agent{o: o, log: o.Logger, streams: map[*stream]struct{}{}, probes: map[string]*commonv1.TargetProbe{}}
}

// SetEventSink sets where audit events go, normally the tunnel client's
// SendEvents.
func (a *Agent) SetEventSink(fn func([]*commonv1.AuditRecord)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sink = fn
}

// StartDrain stops accepting new streams (section 5.5).
func (a *Agent) StartDrain() { a.draining.Store(true) }

// Revoked reports whether this ray was revoked by a verified, signed ray
// revocation.
func (a *Agent) Revoked() bool { return a.revoked.Load() }

// OpenStreams returns the number of open data streams (load).
func (a *Agent) OpenStreams() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.streams)
}

// Hello implements tunnelclient.Handler.
func (a *Agent) Hello() *tunnelv1.Hello {
	return &tunnelv1.Hello{
		SupportedVersions: append([]uint32(nil), tunnelclient.SupportedVersions...),
		RayId:             a.o.State.Identity().RayID,
		RayVersion:        a.o.Version,
		Capabilities:      a.capabilities(),
		Hostname:          a.o.Hostname,
		ConfigRevision:    a.o.Config.Revision(),
	}
}

func (a *Agent) capabilities() []string {
	c := append([]string(nil), Capabilities...)
	if a.o.Remote != nil {
		c = append(c, CapabilityRemote)
	}
	return c
}

// HandleConfig implements tunnelclient.Handler. A refused update keeps the
// current configuration (section 5.5).
func (a *Agent) HandleConfig(t *tunnelclient.Tunnel, u *tunnelv1.ConfigUpdate) {
	applied, err := a.o.Config.Apply(u, a.o.Now())
	switch {
	case err != nil:
		a.log.Warn("ray configuration refused", "tunnel_id", t.ID, "error", err)
	case applied:
		a.o.Metrics.ConfigRevision.Set(float64(a.o.Config.Revision()))
		a.log.Info("ray configuration applied", "revision", a.o.Config.Revision(), "applications", len(a.o.Config.Applications()))
		a.closeStreams(tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_APPLICATION_NOT_ALLOWED, func(s *stream) bool {
			_, ok := a.o.Config.Application(s.claims.AppID)
			return !ok // the application left the allow-list
		})
	}
}

// HandleRevoke implements tunnelclient.Handler: it adds the entries to the
// revocation list and closes running streams whose grant they cover. The
// ray revocation itself (ray_revoked) is decided by ConfirmRayRevocation.
func (a *Agent) HandleRevoke(t *tunnelclient.Tunnel, r *tunnelv1.Revoke) {
	if err := a.o.Revocations.Apply(r, a.o.Now()); err != nil {
		a.log.Warn("malformed revocation entry", "tunnel_id", t.ID, "error", err)
	}
	a.closeStreams(tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_REVOKED, func(s *stream) bool { return a.o.Revocations.Covers(s.claims) })
}

// ConfirmRayRevocation implements tunnelclient.Handler (FR-CON-05,
// ADR-0094 decision 2.4): it verifies a signed RayRevocation against the
// trust anchors with raytrust.VerifyRayRevocation, the signer chain
// validated at the message's issued_at. Only a verified one writes the
// persistent revoked marker, closes every stream and stops the ray; a data
// plane alone cannot revoke the ray for good (NFR-SEC-03).
func (a *Agent) ConfirmRayRevocation(m *commonv1.SignedMessage) bool {
	if a.revoked.Load() {
		return true
	}
	if m == nil {
		return false // the tunnel client logs the unsigned revocation
	}
	anchors := a.o.State.Anchors()
	if anchors == nil {
		return false
	}
	roots, err := anchors.Certificates()
	if err != nil {
		a.log.Error("trust anchors unreadable", "error", err)
		return false
	}
	rev, err := raytrust.VerifyRayRevocation(m, a.o.State.Identity().RayID, roots, a.o.Now())
	if err != nil {
		a.log.Warn("signed ray revocation refused; only its tunnel ends", "error", err)
		return false
	}
	// The marker first: a crash after it still keeps the ray stopped.
	if err := a.o.State.MarkRevoked(); err != nil {
		a.log.Error("cannot record ray revocation", "error", err)
	}
	a.revoked.Store(true)
	a.log.Warn("ray revoked by the control plane", "revoked_at", rev.GetRevokedAt().AsTime(), "issued_at", rev.GetIssuedAt().AsTime())
	a.closeStreams(tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_REVOKED, func(*stream) bool { return true })
	return true
}

// MaxTrustUpdateRotations bounds the root rotations of one TrustUpdate the
// ray applies; entries beyond it, in the order received, are ignored. The
// control plane lists only the rotations of the current and the previous
// root, so a longer list comes from a faulty or hostile data plane and
// would only cost signature checks.
const MaxTrustUpdateRotations = 64

// HandleTrustUpdate implements tunnelclient.Handler (ADR-0094 decision 3):
// it applies the signed root rotations to the trust anchors, which are
// persisted before they are used. Entries that fail are logged and skipped;
// none of them closes the tunnel. An entry endorsed by a root the ray does
// not hold is expected (a rotation of another installation's history, or
// one the ray already moved past) and logged at Debug only; invalid entries
// and failed signatures are logged as warnings.
func (a *Agent) HandleTrustUpdate(t *tunnelclient.Tunnel, u *tunnelv1.TrustUpdate) {
	ms := u.GetRootRotations()
	if len(ms) > MaxTrustUpdateRotations {
		a.log.Warn("TrustUpdate holds more root rotations than the ray applies; the rest are ignored",
			"tunnel_id", t.ID, "count", len(ms), "applied", MaxTrustUpdateRotations)
		ms = ms[:MaxTrustUpdateRotations]
	}
	changed, errs := a.o.State.ApplyRootRotations(ms, a.o.Now())
	for _, err := range errs {
		switch {
		case errors.Is(err, raytrust.ErrStale):
			// A TrustUpdate repeats the whole list on every tunnel.
			continue
		case errors.Is(err, raytrust.ErrUnknownRoot):
			a.log.Debug("root rotation skipped", "tunnel_id", t.ID, "error", err)
		default:
			a.log.Warn("root rotation skipped", "tunnel_id", t.ID, "error", err)
		}
	}
	if changed {
		a.log.Info("trust anchors updated by a signed root rotation", "tunnel_id", t.ID, "anchors", a.o.State.Anchors().Fingerprints())
	}
}

func (a *Agent) closeStreams(why tunnelv1.StreamRejectCode, match func(*stream) bool) {
	type victim struct {
		conn, target net.Conn
		cancel       context.CancelFunc
	}
	a.mu.Lock()
	var hit []victim
	for s := range a.streams {
		if s.closed == tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSPECIFIED && match(s) {
			// A stream still dialling has no target yet: cancel the dial
			// and mark it, so HandleStream rejects it instead of accepting.
			s.closed = why
			hit = append(hit, victim{conn: s.conn, target: s.target, cancel: s.cancel})
		}
	}
	a.mu.Unlock()
	for _, v := range hit {
		v.cancel()
		if v.target == nil {
			// A TCP stream still dialling is rejected once the dial
			// returns; a running remote session ends through its context.
			continue
		}
		_ = v.conn.Close()
		_ = v.target.Close()
	}
}

// Health implements tunnelclient.Handler.
func (a *Agent) Health() *tunnelv1.Health {
	status := commonv1.ComponentStatus_COMPONENT_STATUS_READY
	switch {
	case a.draining.Load():
		status = commonv1.ComponentStatus_COMPONENT_STATUS_DRAINING
	case a.o.Config.Current() == nil:
		status = commonv1.ComponentStatus_COMPONENT_STATUS_STARTING
	}
	a.mu.Lock()
	open := len(a.streams)
	probes := make([]*commonv1.TargetProbe, 0, len(a.probes))
	for _, app := range a.o.Config.Applications() {
		if p, ok := a.probes[app.GetApplicationId()]; ok {
			probes = append(probes, p)
		}
	}
	a.mu.Unlock()
	if status == commonv1.ComponentStatus_COMPONENT_STATUS_READY && len(probes) > 0 {
		down := 0
		for _, p := range probes {
			if !p.GetReachable() {
				down++
			}
		}
		if down > 0 {
			status = commonv1.ComponentStatus_COMPONENT_STATUS_DEGRADED
		}
	}
	return &tunnelv1.Health{
		Status:         status,
		RayVersion:     a.o.Version,
		OpenStreams:    uint32(min(open, 1<<31)), //nolint:gosec // bounded above
		ConfigRevision: a.o.Config.Revision(),
		TargetProbes:   probes,
		SentAt:         timestamppb.New(a.o.Now()),
	}
}

// RunProbes checks every target in the allow-list with a TCP connect every
// ProbeInterval until ctx ends (section 5.5).
func (a *Agent) RunProbes(ctx context.Context) {
	tick := time.NewTicker(a.o.ProbeInterval)
	defer tick.Stop()
	for {
		a.probeOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (a *Agent) probeOnce(ctx context.Context) {
	apps := a.o.Config.Applications()
	results := make(map[string]*commonv1.TargetProbe, len(apps))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, app := range apps {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := a.o.Now()
			pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			p := &commonv1.TargetProbe{ApplicationId: app.GetApplicationId()}
			c, err := a.o.DialTarget(pctx, "tcp", targetAddr(app))
			p.CheckedAt = timestamppb.New(a.o.Now())
			if err != nil {
				p.Error = "connect failed"
			} else {
				_ = c.Close()
				p.Reachable = true
				p.LatencyMicroseconds = a.o.Now().Sub(start).Microseconds()
			}
			mu.Lock()
			results[app.GetApplicationId()] = p
			mu.Unlock()
		}()
	}
	wg.Wait()
	a.mu.Lock()
	a.probes = results
	a.mu.Unlock()
}

func targetAddr(app *tunnelv1.RayApplication) string {
	return net.JoinHostPort(app.GetTargetHost(), strconv.FormatUint(uint64(app.GetTargetPort()), 10))
}

// HandleStream implements tunnelclient.Handler: read StreamOpen, verify,
// dial the target from the signed configuration, answer, copy bytes.
func (a *Agent) HandleStream(t *tunnelclient.Tunnel, conn net.Conn) {
	_ = conn.SetReadDeadline(a.o.Now().Add(a.o.HeaderTimeout))
	open := &tunnelv1.StreamOpen{}
	if err := tunnelframe.Read(conn, open, tunnelframe.MaxStreamHeaderFrame); err != nil {
		_ = conn.Close()
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	claims, app, rev, code, msg := a.check(t, open)
	if code != tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSPECIFIED {
		a.reject(conn, open, claims, code, msg)
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &stream{kind: streamKind(open), claims: claims, conn: conn, cancel: cancel, configRevision: rev}
	if !a.register(s) {
		a.reject(conn, open, claims, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_OVERLOADED, "stream limit reached")
		return
	}
	defer a.unregister(s)
	if open.GetStreamType() == tunnelv1.StreamType_STREAM_TYPE_REMOTE {
		a.handleRemote(ctx, t, s, conn, open, app)
		return
	}
	target, err := a.dial(ctx, app)
	a.mu.Lock()
	closed := s.closed
	if err == nil && closed == tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSPECIFIED {
		s.target = target
	}
	a.mu.Unlock()
	switch {
	case closed != tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSPECIFIED:
		// Revoked or removed from the allow-list while dialling.
		if target != nil {
			_ = target.Close()
		}
		a.reject(conn, open, claims, closed, "stream closed while dialling")
		return
	case err != nil:
		a.log.Info("target unreachable", "application_id", app.GetApplicationId(), "request_id", open.GetRequestId(), "error", err)
		a.reject(conn, open, claims, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_TARGET_UNREACHABLE, "target unreachable")
		return
	}
	// A revocation or configuration change may have arrived between the
	// checks and registration; registration makes later ones close s.
	if a.o.Revocations.Covers(claims) || a.revoked.Load() {
		_ = target.Close()
		a.reject(conn, open, claims, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_REVOKED, "grant revoked")
		return
	}
	if _, ok := a.o.Config.Application(claims.AppID); !ok {
		_ = target.Close()
		a.reject(conn, open, claims, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_APPLICATION_NOT_ALLOWED, "application no longer assigned to this group")
		return
	}
	accept := &tunnelv1.StreamOpenResult{Result: &tunnelv1.StreamOpenResult_Accept{Accept: &tunnelv1.StreamAccept{RayId: a.o.State.Identity().RayID}}}
	if err := tunnelframe.Write(conn, accept, tunnelframe.MaxStreamHeaderFrame); err != nil {
		_ = target.Close()
		_ = conn.Close()
		return
	}
	a.noteGrace(open, claims)
	// One record per accepted stream with the request ID the data plane
	// sent, so an operator can follow one request from the data plane into
	// the ray (FR-MON-01, api/spec/observability.md section 4.1).
	a.log.Info("stream accepted", "request_id", open.GetRequestId(), "application_id", claims.AppID,
		"grant_jti", claims.JTI, "stream_type", s.kind)
	bytes := a.o.Metrics.StreamBytes.WithLabelValues(s.kind)
	pipe(countingConn{Conn: conn, c: bytes}, target)
}

// check runs the header checks, the per-tunnel revocation gate and the
// grant verification, and resolves the target. The order puts header
// problems first so the reported code is the most specific one. It also
// returns the revision of the configuration the target came from.
func (a *Agent) check(t *tunnelclient.Tunnel, open *tunnelv1.StreamOpen) (*GrantClaims, *tunnelv1.RayApplication, uint64, tunnelv1.StreamRejectCode, string) {
	switch {
	case open.GetAccessGrant() == "":
		return nil, nil, 0, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_GRANT_MISSING, "access grant missing"
	case open.GetStreamType() == tunnelv1.StreamType_STREAM_TYPE_UNSPECIFIED:
		return nil, nil, 0, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSUPPORTED_STREAM_TYPE, "stream type unspecified"
	case !requestIDPattern.MatchString(open.GetRequestId()):
		return nil, nil, 0, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_MALFORMED, "request ID invalid"
	case a.revoked.Load():
		return nil, nil, 0, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_REVOKED, "ray revoked"
	case a.draining.Load() || t.Draining():
		return nil, nil, 0, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_DRAINING, "ray draining"
	case !t.RevokeReady():
		return nil, nil, 0, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_REVOKED, "initial revocation list not received"
	}
	cfg := a.o.Config.Current()
	newest, _ := a.o.Config.NewestIssuedAt()
	claims, code := VerifyGrant(open.GetAccessGrant(), a.o.Now(), GrantPolicy{
		Keys:    cfg.GetGrantKeys(),
		GroupID: a.o.State.Identity().RayGroupID,
		Allowed: func(id string) bool { _, ok := a.o.Config.Application(id); return ok },
		Revoked: a.o.Revocations.Covers,
		// Degraded grace only while the newest signed configuration
		// predates the grant's expiry (IF-5 section 2.3, ADR-0042); without
		// any issued_at there is none.
		Grace:          true,
		ConfigBound:    true,
		ConfigIssuedAt: newest,
	})
	if code != tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSPECIFIED {
		return claims, nil, 0, code, "access grant refused"
	}
	if open.GetApplicationId() != claims.AppID {
		return claims, nil, 0, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_APPLICATION_NOT_ALLOWED, "application differs from the grant"
	}
	// The entry and its revision together: the stream dials this entry's
	// target, and a host key report names the revision it came from
	// (ADR-0050 decision 12).
	app, rev, ok := a.o.Config.ApplicationWithRevision(claims.AppID)
	if !ok {
		return claims, nil, 0, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_APPLICATION_NOT_ALLOWED, "application not in the allow-list"
	}
	switch open.GetStreamType() {
	case tunnelv1.StreamType_STREAM_TYPE_TCP:
		if !isWebProtocol(app.GetProtocol()) {
			return claims, nil, 0, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSUPPORTED_STREAM_TYPE, "application does not accept tcp streams"
		}
	case tunnelv1.StreamType_STREAM_TYPE_REMOTE:
		switch {
		case a.o.Remote == nil:
			return claims, nil, 0, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSUPPORTED_STREAM_TYPE, "remote streams not supported by this ray"
		case isWebProtocol(app.GetProtocol()) || app.GetProtocol() == commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_UNSPECIFIED:
			return claims, nil, 0, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSUPPORTED_STREAM_TYPE, "application does not accept remote streams"
		}
	default:
		return claims, nil, 0, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSUPPORTED_STREAM_TYPE, "stream type not supported by this ray"
	}
	return claims, app, rev, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSPECIFIED, ""
}

// noteGrace logs a stream accepted with a grant in its degraded grace
// period. Grace use behind a healthy control plane points to a misbehaving
// data plane (ADR-0042), so every such stream is recorded with its jti.
func (a *Agent) noteGrace(open *tunnelv1.StreamOpen, claims *GrantClaims) {
	if !claims.InGrace {
		return
	}
	a.o.Metrics.GraceStreams.WithLabelValues(streamKind(open)).Inc()
	newest, _ := a.o.Config.NewestIssuedAt()
	a.log.Warn("stream accepted in the degraded grace period", "grant_jti", claims.JTI, "application_id", claims.AppID,
		"request_id", open.GetRequestId(), "grant_expired_at", claims.ExpiresAt, "config_issued_at", newest)
}

func isWebProtocol(p commonv1.ApplicationProtocol) bool {
	return p == commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_HTTP || p == commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_HTTPS
}

// handleRemote serves a registered STREAM_TYPE_REMOTE stream: verify the
// signed remote parameters (WS6 gateway), accept, then run the guacd session
// with the stream's context, which a revocation, a configuration change that
// removes the application, or ray revocation cancels (FR-CON-05,
// IF-7 section 3 steps 6 and 7).
func (a *Agent) handleRemote(ctx context.Context, t *tunnelclient.Tunnel, s *stream, conn net.Conn, open *tunnelv1.StreamOpen, app *tunnelv1.RayApplication) {
	claims := s.claims
	sess, code, msg := a.o.Remote(open.GetRemoteParameters(), claims, app)
	if code == tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSPECIFIED && sess == nil {
		code, msg = tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_PARAMETERS_INVALID, "remote session not prepared"
	}
	if code != tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSPECIFIED {
		a.reject(conn, open, claims, code, msg)
		return
	}
	// SSH: the ray's own key exchange before guacd starts (ADR-0050).
	var learnedKey string
	var reportKey bool
	var observed time.Time
	if app.GetProtocol() == commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_SSH {
		hs, ok := sess.(HostKeySession)
		if !ok {
			a.reject(conn, open, claims, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_PARAMETERS_INVALID, "remote session cannot pin the ssh host key")
			return
		}
		learnedKey, reportKey, code, msg = a.checkHostKey(ctx, hs, open, claims, app)
		if code != tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSPECIFIED {
			a.reject(conn, open, claims, code, msg)
			return
		}
		observed = a.o.Now()
		if err := hs.UseHostKey(learnedKey); err != nil {
			a.log.Warn("gateway refused the learned ssh host key", "application_id", claims.AppID, "error", err)
			a.reject(conn, open, claims, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_HOST_KEY_MISMATCH, "gateway refused the target host key")
			return
		}
	}
	a.mu.Lock()
	closed := s.closed
	a.mu.Unlock()
	switch {
	case closed != tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSPECIFIED:
		a.reject(conn, open, claims, closed, "stream closed while preparing")
		return
	case a.o.Revocations.Covers(claims) || a.revoked.Load():
		a.reject(conn, open, claims, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_REVOKED, "grant revoked")
		return
	}
	if _, ok := a.o.Config.Application(claims.AppID); !ok {
		a.reject(conn, open, claims, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_APPLICATION_NOT_ALLOWED, "application no longer assigned to this group")
		return
	}
	accept := &tunnelv1.StreamOpenResult{Result: &tunnelv1.StreamOpenResult_Accept{Accept: &tunnelv1.StreamAccept{RayId: a.o.State.Identity().RayID}}}
	if err := tunnelframe.Write(conn, accept, tunnelframe.MaxStreamHeaderFrame); err != nil {
		_ = conn.Close()
		return
	}
	// From here closeStreams only cancels ctx (s.target stays nil); Run
	// closes the stream and the guacd connection when ctx ends. A cancel
	// that raced the checks above is already visible in ctx. Closing a
	// tunnel stream is a half-close that leaves reads blocked until the data
	// plane closes its side, so the deadline also unblocks Run's reader: the
	// session ends even if the data plane does not cooperate.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	a.noteGrace(open, claims)
	if reportKey {
		a.reportHostKey(t, claims, learnedKey, observed, s.configRevision)
	}
	sess.Run(ctx, countingConn{Conn: conn, c: a.o.Metrics.StreamBytes.WithLabelValues(s.kind)})
}

func (a *Agent) register(s *stream) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.streams) >= a.o.MaxStreams {
		return false
	}
	a.streams[s] = struct{}{}
	a.o.Metrics.StreamsOpen.WithLabelValues(s.kind).Inc()
	return true
}

func (a *Agent) unregister(s *stream) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.streams[s]; ok {
		delete(a.streams, s)
		a.o.Metrics.StreamsOpen.WithLabelValues(s.kind).Dec()
	}
}

// streamKind is the stream_type label of a stream.
func streamKind(open *tunnelv1.StreamOpen) string {
	if open.GetStreamType() == tunnelv1.StreamType_STREAM_TYPE_REMOTE {
		return "remote"
	}
	return "tcp"
}

// protocolLabel is the protocol label of an application; HTTPS counts as
// http (api/spec/observability.md section 3.2).
func protocolLabel(p commonv1.ApplicationProtocol) string {
	switch p {
	case commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_RDP:
		return "rdp"
	case commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_VNC:
		return "vnc"
	case commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_SSH:
		return "ssh"
	case commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_TELNET:
		return "telnet"
	}
	return "http"
}

// rejectReason is the reason label of a rejection: the IF-3 code name
// without its prefix, in lower case (for example "expired").
func rejectReason(code tunnelv1.StreamRejectCode) string {
	return strings.ToLower(strings.TrimPrefix(code.String(), "STREAM_REJECT_CODE_"))
}

// countingConn counts the bytes copied in both directions of a stream.
type countingConn struct {
	net.Conn
	c prometheus.Counter
}

func (c countingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.c.Add(float64(n))
	return n, err
}

func (c countingConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.c.Add(float64(n))
	return n, err
}

// CloseWrite keeps the half-close of the tunnel stream for pipe.
func (c countingConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Close()
}

// dial connects to the target from the signed configuration only; nothing
// from StreamOpen chooses the address (FR-CON-04). HTTPS targets get TLS
// from the ray, verified against the upstream CAs (FR-ACC-07).
func (a *Agent) dial(ctx context.Context, app *tunnelv1.RayApplication) (net.Conn, error) {
	proto := protocolLabel(app.GetProtocol())
	start := time.Now()
	c, err := a.dialTarget(ctx, app)
	if err != nil {
		a.o.Metrics.TargetDialFailures.WithLabelValues(proto).Inc()
		return nil, err
	}
	a.o.Metrics.TargetDialDuration.WithLabelValues(proto).Observe(time.Since(start).Seconds())
	return c, nil
}

func (a *Agent) dialTarget(ctx context.Context, app *tunnelv1.RayApplication) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, a.o.DialTimeout)
	defer cancel()
	c, err := a.o.DialTarget(ctx, "tcp", targetAddr(app))
	if err != nil {
		return nil, err
	}
	if app.GetProtocol() != commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_HTTPS {
		return c, nil
	}
	name := app.GetTlsServerName()
	if name == "" {
		name = app.GetTargetHost()
	}
	cfg := mtls.LegacyTargetClientConfig(name, a.o.Config.UpstreamRootsFor(app))
	cfg.NextProtos = []string{"http/1.1"}
	if !app.GetTlsVerify() {
		cfg.InsecureSkipVerify = true // #nosec G402 -- verification disabled by the administrator, audited by the control plane (FR-ACC-07).
	}
	tc := tls.Client(c, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = c.Close()
		return nil, err
	}
	return tc, nil
}

func pipe(a, b net.Conn) {
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	<-done
	_ = a.Close()
	_ = b.Close()
}

func (a *Agent) reject(conn net.Conn, open *tunnelv1.StreamOpen, claims *GrantClaims, code tunnelv1.StreamRejectCode, msg string) {
	// Count before answering, so the counter is current once the data
	// plane sees the rejection.
	a.o.Metrics.StreamRejects.WithLabelValues(rejectReason(code)).Inc()
	res := &tunnelv1.StreamOpenResult{Result: &tunnelv1.StreamOpenResult_Reject{Reject: &tunnelv1.StreamReject{Code: code, Message: msg}}}
	_ = conn.SetWriteDeadline(a.o.Now().Add(5 * time.Second))
	_ = tunnelframe.Write(conn, res, tunnelframe.MaxStreamHeaderFrame)
	_ = conn.Close()
	attrs := []any{"code", code.String(), "request_id", open.GetRequestId(), "application_id", open.GetApplicationId()}
	if claims != nil {
		attrs = append(attrs, "grant_jti", claims.JTI)
	}
	a.log.Info("stream rejected", attrs...)
	a.audit(open, claims, code)
}

// audit emits an IF-8 access.deny event for a rejected stream. The
// specification does not define ray events; the mapping is recorded in
// ADR-0015.
func (a *Agent) audit(open *tunnelv1.StreamOpen, claims *GrantClaims, code tunnelv1.StreamRejectCode) {
	a.mu.Lock()
	sink := a.sink
	a.mu.Unlock()
	if sink == nil || code == tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_DRAINING {
		return
	}
	id := a.o.State.Identity()
	appID := open.GetApplicationId()
	if claims != nil {
		appID = claims.AppID
	}
	if !resourceID.MatchString(appID) {
		return // no valid target to name; the log line above remains
	}
	eid, err1 := uuid.NewV7()
	did, err2 := uuid.NewV7()
	if err1 != nil || err2 != nil {
		return
	}
	actor := map[string]any{"type": "system", "id": id.RayID}
	ev := map[string]any{
		"id":        eid.String(),
		"time":      a.o.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		"class":     "access",
		"action":    "deny",
		"outcome":   "failure",
		"component": "ray",
		"target":    map[string]any{"type": "application", "id": appID},
		"details": map[string]any{
			"decision_id": did.String(),
			"reason":      "policy_denied",
			"reject_code": code.String(),
			"ray_id":      id.RayID,
		},
	}
	if claims != nil {
		actor = map[string]any{"type": "user", "id": claims.UserID}
		ev["session_id"] = claims.SessionID
		ev["details"].(map[string]any)["grant_jti"] = claims.JTI
	}
	ev["actor"] = actor
	if requestIDPattern.MatchString(open.GetRequestId()) {
		ev["request_id"] = open.GetRequestId()
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return
	}
	sink([]*commonv1.AuditRecord{{EventId: eid.String(), EventJson: raw}})
}

var resourceID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

const revokedMarker = "revoked"

// MarkRevoked records that the data plane revoked this ray, so it
// does not reconnect with its current certificate after a restart
// (FR-CON-05).
func (s *State) MarkRevoked() error {
	return writeFileAtomic(filepath.Join(s.Dir, revokedMarker), []byte("revoked\n"))
}

// IsRevoked reports whether MarkRevoked was called for the current identity.
func (s *State) IsRevoked() bool {
	_, err := os.Stat(filepath.Join(s.Dir, revokedMarker))
	return err == nil
}

// Reset removes identity and keys before a new enrollment.
func (s *State) Reset() error {
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range entries {
		if !e.IsDir() {
			errs = append(errs, os.Remove(filepath.Join(s.Dir, e.Name())))
		}
	}
	s.mu.Lock()
	s.id, s.cert, s.anchors, s.ca, s.cred = nil, nil, nil, nil, map[string]*ecdh.PrivateKey{}
	s.switchRec, s.pending = nil, nil
	s.mu.Unlock()
	return errors.Join(errs...)
}
