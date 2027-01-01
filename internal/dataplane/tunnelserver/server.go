// Package tunnelserver is the data plane end of the IF-3 tunnel
// (api/proto/zeroray/tunnel/v1/README.md, specification sections 5.4,
// 5.5, 6.3). It accepts ray tunnels that the edge (WS4) hands over
// after TLS with ALPN zeroray-tunnel/1 and client certificate
// verification, runs yamux as the server, answers Hello with HelloAck,
// forwards the signed ray configuration and the revocation list,
// keeps the tunnel registry, reports it with TunnelRegistryService
// .ReportTunnels, relays ray audit events with
// TelemetryService.ReportEvents, and opens data streams for the edge on the
// least-loaded healthy ray of a group (FR-CON-03).
//
// The Go interface towards the edge was agreed with WS4 on issue #33:
// ServeTunnel, OpenStream, ApplyConfig and ApplyRevocations.
package tunnelserver

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/tunnelframe"
)

// SupportedVersions are the IF-3 versions the data plane speaks: the
// current one and, once a version 2 exists, the previous one (section 6.3),
// highest first.
var SupportedVersions = []uint32{tunnelframe.ProtocolVersion}

// ErrNoTunnel is returned by OpenStream when no healthy ray of the
// group is reachable through this replica.
var ErrNoTunnel = errors.New("tunnelserver: no healthy ray tunnel for the ray group")

// Options configures a Server.
type Options struct {
	// ReplicaID is this data plane replica's name.
	ReplicaID string
	// Version is the data plane software version, reported to the
	// component registry (FR-ADM-04).
	Version string
	// EdgeAPI is the Edge API connection (the edge link pool of WS4), used
	// for ReportTunnels and ReportEvents. Nil disables reporting (tests).
	EdgeAPI grpc.ClientConnInterface
	// Logger; nil discards.
	Logger *slog.Logger
	// ConfigRevision returns the configuration revision the replica runs,
	// reported in every ReportTunnelsRequest (section 5.1). The control
	// plane's ACME challenge publisher waits for it (ADR-0076). Nil
	// reports 0.
	ConfigRevision func() uint64

	// Timing; zero values use the contract values.
	KeepaliveInterval time.Duration // 15 s
	KeepaliveTimeout  time.Duration // 45 s
	ReportInterval    time.Duration // 10 s
	// HandshakeTimeout bounds Hello and waiting for the first configuration
	// and revocation replay; 0 means 30 s.
	HandshakeTimeout time.Duration
	// StreamOpenTimeout closes a tunnel whose ray does not
	// acknowledge a new stream in time, so a dead ray host is noticed
	// within seconds rather than at the keepalive timeout (FR-CON-03); 0
	// means 3 s.
	StreamOpenTimeout time.Duration
	// ControlWriteTimeout bounds sending configuration and revocations to
	// all tunnels: a tunnel that has not taken its frames in time is
	// closed, so a stalled host delays neither the others nor the next
	// update (FR-CON-05); 0 means 5 s.
	ControlWriteTimeout time.Duration
	// DrainTimeout bounds a tunnel's drain when the data plane stops:
	// the tunnel gets Drain (the ray opens a replacement to another
	// replica first) and is closed once this replica holds no stream on
	// it, at the latest after DrainTimeout; 0 means 10 s, the remote
	// channel drain of the edge.
	DrainTimeout time.Duration
	// TunnelWait is how long the edge waits for a tunnel that
	// TunnelExpected expects, after the local tunnels and the peer relay
	// failed: the gap while a ray moves its tunnel during a rolling
	// update (NFR-OPS-01). 0 means 5 s; negative turns it off.
	TunnelWait time.Duration
	// Now returns the time; nil uses time.Now.
	Now func() time.Time
}

// Server holds the ray tunnels of one data plane replica.
type Server struct {
	o   Options
	log *slog.Logger

	mu         sync.Mutex
	configCh   chan struct{} // closed and replaced on every ApplyConfig
	groups     map[string]*edgev1.RayGroup
	rays       map[string]rayInfo
	revSerials map[string]bool // revoked certificate serials from the trust bundle
	// rootRotations are the signed root rotations of the trust bundle
	// (TrustBundle.ray_root_rotations, ADR-0094), relayed unchanged in
	// TrustUpdate to rays with the capability trust.root-rotation.
	rootRotations []*commonv1.SignedMessage
	tunnels       map[string]*tunnel // by tunnel ID
	closed        []*edgev1.TunnelStatus
	lastTunnel    map[string]time.Time // per ray group: when its last tunnel here ended
	stopping      atomic.Bool          // a tunnel drain for shutdown has started

	revMu          sync.Mutex
	replayComplete bool
	replayCh       chan struct{}
	grants         map[string]*tunnelv1.RevokedGrant
	scopes         map[string]*tunnelv1.RevokedScope
	// revokedConns holds every revoked ray ID with its control-plane-signed
	// RayRevocation (Revocation.signed_ray_revocation, ADR-0094), or nil
	// while only the unsigned form is known.
	revokedConns map[string]*commonv1.SignedMessage

	changed       chan struct{}
	events        chan *edgev1.TelemetryEvent
	pendingEvents [][]*edgev1.TelemetryEvent // sent, not yet acknowledged; relayEvents only
	running       atomic.Bool                // Run is active

	// Reconnect backoff of Run's streams; zero means retryBase and
	// retryMax. Tests shorten them.
	retryBase, retryMax time.Duration

	// beforeRegister, when set, runs in the handshake after the initial
	// TrustUpdate and ConfigUpdate and before the tunnel registers. Tests
	// use it to apply a snapshot in that window.
	beforeRegister func()
}

type rayInfo struct {
	groupID string
	state   edgev1.RayState
}

// New returns a server. Call Run to start reporting to the control plane.
func New(o Options) *Server {
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	def(&o.KeepaliveInterval, 15*time.Second)
	def(&o.KeepaliveTimeout, 45*time.Second)
	def(&o.ReportInterval, 10*time.Second)
	def(&o.HandshakeTimeout, 30*time.Second)
	def(&o.StreamOpenTimeout, 3*time.Second)
	def(&o.ControlWriteTimeout, 5*time.Second)
	def(&o.DrainTimeout, 10*time.Second)
	if o.TunnelWait == 0 {
		o.TunnelWait = 5 * time.Second
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Server{
		o: o, log: o.Logger,
		configCh:     make(chan struct{}),
		groups:       map[string]*edgev1.RayGroup{},
		rays:         map[string]rayInfo{},
		tunnels:      map[string]*tunnel{},
		lastTunnel:   map[string]time.Time{},
		replayCh:     make(chan struct{}),
		grants:       map[string]*tunnelv1.RevokedGrant{},
		scopes:       map[string]*tunnelv1.RevokedScope{},
		revokedConns: map[string]*commonv1.SignedMessage{},
		changed:      make(chan struct{}, 1),
		events:       make(chan *edgev1.TelemetryEvent, 4096),
	}
}

// ApplyConfig takes the full materialized snapshot of every configuration
// revision. It forwards a changed signed configuration to the rays of
// the group and closes tunnels of rays that are revoked or gone.
func (s *Server) ApplyConfig(snap *edgev1.ConfigSnapshot) {
	groups := map[string]*edgev1.RayGroup{}
	conns := map[string]rayInfo{}
	for _, g := range snap.GetRayGroups() {
		groups[g.GetRayGroupId()] = g
		for _, c := range g.GetRays() {
			conns[c.GetRayId()] = rayInfo{groupID: g.GetRayGroupId(), state: c.GetState()}
		}
	}
	serials := map[string]bool{}
	for _, sn := range snap.GetTrustBundle().GetRevokedCertificateSerials() {
		serials[normSerial(sn)] = true
	}
	rotations := snap.GetTrustBundle().GetRayRootRotations()
	s.mu.Lock()
	s.groups, s.rays, s.revSerials, s.rootRotations = groups, conns, serials, rotations
	close(s.configCh)
	s.configCh = make(chan struct{})
	ts := s.tunnelsLocked()
	s.mu.Unlock()
	jobs := make([]fanJob, 0, len(ts))
	for _, t := range ts {
		info, ok := conns[t.rayID]
		switch {
		case t.certSerial != "" && serials[t.certSerial]:
			// The TLS check at connect time is the edge's (WS4); a serial
			// revoked later must not keep a live tunnel (IF-3).
			jobs = append(jobs, fanJob{t: t, closeIfSlow: true, fn: func() { t.close(tunnelv1.CloseCode_CLOSE_CODE_SHUTDOWN, "certificate revoked") }})
		case !ok || info.groupID != t.groupID:
			// Not revoked: SHUTDOWN lets it reconnect and be admitted
			// again (ADR-0015 decision 4).
			jobs = append(jobs, fanJob{t: t, closeIfSlow: true, fn: func() { t.close(tunnelv1.CloseCode_CLOSE_CODE_SHUTDOWN, "ray no longer configured") }})
		case info.state == edgev1.RayState_RAY_STATE_REVOKED || info.state == edgev1.RayState_RAY_STATE_UNSPECIFIED:
			jobs = append(jobs, fanJob{t: t, closeIfSlow: true, fn: t.revokeRay})
		default:
			// A configuration update that is slow to leave (a saturated
			// link) does not close the tunnel: the ray keeps
			// enforcing the configuration it has, and pick prefers
			// rays that are up to date (ADR-0015 decision 3). A changed
			// list of root rotations goes first, so the ray holds a new
			// root before it verifies a configuration signed under it
			// (ADR-0094 decision 3.6).
			sm := groups[t.groupID].GetRayConfig()
			jobs = append(jobs, fanJob{t: t, fn: func() {
				if t.sendTrust() {
					t.sendConfig(sm)
				}
			}})
		}
	}
	s.fanOut(jobs)
	s.notifyChanged()
}

// fanJob is one tunnel's share of a fan-out.
type fanJob struct {
	t           *tunnel
	fn          func()
	closeIfSlow bool // close the tunnel if fn has not returned after ControlWriteTimeout
}

// fanOut runs the jobs concurrently. A job with closeIfSlow that is still
// running after ControlWriteTimeout has its tunnel closed, which also ends
// its blocked write, and fanOut waits for it, so successive revocation
// calls keep their order per tunnel. Other jobs (configuration updates) are
// waited for only up to ControlWriteTimeout and then finish in the
// background, bounded by the keepalive timeout; they are not ordered among
// themselves, which is harmless because the ray applies only the
// newest revision and sendConfig drops superseded frames.
func (s *Server) fanOut(jobs []fanJob) {
	var must sync.WaitGroup
	others := make(chan struct{}, len(jobs))
	nOthers := 0
	for _, j := range jobs {
		done := make(chan struct{})
		if j.closeIfSlow {
			must.Add(1)
		} else {
			nOthers++
		}
		go func() {
			defer close(done)
			if j.closeIfSlow {
				defer must.Done()
			} else {
				defer func() { others <- struct{}{} }()
			}
			j.fn()
		}()
		go func() {
			timer := time.NewTimer(s.o.ControlWriteTimeout)
			defer timer.Stop()
			select {
			case <-done:
			case <-timer.C:
				if j.closeIfSlow {
					s.log.Warn("ray not taking control frames, closing tunnel", "tunnel_id", j.t.id, "ray_id", j.t.rayID)
					j.t.close(tunnelv1.CloseCode_CLOSE_CODE_UNSPECIFIED, "")
				} else {
					s.log.Info("configuration update still queued on a busy tunnel", "tunnel_id", j.t.id, "ray_id", j.t.rayID)
				}
			}
		}()
	}
	timer := time.NewTimer(s.o.ControlWriteTimeout)
	defer timer.Stop()
wait:
	for range nOthers {
		select {
		case <-others:
		case <-timer.C:
			break wait // the rest finish in the background
		}
	}
	must.Wait()
}

// normSerial brings a certificate serial in hex to one form: lower case,
// no leading zeros, so byte-wise and numeric hex compare equal.
func normSerial(sn string) string {
	sn = strings.TrimLeft(strings.ToLower(sn), "0")
	if sn == "" {
		return "0"
	}
	return sn
}

// ApplyRevocations forwards revocations from WatchRevocations to the
// rays (IF-3 Revoke, ADR-0010): grants and scopes go to every tunnel,
// a ray revocation to that ray's tunnels only, which are then
// closed (FR-CON-05). replayComplete marks the end of the initial replay;
// tunnels wait for it before their initial Revoke.
func (s *Server) ApplyRevocations(revs []*edgev1.Revocation, replayComplete bool) {
	now := s.o.Now()
	msg := &tunnelv1.Revoke{}
	var revokedConns []string
	s.revMu.Lock()
	for _, r := range revs {
		switch t := r.GetTarget().(type) {
		case *edgev1.Revocation_GrantJti:
			g := &tunnelv1.RevokedGrant{Jti: t.GrantJti, KeepUntil: r.GetKeepUntil()}
			if g.GetKeepUntil() == nil {
				s.log.Warn("grant revocation without keep_until", "sequence", r.GetSequence())
				continue
			}
			s.grants[t.GrantJti] = g
			msg.Grants = append(msg.Grants, g)
		case *edgev1.Revocation_SessionTokenSha256:
			if r.GetSessionId() == "" {
				s.log.Error("session revocation without session_id; rays cannot match it", "sequence", r.GetSequence())
				continue
			}
			s.addScope(msg, &tunnelv1.RevokedScope{Target: &tunnelv1.RevokedScope_SessionId{SessionId: r.GetSessionId()}, RevokedAt: r.GetRevokedAt(), KeepUntil: r.GetKeepUntil()}, r)
		case *edgev1.Revocation_UserId:
			s.addScope(msg, &tunnelv1.RevokedScope{Target: &tunnelv1.RevokedScope_UserId{UserId: t.UserId}, RevokedAt: r.GetRevokedAt(), KeepUntil: r.GetKeepUntil()}, r)
		case *edgev1.Revocation_ApplicationId:
			s.addScope(msg, &tunnelv1.RevokedScope{Target: &tunnelv1.RevokedScope_ApplicationId{ApplicationId: t.ApplicationId}, RevokedAt: r.GetRevokedAt(), KeepUntil: r.GetKeepUntil()}, r)
		case *edgev1.Revocation_RayId:
			// Keep a signed form once one arrived: a later unsigned
			// record (a control plane without signing during an
			// upgrade) does not take it away (ADR-0094 decision 2.3).
			if signed := r.GetSignedRayRevocation(); signed != nil || s.revokedConns[t.RayId] == nil {
				s.revokedConns[t.RayId] = signed
			}
			revokedConns = append(revokedConns, t.RayId)
		}
	}
	s.pruneLocked(now)
	if replayComplete && !s.replayComplete {
		s.replayComplete = true
		close(s.replayCh)
	}
	s.revMu.Unlock()

	// Revocations keep the fail-safe: a tunnel that cannot take them in
	// time is closed (FR-CON-05, NFR-SEC-03).
	var jobs []fanJob
	for _, t := range s.tunnelsSnapshot() {
		switch {
		case slices.Contains(revokedConns, t.rayID):
			jobs = append(jobs, fanJob{t: t, closeIfSlow: true, fn: t.revokeRay})
		case len(msg.GetGrants())+len(msg.GetScopes()) > 0 && t.initialRevokeSent():
			m := &tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_Revoke{Revoke: proto.Clone(msg).(*tunnelv1.Revoke)}}
			jobs = append(jobs, fanJob{t: t, closeIfSlow: true, fn: func() { t.send(m) }})
		}
	}
	s.fanOut(jobs)
}

func (s *Server) addScope(msg *tunnelv1.Revoke, sc *tunnelv1.RevokedScope, r *edgev1.Revocation) {
	if sc.GetRevokedAt() == nil || sc.GetKeepUntil() == nil {
		s.log.Warn("scope revocation without revoked_at or keep_until", "sequence", r.GetSequence())
		return
	}
	key := scopeKey(sc)
	if cur, ok := s.scopes[key]; ok {
		// Keep the widest coverage.
		if cur.GetRevokedAt().AsTime().After(sc.GetRevokedAt().AsTime()) {
			sc.RevokedAt = cur.GetRevokedAt()
		}
		if cur.GetKeepUntil().AsTime().After(sc.GetKeepUntil().AsTime()) {
			sc.KeepUntil = cur.GetKeepUntil()
		}
	}
	s.scopes[key] = sc
	msg.Scopes = append(msg.Scopes, sc)
}

func scopeKey(sc *tunnelv1.RevokedScope) string {
	switch t := sc.GetTarget().(type) {
	case *tunnelv1.RevokedScope_SessionId:
		return "s/" + t.SessionId
	case *tunnelv1.RevokedScope_UserId:
		return "u/" + t.UserId
	case *tunnelv1.RevokedScope_ApplicationId:
		return "a/" + t.ApplicationId
	}
	return ""
}

func (s *Server) pruneLocked(now time.Time) {
	for k, g := range s.grants {
		if now.After(g.GetKeepUntil().AsTime()) {
			delete(s.grants, k)
		}
	}
	for k, sc := range s.scopes {
		if now.After(sc.GetKeepUntil().AsTime()) {
			delete(s.scopes, k)
		}
	}
}

// initialRevoke returns every entry still within keep_until, after waiting
// for the end of the revocation replay (ADR-0010 decision 5).
func (s *Server) initialRevoke(ctx context.Context) (*tunnelv1.Revoke, error) {
	s.revMu.Lock()
	ch := s.replayCh
	s.revMu.Unlock()
	select {
	case <-ch:
	case <-ctx.Done():
		return nil, errors.New("tunnelserver: revocation replay not complete")
	}
	s.revMu.Lock()
	defer s.revMu.Unlock()
	s.pruneLocked(s.o.Now())
	r := &tunnelv1.Revoke{}
	for _, g := range s.grants {
		r.Grants = append(r.Grants, proto.Clone(g).(*tunnelv1.RevokedGrant))
	}
	for _, sc := range s.scopes {
		r.Scopes = append(r.Scopes, proto.Clone(sc).(*tunnelv1.RevokedScope))
	}
	return r, nil
}

func (s *Server) rayRevoked(id string) bool {
	s.revMu.Lock()
	defer s.revMu.Unlock()
	_, ok := s.revokedConns[id]
	return ok
}

// rayRevocation returns the control-plane-signed RayRevocation of a revoked
// ray, or nil when none is held. The data plane relays it unchanged and
// cannot read anything from it (ADR-0094 decision 2.3).
func (s *Server) rayRevocation(id string) *commonv1.SignedMessage {
	s.revMu.Lock()
	defer s.revMu.Unlock()
	return s.revokedConns[id]
}

// rayRootRotations returns the signed root rotations of the trust bundle
// (ADR-0094 decision 3.6).
func (s *Server) rayRootRotations() []*commonv1.SignedMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rootRotations
}

// rayAdmission waits until the configuration knows the ray and
// returns its group, or the close code that refuses it.
func (s *Server) rayAdmission(ctx context.Context, id string) (rayInfo, tunnelv1.CloseCode, string) {
	for {
		s.mu.Lock()
		info, ok := s.rays[id]
		ch := s.configCh
		s.mu.Unlock()
		if ok {
			switch info.state {
			case edgev1.RayState_RAY_STATE_ACTIVE, edgev1.RayState_RAY_STATE_DISABLED:
				return info, tunnelv1.CloseCode_CLOSE_CODE_UNSPECIFIED, ""
			default:
				return info, tunnelv1.CloseCode_CLOSE_CODE_REVOKED, "ray revoked"
			}
		}
		select {
		case <-ch:
		case <-ctx.Done():
			// Not (yet) in the configuration, for example right after
			// enrollment: the ray retries.
			return info, tunnelv1.CloseCode_CLOSE_CODE_SHUTDOWN, "ray not in the configuration yet"
		}
	}
}

func (s *Server) certRevoked(serial string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revSerials[serial]
}

// handshakeTrust returns the root rotations and the group's signed
// configuration of one snapshot, read together, so that a handshake never
// sends a configuration signed under a root whose rotation it did not send
// first (ADR-0094 decision 3.6).
func (s *Server) handshakeTrust(groupID string) ([]*commonv1.SignedMessage, *commonv1.SignedMessage) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rootRotations, s.groups[groupID].GetRayConfig()
}

func (s *Server) groupConfig(groupID string) *commonv1.SignedMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.groups[groupID].GetRayConfig()
}

func (s *Server) rayState(id string) (rayInfo, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.rays[id]
	return c, ok
}

func (s *Server) tunnelsSnapshot() []*tunnel {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tunnelsLocked()
}

func (s *Server) tunnelsLocked() []*tunnel {
	out := make([]*tunnel, 0, len(s.tunnels))
	for _, t := range s.tunnels {
		out = append(out, t)
	}
	return out
}

func (s *Server) addTunnel(t *tunnel) {
	s.mu.Lock()
	s.tunnels[t.id] = t
	s.mu.Unlock()
	s.notifyChanged()
}

func (s *Server) removeTunnel(t *tunnel) {
	st := t.status()
	st.State = edgev1.TunnelState_TUNNEL_STATE_CLOSED
	s.mu.Lock()
	delete(s.tunnels, t.id)
	now := s.o.Now()
	s.lastTunnel[t.groupID] = now
	for g, at := range s.lastTunnel {
		if now.Sub(at) >= tunnelRecentWindow {
			delete(s.lastTunnel, g)
		}
	}
	if s.o.EdgeAPI != nil { // nothing reports closed tunnels without it
		s.closed = append(s.closed, st)
		if len(s.closed) > maxClosedReports {
			s.closed = s.closed[len(s.closed)-maxClosedReports:]
		}
	}
	s.mu.Unlock()
	s.notifyChanged()
}

// maxClosedReports bounds closed tunnels kept for the registry report while
// the edge link is down.
const maxClosedReports = 4096

func (s *Server) notifyChanged() {
	select {
	case s.changed <- struct{}{}:
	default:
	}
}

// Tunnels returns the status of every open tunnel, for tests and the
// registry report.
func (s *Server) Tunnels() []*edgev1.TunnelStatus {
	ts := s.tunnelsSnapshot()
	out := make([]*edgev1.TunnelStatus, 0, len(ts))
	for _, t := range ts {
		out = append(out, t.status())
	}
	return out
}

func ts(t time.Time) *timestamppb.Timestamp {
	if t.IsZero() {
		return nil
	}
	return timestamppb.New(t)
}
