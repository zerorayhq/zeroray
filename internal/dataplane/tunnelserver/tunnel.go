package tunnelserver

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/hashicorp/yamux"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/raytrust"
	"github.com/zerorayhq/zeroray/internal/contracts/tunnelframe"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
)

// tunnel is one ray tunnel.
type tunnel struct {
	s           *Server
	id          string
	rayID       string
	certSerial  string // lower-case hex, as in TrustBundle.revoked_certificate_serials
	groupID     string
	version     uint32
	hello       *tunnelv1.Hello
	connectedAt time.Time
	session     *yamux.Session
	control     net.Conn

	writeMu sync.Mutex

	mu         sync.Mutex
	health     *tunnelv1.Health
	healthAt   time.Time
	draining   bool
	configRev  uint64 // revision announced in Hello or last queued by sendConfig
	revokeSent bool
	// trustCapable is set when the ray announced trust.root-rotation: only
	// such a ray gets TrustUpdate (ADR-0094 decision 3.8).
	trustCapable bool
	// trustMu serializes sendTrust; trustSent is the list of root
	// rotations last relayed in a TrustUpdate, guarded by trustMu.
	trustMu   sync.Mutex
	trustSent []*commonv1.SignedMessage
	// firstUse tracks first-use SSH streams for SshHostKeyReport (ADR-0050).
	firstUse firstUseStreams

	localOpen     atomic.Int64
	configPending atomic.Int32 // configuration updates not yet written
	lastPong      atomic.Int64
	nonce         atomic.Uint64
	closeOnce     sync.Once
	done          chan struct{}
}

// ServeTunnel serves one ray tunnel on a TLS connection that
// negotiated ALPN zeroray-tunnel/1 and presented a verified ray
// certificate. It blocks until the tunnel ends and closes conn.
func (s *Server) ServeTunnel(ctx context.Context, conn *tls.Conn) error {
	defer func() { _ = conn.Close() }()
	cs := conn.ConnectionState()
	if cs.NegotiatedProtocol != tunnelframe.ALPN || len(cs.PeerCertificates) == 0 {
		return errors.New("tunnelserver: connection without ALPN zeroray-tunnel/1 or client certificate")
	}
	leaf := cs.PeerCertificates[0]
	peer, err := mtls.IDFromCert(leaf)
	if err != nil {
		return fmt.Errorf("tunnelserver: peer certificate: %w", err)
	}
	if peer.Role != mtls.RoleRay {
		return fmt.Errorf("tunnelserver: peer role %q is not a ray", peer.Role)
	}
	serial := normSerial(leaf.SerialNumber.Text(16))
	if s.certRevoked(serial) {
		return fmt.Errorf("tunnelserver: certificate %s of ray %s is revoked", serial, peer.Name)
	}
	return s.serve(ctx, conn, peer.Name, serial)
}

// serve runs the tunnel for an authenticated ray ID and the serial of
// its certificate (lower-case hex, empty in tests that call it on plain
// connections).
func (s *Server) serve(ctx context.Context, conn net.Conn, rayID, certSerial string) error {
	ycfg := yamux.DefaultConfig()
	ycfg.EnableKeepAlive = false
	ycfg.LogOutput = io.Discard
	ycfg.MaxStreamWindowSize = 1 << 20
	ycfg.StreamOpenTimeout = s.o.StreamOpenTimeout
	// ConnectionWriteTimeout bounds every frame of the session, data
	// included, so it must cover draining a full send queue on a slow link
	// (1,000 streams of 32 KiB frames). Control writes to all tunnels are
	// bounded separately by fanOut (ControlWriteTimeout).
	ycfg.ConnectionWriteTimeout = s.o.KeepaliveTimeout
	ycfg.StreamCloseTimeout = 30 * time.Second
	session, err := yamux.Server(conn, ycfg)
	if err != nil {
		return err
	}
	defer func() { _ = session.Close() }()

	hctx, cancel := context.WithTimeout(ctx, s.o.HandshakeTimeout)
	defer cancel()
	control, err := acceptControl(hctx, session)
	if err != nil {
		return err
	}
	_ = control.SetReadDeadline(time.Now().Add(s.o.HandshakeTimeout))
	first := &tunnelv1.ControlMessage{}
	if err := tunnelframe.Read(control, first, tunnelframe.MaxControlFrame); err != nil {
		writeClose(control, tunnelv1.CloseCode_CLOSE_CODE_PROTOCOL_ERROR, "first frame unreadable")
		return fmt.Errorf("tunnelserver: Hello: %w", err)
	}
	_ = control.SetReadDeadline(time.Time{})
	hello := first.GetHello()
	if hello == nil {
		refuse(control, tunnelv1.CloseCode_CLOSE_CODE_PROTOCOL_ERROR, "first frame is not Hello")
		return errors.New("tunnelserver: first frame is not Hello")
	}
	if hello.GetRayId() != rayID {
		refuse(control, tunnelv1.CloseCode_CLOSE_CODE_IDENTITY_MISMATCH, "ray_id differs from the certificate")
		return fmt.Errorf("tunnelserver: Hello ray %q, certificate %q", hello.GetRayId(), rayID)
	}
	version, ok := negotiate(hello.GetSupportedVersions())
	if !ok {
		refuse(control, tunnelv1.CloseCode_CLOSE_CODE_VERSION_UNSUPPORTED, "no common protocol version")
		return fmt.Errorf("tunnelserver: ray %s offers versions %v", rayID, hello.GetSupportedVersions())
	}
	if s.rayRevoked(rayID) {
		refuseRevoked(control, s.rayRevocation(rayID))
		return fmt.Errorf("tunnelserver: ray %s is revoked", rayID)
	}
	info, code, msg := s.rayAdmission(hctx, rayID)
	if code == tunnelv1.CloseCode_CLOSE_CODE_REVOKED {
		refuseRevoked(control, s.rayRevocation(rayID))
		return fmt.Errorf("tunnelserver: ray %s refused: %s", rayID, msg)
	}
	if code != tunnelv1.CloseCode_CLOSE_CODE_UNSPECIFIED {
		refuse(control, code, msg)
		return fmt.Errorf("tunnelserver: ray %s refused: %s", rayID, msg)
	}
	tid, err := uuid.NewV7()
	if err != nil {
		return err
	}
	t := &tunnel{
		s: s, id: tid.String(), rayID: rayID, certSerial: certSerial, groupID: info.groupID, version: version, hello: hello,
		connectedAt: s.o.Now(), session: session, control: control, configRev: hello.GetConfigRevision(),
		trustCapable: slices.Contains(hello.GetCapabilities(), raytrust.Capability),
		done:         make(chan struct{}),
	}
	t.lastPong.Store(time.Now().UnixNano())
	ack := &tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_HelloAck{HelloAck: &tunnelv1.HelloAck{
		SelectedVersion:   version,
		TunnelId:          t.id,
		ReplicaId:         s.o.ReplicaID,
		KeepaliveInterval: durationpb.New(15 * time.Second),
		KeepaliveTimeout:  durationpb.New(45 * time.Second),
	}}}
	if err := t.write(ack); err != nil {
		return err
	}
	// Root rotations before anything signed, so a ray that missed a
	// rotation while offline holds the new root before it verifies a
	// configuration or a ray revocation signed under it (ADR-0094
	// decision 3.6). Then the configuration, so a fresh ray has keys and
	// allow-list before it can be asked to accept a stream. Both come
	// from one snapshot.
	rotations, cfg := s.handshakeTrust(t.groupID)
	if _, ok := t.sendTrustList(rotations); !ok {
		return errors.New("tunnelserver: TrustUpdate not written")
	}
	t.sendConfig(cfg)
	go t.readLoop()
	if s.beforeRegister != nil {
		s.beforeRegister()
	}
	// Registered before the initial Revoke so that ApplyRevocations sees the
	// tunnel; it takes no streams until revokeSent (usable).
	s.addTunnel(t)
	defer s.removeTunnel(t)
	// A snapshot applied between the read above and the registration was
	// not relayed by ApplyConfig. Its root rotations go now (nothing when
	// unchanged), then its configuration: always after a changed list,
	// because the ray may have refused the configuration it got while it
	// lacked the new root and configRev would suppress the resend.
	// Both run concurrently with ApplyConfig's jobs from here on: the list
	// is read under trustMu, and sendConfigAgain never sends a revision
	// older than one already queued.
	sent, ok := t.sendTrustCurrent()
	if !ok {
		return errors.New("tunnelserver: TrustUpdate not written")
	}
	if cur := s.groupConfig(t.groupID); sent || !proto.Equal(cur, cfg) {
		t.sendConfigAgain(cur, sent)
	}
	initial, err := s.initialRevoke(hctx)
	if err != nil {
		t.close(tunnelv1.CloseCode_CLOSE_CODE_SHUTDOWN, "revocation list not available")
		return err
	}
	if err := t.write(&tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_Revoke{Revoke: initial}}); err != nil {
		t.close(tunnelv1.CloseCode_CLOSE_CODE_SHUTDOWN, "write failed")
		return err
	}
	t.mu.Lock()
	t.revokeSent = true
	t.mu.Unlock()
	// Entries applied between the snapshot and revokeSent were not forwarded
	// by ApplyRevocations; a second full list closes that gap (entries are
	// idempotent on the ray).
	if again, err := s.initialRevoke(hctx); err == nil && len(again.GetGrants())+len(again.GetScopes()) > 0 {
		t.send(&tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_Revoke{Revoke: again}})
	}
	if s.rayRevoked(rayID) {
		t.revokeRay()
		return nil
	}
	s.notifyChanged()
	s.log.Info("tunnel connected", "tunnel_id", t.id, "ray_id", rayID, "ray_group_id", t.groupID, "version", version)
	go t.keepalive()
	go t.rejectRayStreams()
	select {
	case <-t.done:
	case <-ctx.Done():
		t.drainAndClose()
	}
	s.log.Info("tunnel closed", "tunnel_id", t.id, "ray_id", rayID)
	return nil
}

func acceptControl(ctx context.Context, session *yamux.Session) (net.Conn, error) {
	type res struct {
		c   net.Conn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := session.Accept()
		ch <- res{c, err}
	}()
	select {
	case r := <-ch:
		return r.c, r.err
	case <-ctx.Done():
		_ = session.Close()
		return nil, errors.New("tunnelserver: no control stream")
	}
}

// negotiate picks the highest version both sides support.
func negotiate(offered []uint32) (uint32, bool) {
	for _, v := range SupportedVersions {
		if slices.Contains(offered, v) {
			return v, true
		}
	}
	return 0, false
}

// refuse sends Close during the handshake and gives the frame time to reach
// the ray before the session goes away.
func refuse(control net.Conn, code tunnelv1.CloseCode, msg string) {
	refuseWith(control, &tunnelv1.Close{Code: code, Message: msg})
}

// refuseRevoked refuses a revoked ray during the handshake with
// CLOSE_CODE_REVOKED and, when the data plane holds one, the signed
// RayRevocation, so a ray that reconnects after its revocation stops for
// good without trusting the data plane (ADR-0094 decision 2.3).
func refuseRevoked(control net.Conn, signed *commonv1.SignedMessage) {
	refuseWith(control, revokedClose(signed))
}

func refuseWith(control net.Conn, cl *tunnelv1.Close) {
	writeCloseFrame(control, cl)
	_ = control.Close() // half-close: flushes the frame, then FIN
	_ = control.SetReadDeadline(time.Now().Add(time.Second))
	_, _ = io.Copy(io.Discard, control)
}

// revokedClose is the Close for a revoked ray: CLOSE_CODE_REVOKED with the
// signed RayRevocation, if any, relayed unchanged.
func revokedClose(signed *commonv1.SignedMessage) *tunnelv1.Close {
	return &tunnelv1.Close{Code: tunnelv1.CloseCode_CLOSE_CODE_REVOKED, Message: "ray revoked", RayRevocation: signed}
}

func writeClose(w net.Conn, code tunnelv1.CloseCode, msg string) {
	writeCloseFrame(w, &tunnelv1.Close{Code: code, Message: msg})
}

func writeCloseFrame(w net.Conn, cl *tunnelv1.Close) {
	_ = w.SetWriteDeadline(time.Now().Add(time.Second))
	_ = tunnelframe.Write(w, &tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_Close{Close: cl}}, tunnelframe.MaxControlFrame)
}

func (t *tunnel) write(m *tunnelv1.ControlMessage) error {
	return t.writeWithin(m, t.s.o.ControlWriteTimeout, nil)
}

// writeWithin writes one control frame with write deadline d. skip, checked
// once the frame's turn has come, drops a frame that is no longer needed.
// yamux applies the deadline while the frame waits for send window, so a
// large frame on a busy link needs a longer d than ControlWriteTimeout.
func (t *tunnel) writeWithin(m *tunnelv1.ControlMessage, d time.Duration, skip func() bool) error {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	if skip != nil && skip() {
		return nil
	}
	_ = t.control.SetWriteDeadline(time.Now().Add(d))
	err := tunnelframe.Write(t.control, m, tunnelframe.MaxControlFrame)
	_ = t.control.SetWriteDeadline(time.Time{})
	return err
}

func (t *tunnel) send(m *tunnelv1.ControlMessage) {
	if err := t.write(m); err != nil {
		t.close(tunnelv1.CloseCode_CLOSE_CODE_UNSPECIFIED, "")
	}
}

func (t *tunnel) initialRevokeSent() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.revokeSent
}

// sendConfig forwards the group's signed configuration when its revision
// differs from what the ray runs. The data plane reads the revision
// only to avoid resending; the ray verifies the envelope.
func (t *tunnel) sendConfig(sm *commonv1.SignedMessage) {
	t.sendConfigAgain(sm, false)
}

// sendConfigAgain is sendConfig; with force it also sends a revision equal
// to the one last queued, for a ray that may have refused it while it
// lacked the root it is signed under. It never sends a revision older than
// the one last queued: the ray applies only the newest revision, and a
// concurrent sender may already have queued a newer one.
func (t *tunnel) sendConfigAgain(sm *commonv1.SignedMessage, force bool) {
	if sm == nil {
		return
	}
	cfg := &tunnelv1.RayConfig{}
	if err := proto.Unmarshal(sm.GetPayload(), cfg); err != nil {
		t.s.log.Warn("unreadable ray configuration", "ray_group_id", t.groupID)
		return
	}
	t.mu.Lock()
	if t.configRev != 0 && (cfg.GetRevision() < t.configRev || (cfg.GetRevision() == t.configRev && !force)) {
		t.mu.Unlock()
		return
	}
	rev := cfg.GetRevision()
	t.configRev = rev
	t.configPending.Add(1) // before unlocking, so pick never sees the new revision as sent
	t.mu.Unlock()
	defer t.configPending.Add(-1)
	// The ray applies only the newest revision (signed.proto), so a
	// frame overtaken by a newer one while it waited is dropped. The
	// deadline is the keepalive timeout: a configuration frame may need
	// several send windows on a busy link (ADR-0015 decision 3).
	superseded := func() bool {
		t.mu.Lock()
		defer t.mu.Unlock()
		return t.configRev != rev
	}
	m := &tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_ConfigUpdate{ConfigUpdate: &tunnelv1.ConfigUpdate{Config: sm}}}
	if err := t.writeWithin(m, t.s.o.KeepaliveTimeout, superseded); err != nil {
		t.close(tunnelv1.CloseCode_CLOSE_CODE_UNSPECIFIED, "")
	}
}

// sendTrust relays the trust bundle's signed root rotations in a
// TrustUpdate when the ray announced trust.root-rotation and the list
// differs from the one last relayed on this tunnel (ADR-0094 decision 3.6).
// An empty list is never sent. It returns false when the write failed and
// the tunnel was closed.
func (t *tunnel) sendTrust() bool {
	_, ok := t.sendTrustCurrent()
	return ok
}

// sendTrustCurrent is sendTrust that also reports whether a TrustUpdate
// went out.
func (t *tunnel) sendTrustCurrent() (sent, ok bool) {
	if !t.trustCapable {
		return false, true
	}
	t.trustMu.Lock()
	defer t.trustMu.Unlock()
	// Read under trustMu, so the newest list is always the last one sent.
	return t.sendTrustLocked(t.s.rayRootRotations())
}

// sendTrustList is sendTrust with a given list, for the handshake, which
// reads the list together with the configuration. sent reports whether a
// TrustUpdate went out.
func (t *tunnel) sendTrustList(list []*commonv1.SignedMessage) (sent, ok bool) {
	if !t.trustCapable {
		return false, true
	}
	t.trustMu.Lock()
	defer t.trustMu.Unlock()
	return t.sendTrustLocked(list)
}

func (t *tunnel) sendTrustLocked(list []*commonv1.SignedMessage) (sent, ok bool) {
	if slices.EqualFunc(list, t.trustSent, func(a, b *commonv1.SignedMessage) bool { return proto.Equal(a, b) }) {
		return false, true
	}
	if len(list) > 0 {
		m := &tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_TrustUpdate{TrustUpdate: &tunnelv1.TrustUpdate{RootRotations: list}}}
		// Like a configuration, the frame may need several send windows
		// on a busy link.
		if err := t.writeWithin(m, t.s.o.KeepaliveTimeout, nil); err != nil {
			t.close(tunnelv1.CloseCode_CLOSE_CODE_UNSPECIFIED, "")
			return false, false
		}
		sent = true
	}
	t.trustSent = list
	return sent, true
}

// revokeRay tells the ray it is revoked and closes the tunnel
// (FR-CON-05). Both forms go out: ray_revoked for rays built before
// ADR-0094 and, when held, the signed RayRevocation in Revoke and Close,
// which the ray verifies before it stops for good (ADR-0094 decision 2.3).
// A changed list of root rotations goes first, so the ray can verify a
// revocation signed under a new root.
func (t *tunnel) revokeRay() {
	signed := t.s.rayRevocation(t.rayID)
	if signed != nil {
		t.sendTrust()
	}
	_ = t.write(&tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_Revoke{Revoke: &tunnelv1.Revoke{RayRevoked: true, RayRevocation: signed}}})
	t.closeWith(revokedClose(signed))
}

// drainAndClose ends the tunnel when the data plane stops (IF-3 Drain,
// "sent by the data plane before it shuts down"): it announces Drain, so
// the ray opens a replacement tunnel to another replica before this one
// goes (make-before-break) and this replica opens no new stream on it,
// waits until the streams this replica holds on it have ended, at most
// DrainTimeout, and then closes it.
func (t *tunnel) drainAndClose() {
	t.s.stopping.Store(true)
	deadline := t.s.o.Now().Add(t.s.o.DrainTimeout)
	t.mu.Lock()
	t.draining = true
	t.mu.Unlock()
	t.s.notifyChanged()
	if !t.lockWriteWithin(100 * time.Millisecond) {
		// A writer is stuck on a stalled ray: no Drain can go out, so
		// there is no handover to wait for.
		t.s.log.Info("tunnel busy, closing without Drain", "tunnel_id", t.id, "ray_id", t.rayID)
		t.close(tunnelv1.CloseCode_CLOSE_CODE_UNSPECIFIED, "")
		return
	}
	_ = t.control.SetWriteDeadline(time.Now().Add(time.Second))
	err := tunnelframe.Write(t.control, &tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_Drain{
		Drain: &tunnelv1.Drain{Deadline: timestamppb.New(deadline)},
	}}, tunnelframe.MaxControlFrame)
	_ = t.control.SetWriteDeadline(time.Time{})
	t.writeMu.Unlock()
	if err != nil {
		t.close(tunnelv1.CloseCode_CLOSE_CODE_UNSPECIFIED, "")
		return
	}
	timer := time.NewTimer(t.s.o.DrainTimeout)
	defer timer.Stop()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for t.localOpen.Load() > 0 {
		select {
		case <-t.done:
			return
		case <-timer.C:
			t.s.log.Info("tunnel drain timed out", "tunnel_id", t.id, "ray_id", t.rayID, "open_streams", t.localOpen.Load())
			t.close(tunnelv1.CloseCode_CLOSE_CODE_SHUTDOWN, "data plane stopping")
			return
		case <-tick.C:
		}
	}
	t.close(tunnelv1.CloseCode_CLOSE_CODE_SHUTDOWN, "data plane stopping")
}

func (t *tunnel) close(code tunnelv1.CloseCode, msg string) {
	t.closeWith(&tunnelv1.Close{Code: code, Message: msg})
}

func (t *tunnel) closeWith(cl *tunnelv1.Close) {
	t.closeOnce.Do(func() {
		// Send Close unless another write keeps the stream busy for long: a
		// writer blocked on a stalled ray must not delay the close.
		if cl.GetCode() != tunnelv1.CloseCode_CLOSE_CODE_UNSPECIFIED && t.lockWriteWithin(100*time.Millisecond) {
			writeCloseFrame(t.control, cl)
			t.writeMu.Unlock()
		}
		_ = t.session.Close()
		close(t.done)
	})
}

// lockWriteWithin takes writeMu if it becomes free within d.
func (t *tunnel) lockWriteWithin(d time.Duration) bool {
	deadline := time.Now().Add(d)
	for !t.writeMu.TryLock() {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(5 * time.Millisecond)
	}
	return true
}

func (t *tunnel) readLoop() {
	for {
		m := &tunnelv1.ControlMessage{}
		if err := tunnelframe.Read(t.control, m, tunnelframe.MaxControlFrame); err != nil {
			if errors.Is(err, tunnelframe.ErrFrameTooLarge) || errors.Is(err, tunnelframe.ErrEmptyFrame) {
				t.close(tunnelv1.CloseCode_CLOSE_CODE_PROTOCOL_ERROR, "bad control frame")
				return
			}
			t.close(tunnelv1.CloseCode_CLOSE_CODE_UNSPECIFIED, "")
			return
		}
		switch msg := m.GetMessage().(type) {
		case *tunnelv1.ControlMessage_Ping:
			t.send(&tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_Pong{
				Pong: &tunnelv1.Pong{Nonce: msg.Ping.GetNonce(), PingSentAt: msg.Ping.GetSentAt()},
			}})
		case *tunnelv1.ControlMessage_Pong:
			t.lastPong.Store(time.Now().UnixNano())
		case *tunnelv1.ControlMessage_Health:
			t.mu.Lock()
			t.health, t.healthAt = msg.Health, t.s.o.Now()
			if msg.Health.GetStatus() == commonv1.ComponentStatus_COMPONENT_STATUS_DRAINING {
				t.draining = true
			}
			t.mu.Unlock()
			t.s.notifyChanged()
		case *tunnelv1.ControlMessage_Drain:
			t.mu.Lock()
			t.draining = true
			t.mu.Unlock()
			t.s.notifyChanged()
		case *tunnelv1.ControlMessage_Events:
			for _, a := range msg.Events.GetAudit() {
				t.s.relayEvent(&edgev1.TelemetryEvent{RelayedFromRayId: t.rayID, Event: &edgev1.TelemetryEvent_Audit{Audit: a}})
			}
		case *tunnelv1.ControlMessage_SshHostKeyReport:
			t.relayHostKeyReport(msg.SshHostKeyReport)
		case *tunnelv1.ControlMessage_Close:
			t.close(tunnelv1.CloseCode_CLOSE_CODE_UNSPECIFIED, "")
			return
		default:
			t.close(tunnelv1.CloseCode_CLOSE_CODE_PROTOCOL_ERROR, "unexpected control message")
			return
		}
	}
}

func (t *tunnel) keepalive() {
	tick := time.NewTicker(t.s.o.KeepaliveInterval)
	defer tick.Stop()
	for {
		select {
		case <-t.done:
			return
		case now := <-tick.C:
			if now.Sub(time.Unix(0, t.lastPong.Load())) > t.s.o.KeepaliveTimeout {
				t.close(tunnelv1.CloseCode_CLOSE_CODE_KEEPALIVE_TIMEOUT, "no pong")
				return
			}
			t.send(&tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_Ping{
				Ping: &tunnelv1.Ping{Nonce: t.nonce.Add(1), SentAt: timestamppb.New(now)},
			}})
		}
	}
}

// rejectRayStreams closes streams the ray opens after the
// control stream: only the data plane opens data streams (IF-3).
func (t *tunnel) rejectRayStreams() {
	for {
		c, err := t.session.Accept()
		if err != nil {
			return
		}
		_ = c.Close()
	}
}

// usable reports whether new streams may go to this tunnel.
func (t *tunnel) usable() bool {
	select {
	case <-t.done:
		return false
	default:
	}
	if t.session.IsClosed() {
		return false
	}
	info, ok := t.s.rayState(t.rayID)
	if !ok || info.state != edgev1.RayState_RAY_STATE_ACTIVE || t.s.rayRevoked(t.rayID) {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.draining || !t.revokeSent {
		return false
	}
	switch t.health.GetStatus() {
	case commonv1.ComponentStatus_COMPONENT_STATUS_UNHEALTHY, commonv1.ComponentStatus_COMPONENT_STATUS_DRAINING:
		return false
	}
	return true
}

func (t *tunnel) status() *edgev1.TunnelStatus {
	t.mu.Lock()
	defer t.mu.Unlock()
	state := edgev1.TunnelState_TUNNEL_STATE_CONNECTED
	if t.draining {
		state = edgev1.TunnelState_TUNNEL_STATE_DRAINING
	}
	return &edgev1.TunnelStatus{
		TunnelId:          t.id,
		RayId:             t.rayID,
		RayGroupId:        t.groupID,
		State:             state,
		ProtocolVersion:   t.version,
		RayVersion:        t.hello.GetRayVersion(),
		ConnectedAt:       ts(t.connectedAt),
		Status:            t.health.GetStatus(),
		OpenStreams:       t.health.GetOpenStreams(),
		RayConfigRevision: t.health.GetConfigRevision(),
		TargetProbes:      t.health.GetTargetProbes(),
		LastHealthAt:      ts(t.healthAt),
	}
}
