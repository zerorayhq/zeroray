package edge

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/types/known/wrapperspb"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/tunnelframe"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
)

// Peer relay between data plane replicas (section 5.4, NFR-HA-01,
// ADR-0039): a replica without a tunnel to a ray group relays the
// stream to a replica that holds one, over mutual TLS on port 8444.

// ALPNPeer is the peer relay protocol on port 8444 (ADR-0039).
const ALPNPeer = "zeroray-peer/1"

const (
	peerDialTimeout   = 5 * time.Second
	peerHeaderTimeout = 10 * time.Second
	// peerHandshakeTimeout bounds the TLS handshake on the peer listener,
	// so an unauthenticated connection holds a cap slot only briefly.
	peerHandshakeTimeout = 5 * time.Second
	// peerCapLogInterval rate-limits the Warn for refused connections.
	peerCapLogInterval = 10 * time.Second
	// peerOpenTimeout bounds the peer's own OpenStream below the dialer's
	// header timeout, so a slow ray cannot leave an orphaned stream
	// after the dialer has moved on to the next peer.
	peerOpenTimeout = 8 * time.Second
	peerGroupMax    = 1024
)

// verifyPeer verifies a peer replica's chain for usage against the
// component CAs of the current trust bundle and returns its identity. It
// denies by default: before the first configuration with a trust bundle
// (and its revocation list) every peer is refused, as are other roles and
// revoked serials (ADR-0039 decision 2).
func (e *Edge) verifyPeer(chain []*x509.Certificate, usage x509.ExtKeyUsage) (mtls.ID, error) {
	cfg := e.store.Load()
	if cfg == nil || cfg.TrustPool() == nil {
		return mtls.ID{}, errors.New("edge: no configuration with a trust bundle yet; peer replicas are refused")
	}
	pid, err := mtls.VerifyPeer(chain, cfg.TrustPool(), usage)
	if err != nil {
		return mtls.ID{}, err
	}
	if pid.Role != mtls.RoleDataPlane {
		return mtls.ID{}, fmt.Errorf("edge: peer role %q is not a data plane", pid.Role)
	}
	if cfg.CertificateRevoked(strings.ToLower(chain[0].SerialNumber.Text(16))) {
		return mtls.ID{}, fmt.Errorf("edge: certificate of peer %s is revoked", pid.Name)
	}
	return pid, nil
}

// peerCandidate is a replica that holds tunnels to a group.
type peerCandidate struct {
	replica, addr string
	load          uint32
}

// peersFor returns the replicas other than self with a usable tunnel to the
// group, least loaded first (ADR-0039 decision 5).
func (e *Edge) peersFor(group, self string) []peerCandidate {
	cfg := e.store.Load()
	if cfg == nil {
		return nil
	}
	tm := cfg.Snapshot.GetTunnelMap()
	addrs := map[string]string{}
	for _, r := range tm.GetReplicas() {
		addrs[r.GetReplicaId()] = r.GetPeerAddress()
	}
	load := map[string]uint32{}
	for _, en := range tm.GetEntries() {
		if en.GetRayGroupId() != group || en.GetReplicaId() == self || en.GetTunnelCount() == 0 {
			continue
		}
		switch en.GetStatus() {
		case commonv1.ComponentStatus_COMPONENT_STATUS_READY, commonv1.ComponentStatus_COMPONENT_STATUS_DEGRADED:
		default:
			continue
		}
		load[en.GetReplicaId()] += en.GetOpenStreams()
	}
	var out []peerCandidate
	for r, l := range load {
		if a := addrs[r]; a != "" {
			out = append(out, peerCandidate{replica: r, addr: a, load: l})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].load != out[j].load {
			return out[i].load < out[j].load
		}
		return out[i].replica < out[j].replica
	})
	return out
}

// relayTunnels is the TunnelServer the edge uses when peer relay is on: the
// local tunnel server first, then peers (ADR-0039 decision 5).
type relayTunnels struct {
	TunnelServer
	e  *Edge
	id *Identity
}

// OpenStream implements TunnelServer.
func (r *relayTunnels) OpenStream(ctx context.Context, group string, open *tunnelv1.StreamOpen) (net.Conn, *tunnelv1.StreamOpenResult, error) {
	conn, res, err := r.TunnelServer.OpenStream(ctx, group, open)
	if (err == nil && !retryableReject(res)) || ctx.Err() != nil {
		return conn, res, err
	}
	// Keep the first answer to return when no peer does better: the local
	// error, or a draining or overloaded reject (ADR-0039 decision 5 as
	// amended).
	firstRes, firstErr := res, err
	for _, p := range r.e.peersFor(group, r.id.Replica) {
		pc, pres, perr := r.e.dialPeer(ctx, r.id, p, group, open)
		if perr != nil {
			if ctx.Err() != nil {
				return nil, nil, ctx.Err()
			}
			r.e.logger.Warn("peer relay failed, trying the next replica", "peer", p.replica, "ray_group_id", group, "request_id", open.GetRequestId(), "error", perr)
			continue
		}
		if retryableReject(pres) {
			r.e.logger.Info("peer's ray is draining or overloaded, trying the next replica", "peer", p.replica, "ray_group_id", group, "request_id", open.GetRequestId(), "code", pres.GetReject().GetCode().String())
			if firstErr != nil {
				firstRes, firstErr = pres, nil
			}
			continue
		}
		return pc, pres, nil
	}
	return nil, firstRes, firstErr
}

// retryableReject reports whether res rejects the stream because the
// ray is draining or overloaded: another replica's ray of the
// same group may accept it.
func retryableReject(res *tunnelv1.StreamOpenResult) bool {
	switch res.GetReject().GetCode() {
	case tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_DRAINING, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_OVERLOADED:
		return true
	}
	return false
}

// dialPeer opens a relayed stream through peer p.
func (e *Edge) dialPeer(ctx context.Context, id *Identity, p peerCandidate, group string, open *tunnelv1.StreamOpen) (net.Conn, *tunnelv1.StreamOpenResult, error) {
	if id.Certificate() == nil {
		return nil, nil, errors.New("edge: replica has no identity yet")
	}
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{ALPNPeer},
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return id.Certificate(), nil
		},
		// Chain, role, revocation and the replica name are checked in
		// VerifyConnection instead of the host name (ADR-0039 decision 2).
		InsecureSkipVerify: true, // #nosec G402 -- verified in VerifyConnection.
		VerifyConnection: func(cs tls.ConnectionState) error {
			pid, err := e.verifyPeer(cs.PeerCertificates, x509.ExtKeyUsageServerAuth)
			if err != nil {
				return err
			}
			if pid.Name != p.replica {
				return fmt.Errorf("edge: peer at %s is replica %q, the tunnel map names %q", p.addr, pid.Name, p.replica)
			}
			if cs.NegotiatedProtocol != ALPNPeer {
				return errors.New("edge: peer did not negotiate " + ALPNPeer)
			}
			return nil
		},
	}
	dctx, cancel := context.WithTimeout(ctx, peerDialTimeout)
	defer cancel()
	d := tls.Dialer{Config: cfg}
	nc, err := d.DialContext(dctx, "tcp", p.addr)
	if err != nil {
		return nil, nil, err
	}
	conn := nc.(*tls.Conn)
	_ = conn.SetDeadline(time.Now().Add(peerHeaderTimeout))
	// The caller's context also ends the header exchange.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	var res tunnelv1.StreamOpenResult
	err = tunnelframe.Write(conn, wrapperspb.String(group), peerGroupMax)
	if err == nil {
		err = tunnelframe.Write(conn, open, tunnelframe.MaxStreamHeaderFrame)
	}
	if err == nil {
		err = tunnelframe.Read(conn, &res, tunnelframe.MaxStreamHeaderFrame)
	}
	if !stop() {
		err = errors.Join(err, ctx.Err())
	}
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	if res.GetAccept() == nil {
		_ = conn.Close()
		if res.GetReject() == nil {
			return nil, nil, errors.New("edge: peer answered neither accept nor reject")
		}
		return nil, &res, nil
	}
	return conn, &res, nil
}

// PeerListener serves relayed streams from peer replicas on port 8444
// (ADR-0039). It serves them from Local only, never by relaying again.
type PeerListener struct {
	Edge     *Edge
	Identity *Identity
	// Local is the replica's own tunnel server.
	Local  TunnelServer
	Logger *slog.Logger
	// MaxConns caps concurrent peer connections; 0 means peerMaxConns.
	MaxConns int
}

// Serve accepts peer connections on ln until ctx ends.
func (s *PeerListener) Serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{ALPNPeer},
		ClientAuth: tls.RequireAnyClientCert,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			if c := s.Identity.Certificate(); c != nil {
				return c, nil
			}
			return nil, errors.New("edge: replica has no identity yet")
		},
		VerifyConnection: func(cs tls.ConnectionState) error {
			if _, err := s.Edge.verifyPeer(cs.PeerCertificates, x509.ExtKeyUsageClientAuth); err != nil {
				return err
			}
			if cs.NegotiatedProtocol != ALPNPeer {
				return errors.New("edge: peer did not negotiate " + ALPNPeer)
			}
			return nil
		},
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	limit := s.MaxConns
	if limit <= 0 {
		limit = peerMaxConns
	}
	slots := make(chan struct{}, limit)
	var backoff acceptBackoff
	var capLogged time.Time // last Warn for refused connections
	var capRefused int      // refused since then
	for {
		c, err := ln.Accept()
		if err != nil && ctx.Err() == nil && backoff.retry(ctx, err, s.Logger, "peer") {
			continue
		}
		backoff.ok()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
		default:
			// At the cap: refuse at once, so the dialing replica tries
			// the next peer instead of waiting for its timeout.
			// Warn, at most once per interval, so a flood cannot fill the log.
			capRefused++
			if now := time.Now(); now.Sub(capLogged) >= peerCapLogInterval {
				s.Logger.Warn("peer listener: connection limit reached; refusing", "remote", c.RemoteAddr().String(), "limit", limit, "refused", capRefused)
				capLogged, capRefused = now, 0
			}
			_ = c.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			s.serve(ctx, tls.Server(c, cfg))
		}()
	}
}

// peerMaxConns caps concurrent peer connections, and with one connection
// per relayed stream (ADR-0039 decision 3) the relayed streams this
// replica serves.
const peerMaxConns = 1024

func (s *PeerListener) serve(ctx context.Context, conn *tls.Conn) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(peerHandshakeTimeout))
	hctx, cancel := context.WithTimeout(ctx, peerHandshakeTimeout)
	err := conn.HandshakeContext(hctx)
	cancel()
	if err == nil {
		_ = conn.SetDeadline(time.Now().Add(peerHeaderTimeout))
	}
	if err != nil {
		// Debug: anyone who reaches port 8444 can fail a handshake, and a
		// Warn per attempt would let them flood the log.
		s.Logger.Debug("peer listener: handshake failed", "remote", conn.RemoteAddr().String(), "error", err)
		return
	}
	var group wrapperspb.StringValue
	var open tunnelv1.StreamOpen
	if err := tunnelframe.Read(conn, &group, peerGroupMax); err != nil {
		return
	}
	if err := tunnelframe.Read(conn, &open, tunnelframe.MaxStreamHeaderFrame); err != nil {
		return
	}
	peerID, _ := mtls.IDFromCert(conn.ConnectionState().PeerCertificates[0])
	sctx, scancel := context.WithCancel(ctx)
	defer scancel()
	octx, ocancel := context.WithTimeout(sctx, peerOpenTimeout)
	stream, res, err := s.Local.OpenStream(octx, group.GetValue(), &open)
	ocancel()
	if err != nil {
		s.Logger.Info("peer listener: no local tunnel for relayed stream", "peer", peerID.Name, "ray_group_id", group.GetValue(), "request_id", open.GetRequestId(), "error", err)
		return // the dialing replica tries the next peer
	}
	if stream == nil {
		_ = tunnelframe.Write(conn, res, tunnelframe.MaxStreamHeaderFrame)
		return
	}
	defer func() { _ = stream.Close() }()
	if err := tunnelframe.Write(conn, res, tunnelframe.MaxStreamHeaderFrame); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	s.Logger.Debug("peer listener: relaying stream", "peer", peerID.Name, "application_id", open.GetApplicationId(), "request_id", open.GetRequestId())
	go func() {
		<-sctx.Done()
		_ = conn.Close()
		_ = stream.Close()
	}()
	pipe(conn, stream)
}

// pipe copies both directions until both end. When one direction ends, the
// write side of the other connection is half-closed where supported, else
// both connections are closed.
func pipe(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		_, err := io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok && err == nil {
			if cw.CloseWrite() == nil {
				return
			}
		}
		_ = a.Close()
		_ = b.Close()
	}
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
}
