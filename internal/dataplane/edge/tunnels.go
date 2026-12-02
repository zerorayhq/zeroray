package edge

import (
	"context"
	"crypto/tls"
	"errors"
	"net"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/tunnelframe"
)

// ALPN protocol names negotiated on the data plane listeners.
const (
	// ALPNTunnel is the IF-3 tunnel protocol on the tunnel hostname.
	ALPNTunnel = tunnelframe.ALPN
	// ALPNEdge is the edge link on port 8443 (ADR-0003).
	ALPNEdge = "zeroray-edge/1"
	// ALPNJoin is the data plane join on port 8443 (ADR-0003 decision 3).
	ALPNJoin = "zeroray-join/1"
)

// TunnelServer is the WS5 tunnel server (internal/dataplane/tunnelserver) as
// the edge uses it. It uses contract types only, so WS5 does not depend on
// this package; cmd/dataplane wires the implementation in. The shape was
// proposed on issue #33.
type TunnelServer interface {
	// ServeTunnel takes over a connection accepted on the tunnel hostname
	// whose TLS handshake negotiated ALPNTunnel. The edge has verified the
	// client certificate chain against the trust bundle, the ray role,
	// the revoked serials and the ray state. ServeTunnel returns when
	// the tunnel ends, closes conn, and reports why it ended; ctx ends on
	// shutdown.
	ServeTunnel(ctx context.Context, conn *tls.Conn) error
	// OpenStream opens a data stream to a healthy ray of the group,
	// writes open and reads the StreamOpenResult. After an accept it returns
	// the stream; after a reject it returns the result with a nil conn and a
	// nil error. It returns an error when no ray of the group can be
	// reached.
	OpenStream(ctx context.Context, rayGroupID string, open *tunnelv1.StreamOpen) (net.Conn, *tunnelv1.StreamOpenResult, error)
	// ApplyConfig hands over every new configuration revision as a full
	// snapshot; the edge applies deltas before calling it.
	ApplyConfig(snapshot *edgev1.ConfigSnapshot)
	// ApplyRevocations hands over revocations from WatchRevocations in order;
	// replayComplete is true on the batch that completes the replay
	// (ADR-0010 decision 5).
	ApplyRevocations(revocations []*edgev1.Revocation, replayComplete bool)
}

// ErrNoTunnel is returned by OpenStream when no ray of a group is
// reachable through this replica.
var ErrNoTunnel = errors.New("edge: no tunnel to the ray group")

// NoTunnels is the TunnelServer used until the WS5 tunnel server is wired
// in: it closes every tunnel and opens no streams.
type NoTunnels struct{}

// ServeTunnel closes the connection.
func (NoTunnels) ServeTunnel(_ context.Context, conn *tls.Conn) error {
	_ = conn.Close()
	return ErrNoTunnel
}

// OpenStream always fails with ErrNoTunnel.
func (NoTunnels) OpenStream(context.Context, string, *tunnelv1.StreamOpen) (net.Conn, *tunnelv1.StreamOpenResult, error) {
	return nil, nil, ErrNoTunnel
}

// ApplyConfig does nothing.
func (NoTunnels) ApplyConfig(*edgev1.ConfigSnapshot) {}

// ApplyRevocations does nothing.
func (NoTunnels) ApplyRevocations([]*edgev1.Revocation, bool) {}
