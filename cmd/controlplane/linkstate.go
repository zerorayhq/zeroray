package main

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/configdist"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/edgelink"
	"github.com/zerorayhq/zeroray/internal/controlplane/pki"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
)

// edgeLinkCheckInterval is how often every link is checked even without a
// new revision (#128, #130). Each check has edgelink.CheckTimeout.
var edgeLinkCheckInterval = time.Minute

// dataPlaneLinkStater is WS11's judgement of an established edge link by
// the data plane certificate it was established with (*pki.Service).
type dataPlaneLinkStater interface {
	DataPlaneLinkState(ctx context.Context, chain [][]byte) (pki.DataPlaneLinkState, error)
}

// linkCheck maps WS11's link states to what the dialer does: keep a
// current link, replace a superseded one make before break (a renewal over
// it would be refused, #130), and close a revoked or invalid one at once or
// refuse it right after the handshake (section 8.4, #128).
//
// When the state cannot be read, a leaf whose serial is among
// revokedSerials (those of the trust bundle this replica distributes) is
// closed or refused; otherwise the error goes to the dialer, which falls
// back to its own last verdict for the peer (ADR-0049 decision 3).
func linkCheck(ls dataPlaneLinkStater, revokedSerials func() []string) func(context.Context, [][]byte) (edgelink.LinkAction, error) {
	return func(ctx context.Context, chain [][]byte) (edgelink.LinkAction, error) {
		st, err := ls.DataPlaneLinkState(ctx, chain)
		if err == nil && st == pki.LinkUnknown {
			err = errors.New("edge link: data plane link state unknown")
		}
		if err != nil {
			if revokedSerials != nil && len(chain) > 0 {
				if leaf, perr := x509.ParseCertificate(chain[0]); perr == nil && slices.Contains(revokedSerials(), hex.EncodeToString(leaf.SerialNumber.Bytes())) {
					return edgelink.LinkClose, nil
				}
			}
			return edgelink.LinkKeep, err
		}
		switch st {
		case pki.LinkCurrent:
			return edgelink.LinkKeep, nil
		case pki.LinkSuperseded:
			return edgelink.LinkReplace, nil
		default:
			return edgelink.LinkClose, nil
		}
	}
}

// checkEdgeLinks checks every edge link whenever this replica builds a new
// configuration revision (a renewal, revocation or root retirement
// publishes one) and at least every edgeLinkCheckInterval, until ctx ends.
// Changes of the tunnel map alone (every data plane report) start no round.
// A revision reaches every control plane replica through PostgreSQL
// notifications or, at the latest, the distributor's 5-second poll, so a
// revoked replica loses its links on every replica within about 10 seconds
// (section 8.4, #128).
func checkEdgeLinks(ctx context.Context, d *edgelink.Dialer, dist *configdist.Distributor) {
	var changes <-chan struct{}
	if dist != nil {
		ch, stop := dist.Changes()
		defer stop()
		changes = ch
	}
	var checked uint64
	if dist != nil {
		checked = dist.Revision()
	}
	t := time.NewTicker(edgeLinkCheckInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-changes:
			r := dist.Revision()
			if r == checked {
				continue
			}
			checked = r
		case <-t.C:
		}
		d.CheckLinks(ctx)
	}
}

// edgeLinkCloser implements contracts.DataPlaneLinkCloser on this
// replica's edge link dialer, which exists only once the edge link is
// built; until then there are no links to close.
type edgeLinkCloser struct {
	mu     sync.Mutex
	dialer *edgelink.Dialer
}

var _ contracts.DataPlaneLinkCloser = (*edgeLinkCloser)(nil)

func (c *edgeLinkCloser) set(d *edgelink.Dialer) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dialer = d
}

// CloseDataPlaneLinks closes this replica's edge links to the data plane
// replica named replica (section 8.4, #128). WS11 commits the revocation
// first, so the dialer's next connection to that replica is refused by its
// link check; the other control plane replicas close their links from the
// new revision (checkEdgeLinks).
func (c *edgeLinkCloser) CloseDataPlaneLinks(_ context.Context, replica string) (int, error) {
	if replica == "" {
		return 0, errors.New("edge link: replica name required")
	}
	c.mu.Lock()
	d := c.dialer
	c.mu.Unlock()
	if d == nil {
		return 0, nil
	}
	return d.CloseLinks(func(id mtls.ID) bool { return id.Role == mtls.RoleDataPlane && id.Name == replica }), nil
}
