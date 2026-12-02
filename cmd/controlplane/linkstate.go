package main

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/configdist"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/edgelink"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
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

// edgeLinkReportInterval is how often every replica records the edge links
// it holds (ADR-0063); a link reported less recently than
// edgeLinkFreshness ago belongs to a replica that stopped. Tests shorten
// them.
var (
	edgeLinkReportInterval = 10 * time.Second
	edgeLinkFreshness      = 3 * edgeLinkReportInterval
)

// reportEdgeLinks records the links of this replica every
// edgeLinkReportInterval until ctx ends, then marks them down, so every
// replica's Admin API can tell which data plane replicas are online
// (IF-1 DataPlane state, edge_links, last_seen_at; #190).
func reportEdgeLinks(ctx context.Context, q store.Querier, replica string, links func() []edgelink.LinkInfo, logger *slog.Logger) {
	t := time.NewTicker(edgeLinkReportInterval)
	defer t.Stop()
	for {
		held := links()
		rows := make([]store.EdgeLink, 0, len(held))
		for _, l := range held {
			rows = append(rows, store.EdgeLink{DataPlaneReplica: l.Replica, ControlPlaneReplica: replica, ConnectedSince: l.Since})
		}
		if err := store.ReportEdgeLinks(ctx, q, replica, rows); err != nil && ctx.Err() == nil {
			logger.WarnContext(ctx, "recording edge links failed", "error", err)
		}
		select {
		case <-ctx.Done():
			dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if err := store.MarkEdgeLinksDown(dctx, q, replica); err != nil {
				logger.WarnContext(dctx, "marking edge links down failed", "error", err)
			}
			return
		case <-t.C:
		}
	}
}

// dataPlaneStatus implements pki.DataPlaneStatusSource from the links that
// every control plane replica records (reportEdgeLinks, ADR-0063).
type dataPlaneStatus struct {
	q store.Querier
}

var _ pki.DataPlaneStatusSource = dataPlaneStatus{}

// DataPlaneStatus implements pki.DataPlaneStatusSource.
func (s dataPlaneStatus) DataPlaneStatus(ctx context.Context, replicas []string) (map[string]pki.DataPlaneRuntime, error) {
	states, err := store.EdgeLinkStates(ctx, s.q, replicas, edgeLinkFreshness)
	if err != nil {
		return nil, err
	}
	out := make(map[string]pki.DataPlaneRuntime, len(states))
	for name, st := range states {
		rt := pki.DataPlaneRuntime{}
		if !st.LastSeen.IsZero() {
			seen := st.LastSeen.UTC()
			rt.LastSeen = &seen
		}
		for _, l := range st.Links {
			rt.Links = append(rt.Links, pki.DataPlaneEdgeLink{ControlPlaneReplica: l.ControlPlaneReplica, ConnectedSince: l.ConnectedSince.UTC()})
		}
		out[name] = rt
	}
	return out, nil
}
