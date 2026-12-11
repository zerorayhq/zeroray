package tunnelserver

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"sort"
	"sync"
	"time"

	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/tunnelframe"
)

// OpenStream opens a data stream to a ray of the group: it picks the
// least-loaded healthy ray reachable through this replica (section
// 5.5, FR-CON-03), writes the StreamOpen header and reads the ray's
// answer. On an accept it returns the raw stream. On a reject it returns a
// nil connection and the result; DRAINING and OVERLOADED rejects and
// transport failures are retried on the next ray first. It returns
// ErrNoTunnel (wrapped) when no ray could be asked. When no usable
// tunnel of the group is open but one may come soon (waitForTunnel), it
// waits for one up to TunnelWait first.
func (s *Server) OpenStream(ctx context.Context, rayGroupID string, open *tunnelv1.StreamOpen) (net.Conn, *tunnelv1.StreamOpenResult, error) {
	tried := map[*tunnel]bool{}
	var lastReject *tunnelv1.StreamOpenResult
	var lastErr error
	var waitUntil time.Time
	for {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		t := s.pick(rayGroupID, tried)
		if t == nil && lastReject == nil && s.waitForTunnel(rayGroupID) {
			if waitUntil.IsZero() {
				waitUntil = time.Now().Add(s.o.TunnelWait)
			}
			if time.Now().Before(waitUntil) {
				select {
				case <-ctx.Done():
				case <-time.After(tunnelWaitPoll):
				}
				continue
			}
		}
		if t == nil {
			break
		}
		tried[t] = true
		conn, res, err := t.openStream(ctx, open)
		switch {
		case err != nil:
			lastErr = err
			s.log.Info("stream open failed, trying another ray", "tunnel_id", t.id, "ray_id", t.rayID, "error", err)
			continue
		case res.GetAccept() != nil:
			return conn, res, nil
		}
		switch res.GetReject().GetCode() {
		case tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_DRAINING, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_OVERLOADED:
			lastReject = res
			continue
		}
		return nil, res, nil
	}
	if lastReject != nil {
		return nil, lastReject, nil
	}
	if lastErr != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrNoTunnel, lastErr)
	}
	return nil, nil, ErrNoTunnel
}

// tunnelWaitPoll is how often OpenStream looks for a usable tunnel while
// it waits for one.
const tunnelWaitPoll = 25 * time.Millisecond

// tunnelWaitWindow is how long after a group's last tunnel on this
// replica ended, or after this replica started, OpenStream waits for a
// tunnel of the group instead of failing at once.
const tunnelWaitWindow = time.Minute

// waitForTunnel reports whether OpenStream should wait for a usable tunnel
// of the group: during a rolling update a ray moves its tunnels from the
// replica that stops to the others (Drain, make-before-break) and a new
// replica gets its first tunnels shortly after it starts (NFR-OPS-01). A
// group that had no tunnel on a running replica for a while fails at
// once, and so do a group the configuration does not have and every
// group on a replica that is stopping.
func (s *Server) waitForTunnel(groupID string) bool {
	if s.o.TunnelWait < 0 || s.stopping.Load() {
		return false
	}
	now := s.o.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.groups[groupID]; !ok {
		return false // not in the configuration: no ray of it can connect
	}
	if now.Sub(s.started) < tunnelWaitWindow {
		return true
	}
	if last, ok := s.lastTunnel[groupID]; ok && now.Sub(last) < tunnelWaitWindow {
		return true
	}
	for _, t := range s.tunnels {
		if t.groupID == groupID {
			return true // open but not usable yet (handshake, initial revocation list)
		}
	}
	return false
}

// pick returns the usable tunnel with the lowest load, preferring one
// tunnel per ray. Load is the larger of the ray's reported open
// streams and the streams this replica holds on it; ties are broken at
// random so equal rays share new streams. Tunnels with a
// configuration update still queued on this replica come last, since their
// ray may not know a newly assigned application yet; this is a
// preference per tunnel and per replica, not a guarantee.
func (s *Server) pick(groupID string, tried map[*tunnel]bool) *tunnel {
	type cand struct {
		t      *tunnel
		behind bool // a configuration update is still queued to it
		load   int64
		r      uint32
	}
	byConn := map[string]*cand{}
	connLocal := map[string]int64{}
	all := s.tunnelsSnapshot()
	for _, t := range all {
		if t.groupID == groupID {
			connLocal[t.rayID] += t.localOpen.Load()
		}
	}
	for _, t := range all {
		if t.groupID != groupID || tried[t] || !t.usable() {
			continue
		}
		t.mu.Lock()
		reported := int64(t.health.GetOpenStreams())
		t.mu.Unlock()
		load := max(reported, connLocal[t.rayID])
		c := &cand{t: t, behind: t.configPending.Load() > 0, load: load, r: rand.Uint32()} // #nosec G404 -- load balancing tie-break.
		if cur, ok := byConn[t.rayID]; ok {
			// Two tunnels to one ray: use the one carrying fewer of
			// our streams.
			if t.localOpen.Load() < cur.t.localOpen.Load() {
				byConn[t.rayID] = c
			}
			continue
		}
		byConn[t.rayID] = c
	}
	if len(byConn) == 0 {
		return nil
	}
	cands := make([]*cand, 0, len(byConn))
	for _, c := range byConn {
		cands = append(cands, c)
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].behind != cands[j].behind {
			return !cands[i].behind // up-to-date rays first
		}
		if cands[i].load != cands[j].load {
			return cands[i].load < cands[j].load
		}
		return cands[i].r < cands[j].r
	})
	return cands[0].t
}

func (t *tunnel) openStream(ctx context.Context, open *tunnelv1.StreamOpen) (net.Conn, *tunnelv1.StreamOpenResult, error) {
	t.localOpen.Add(1)
	ok := false
	defer func() {
		if !ok {
			t.localOpen.Add(-1)
		}
	}()
	// Recorded before StreamOpen is written: the ray's report travels
	// on the control stream and can overtake the StreamAccept.
	forget := t.expectHostKeyReport(open)
	defer func() {
		if !ok {
			forget()
		}
	}()
	st, err := t.session.OpenStream()
	if err != nil {
		return nil, nil, err
	}
	if dl, has := ctx.Deadline(); has {
		_ = st.SetDeadline(dl)
	} else {
		_ = st.SetDeadline(time.Now().Add(30 * time.Second))
	}
	if err := tunnelframe.Write(st, open, tunnelframe.MaxStreamHeaderFrame); err != nil {
		_ = st.Close()
		return nil, nil, err
	}
	res := &tunnelv1.StreamOpenResult{}
	readErr := make(chan error, 1)
	go func() { readErr <- tunnelframe.Read(st, res, tunnelframe.MaxStreamHeaderFrame) }()
	select {
	case err = <-readErr:
	case <-ctx.Done():
		_ = st.Close()
		waitRead(readErr)
		return nil, nil, ctx.Err()
	case <-t.done:
		_ = st.Close()
		waitRead(readErr)
		return nil, nil, errors.New("tunnelserver: tunnel closed while opening a stream")
	}
	if err != nil {
		_ = st.Close()
		return nil, nil, err
	}
	_ = st.SetDeadline(time.Time{})
	if res.GetAccept() == nil {
		_ = st.Close()
		if res.GetReject() == nil {
			return nil, nil, errors.New("tunnelserver: empty StreamOpenResult")
		}
		return nil, res, nil
	}
	ok = true
	return &countedConn{Conn: st, t: t}, res, nil
}

// waitRead waits for the header reader to finish after the stream was
// closed under it; its error is expected and irrelevant.
// (Written as a discarded err because errcheck rejects a bare <-ch and
// staticcheck rejects _ = <-ch.)
func waitRead(ch <-chan error) {
	if err := <-ch; err != nil {
		return
	}
}

// countedConn releases the tunnel's load count once on Close.
type countedConn struct {
	net.Conn
	t    *tunnel
	once sync.Once
}

func (c *countedConn) Close() error {
	c.once.Do(func() { c.t.localOpen.Add(-1) })
	return c.Conn.Close()
}

// CloseWrite half-closes the stream when the edge finished sending.
func (c *countedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
