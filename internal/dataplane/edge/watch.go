package edge

import (
	"context"
	"math/rand/v2"
	"sync/atomic"
	"time"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// backoff returns the n-th reconnect delay: exponential from 250 ms to 10 s
// with jitter.
func backoff(n int) time.Duration {
	d := 250 * time.Millisecond << min(n, 6)
	d = min(d, 10*time.Second)
	return d/2 + rand.N(d/2+1) // #nosec G404 -- jitter, not security relevant.
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// watchConfig keeps a WatchConfig stream open and applies its messages; a
// broken stream or a message that cannot be applied reconnects on any link
// and starts over with a snapshot (section 6.2). When a newer link to the
// same control plane replica is ready, the stream moves to it at once, so
// the replica can drain the old link (#128). The data plane keeps
// running on its last configuration meanwhile (NFR-HA-02).
func (e *Edge) watchConfig(ctx context.Context) {
	client := edgev1.NewConfigServiceClient(e.conn)
	for attempt := 0; ctx.Err() == nil; attempt++ {
		if e.links != nil {
			if err := e.links.Wait(ctx); err != nil {
				return
			}
		}
		sctx, cancel := context.WithCancel(ctx)
		var moved atomic.Bool
		sctx = MovableStream(sctx, func() { moved.Store(true); cancel() })
		stream, err := client.WatchConfig(sctx, &edgev1.WatchConfigRequest{
			CurrentRevision: e.store.Revision(),
			Capabilities:    []string{CapabilityAcmeChallenges},
		})
		if err == nil {
			first := true
			for {
				resp, rerr := stream.Recv()
				if rerr != nil {
					err = rerr
					break
				}
				if aerr := e.store.Apply(resp, first); aerr != nil {
					e.logger.Error("configuration update rejected; resubscribing", "revision", resp.GetRevision(), "error", aerr)
					err = aerr
					break
				}
				if first {
					attempt = 0
				}
				first = false
			}
		}
		cancel()
		if ctx.Err() != nil {
			return
		}
		if moved.Load() {
			// A newer link to the same control plane replica is ready:
			// resubscribe on it at once (section 8.4, #128).
			attempt = -1
			continue
		}
		e.logger.Warn("configuration stream ended", "error", err)
		if !sleepCtx(ctx, backoff(attempt)) {
			return
		}
	}
}

// watchRevocations keeps a WatchRevocations stream open, applies every
// revocation to the PEP and the remote channels and forwards it to the
// tunnel server (section 7.5, ADR-0010 decision 5).
func (e *Edge) watchRevocations(ctx context.Context) {
	client := edgev1.NewAccessServiceClient(e.conn)
	var after uint64
	for attempt := 0; ctx.Err() == nil; attempt++ {
		if e.links != nil {
			if err := e.links.Wait(ctx); err != nil {
				return
			}
		}
		sctx, cancel := context.WithCancel(ctx)
		var moved atomic.Bool
		sctx = MovableStream(sctx, func() { moved.Store(true); cancel() })
		stream, err := client.WatchRevocations(sctx, &edgev1.WatchRevocationsRequest{AfterSequence: after})
		if err == nil {
			for {
				resp, rerr := stream.Recv()
				if rerr != nil {
					err = rerr
					break
				}
				revs := resp.GetRevocations()
				for _, r := range revs {
					if _, ok := r.GetTarget().(*edgev1.Revocation_SessionTokenSha256); ok && r.GetSessionId() == "" {
						e.logger.Error("protocol error: session revocation without session_id", "sequence", r.GetSequence())
					}
					after = max(after, r.GetSequence())
				}
				e.pep.ApplyRevocations(revs)
				e.remote.ApplyRevocations(revs)
				e.tunnels.ApplyRevocations(revs, resp.GetReplayComplete())
				attempt = 0
			}
		}
		cancel()
		if ctx.Err() != nil {
			return
		}
		if moved.Load() {
			// Resume after the last sequence on the newer link (#128).
			attempt = -1
			continue
		}
		e.logger.Warn("revocation stream ended", "error", err)
		if !sleepCtx(ctx, backoff(attempt)) {
			return
		}
	}
}
