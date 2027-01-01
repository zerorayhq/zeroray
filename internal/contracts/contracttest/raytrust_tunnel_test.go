package contracttest_test

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/contracttest"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	"github.com/zerorayhq/zeroray/internal/contracts/raytrust"
)

// refRay is a minimal ray that implements the ADR-0094 tunnel rules with
// package raytrust, so the ray trust checks of RunTunnelRay are themselves
// tested. It keeps one tunnel and reconnects after 50 ms.
type refRay struct {
	mu      sync.Mutex
	anchors *raytrust.Anchors
	revoked bool
	rayID   string
}

func (r *refRay) isRevoked() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.revoked
}

func (r *refRay) fingerprints() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.anchors.Fingerprints()
}

// verified reports whether rev is a valid signed revocation of this ray.
func (r *refRay) verified(rev *tunnelv1.Revoke, cl *tunnelv1.Close) bool {
	m := rev.GetRayRevocation()
	if cl != nil {
		m = cl.GetRayRevocation()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	roots, err := r.anchors.Certificates()
	if err != nil {
		return false
	}
	_, err = raytrust.VerifyRayRevocation(m, r.rayID, roots, time.Now())
	return err == nil
}

func (r *refRay) run(ctx context.Context, t *testing.T, dial func(context.Context) (net.Conn, error)) {
	hello := fakes.ExampleHello()
	hello.Capabilities = append(hello.Capabilities, raytrust.Capability)
	r.rayID = hello.GetRayId()
	for ctx.Err() == nil && !r.isRevoked() {
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		c, err := fakes.ConnectTunnel(cctx, t, dial, hello)
		cancel()
		var ce *fakes.CloseError
		if errors.As(err, &ce) && ce.Close.GetCode() == tunnelv1.CloseCode_CLOSE_CODE_REVOKED && r.verified(nil, ce.Close) {
			r.markRevoked()
			return
		}
		if err == nil {
			r.serve(ctx, c)
		}
		select {
		case <-ctx.Done():
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func (r *refRay) markRevoked() {
	r.mu.Lock()
	r.revoked = true
	r.mu.Unlock()
}

// serve handles the control messages of one tunnel until it ends or ctx
// is done. On ctx it closes the tunnel itself: the test's cleanup waits
// for run to return before the fake data plane's cleanup closes its
// tunnels, so waiting for the tunnel to end would never return.
func (r *refRay) serve(ctx context.Context, c *fakes.TunnelRay) {
	seen := 0
	for {
		select {
		case <-c.Done():
		default:
		}
		msgs := c.Received()
		for ; seen < len(msgs); seen++ {
			m := msgs[seen]
			switch {
			case m.GetTrustUpdate() != nil:
				r.mu.Lock()
				r.anchors, _ = r.anchors.ApplyRootRotations(m.GetTrustUpdate().GetRootRotations(), time.Now())
				r.mu.Unlock()
			case m.GetRevoke().GetRayRevoked():
				if r.verified(m.GetRevoke(), nil) {
					r.markRevoked()
				}
				c.Close(tunnelv1.CloseCode_CLOSE_CODE_SHUTDOWN, "ray revoked")
				return
			case m.GetClose() != nil:
				if m.GetClose().GetCode() == tunnelv1.CloseCode_CLOSE_CODE_REVOKED && r.verified(nil, m.GetClose()) {
					r.markRevoked()
				}
				return
			}
		}
		select {
		case <-ctx.Done():
			c.Close(tunnelv1.CloseCode_CLOSE_CODE_SHUTDOWN, "test ended")
			return
		case <-c.Done():
			if len(c.Received()) == seen {
				return
			}
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// TestRayTrustChecksAgainstReferenceRay runs RunTunnelRay with the ADR-0094
// checks against refRay (NFR-SEC-03, FR-CON-05).
func TestRayTrustChecksAgainstReferenceRay_NFR_SEC_03_FR_CRT_05(t *testing.T) {
	ca := fakes.NewComponentCA(t, "root A")
	var mu sync.Mutex
	var last *refRay
	current := func() *refRay {
		mu.Lock()
		defer mu.Unlock()
		return last
	}
	start := func(t *testing.T, dial func(context.Context) (net.Conn, error)) {
		r := &refRay{anchors: raytrust.NewAnchors([]*x509.Certificate{ca.Root})}
		mu.Lock()
		last = r
		mu.Unlock()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			r.run(ctx, t, dial)
		}()
		t.Cleanup(func() {
			cancel()
			<-done
		})
	}
	contracttest.RunTunnelRay(t, start, contracttest.WithRayTrust(contracttest.TunnelRayTrust{
		CA:      ca,
		Revoked: func() bool { return current().isRevoked() },
		Anchors: func() []string { return current().fingerprints() },
		Wait:    5 * time.Second,
	}))
}
