package tunnelclient_test

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	"github.com/zerorayhq/zeroray/internal/ray/tunnelclient"
)

// confirmHandler is holdHandler with a fixed verdict on ray revocations.
type confirmHandler struct {
	holdHandler
	confirm bool
	asked   atomic.Int64
}

func (h *confirmHandler) ConfirmRayRevocation(*commonv1.SignedMessage) bool {
	h.asked.Add(1)
	return h.confirm
}

// TestUnverifiedRayRevocationBacksOff_FR_CON_05 covers ADR-0094 decision
// 2.5 in the tunnel client: a ray_revoked that the handler does not confirm
// ends only that tunnel, the client keeps running and redials, and a data
// plane that admits the ray and then claims it revoked every time is
// redialed with growing backoff. A confirmed one stops the client with
// ErrRayRevoked.
func TestUnverifiedRayRevocationBacksOff_FR_CON_05(t *testing.T) {
	start := func(t *testing.T, h *confirmHandler) (*fakes.TunnelDataPlane, chan error) {
		t.Helper()
		dp := fakes.StartTunnelDataPlane(t)
		c, err := tunnelclient.New(tunnelclient.Config{
			Endpoints:   func() []string { return []string{"tunnel.test:443"} },
			DialSecured: func(ctx context.Context, _ string) (net.Conn, error) { return dp.Dial(ctx) },
			Handler:     h, Tunnels: 1,
			BackoffMin: 20 * time.Millisecond, BackoffMax: 2 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- c.Run(ctx) }()
		t.Cleanup(func() {
			cancel()
			if err := <-done; err != nil && !errors.Is(err, tunnelclient.ErrRayRevoked) {
				t.Errorf("Run: %v", err)
			}
		})
		return dp, done
	}
	revoke := &tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_Revoke{Revoke: &tunnelv1.Revoke{RayRevoked: true}}}

	t.Run("unverified", func(t *testing.T) {
		h := &confirmHandler{holdHandler: holdHandler{held: make(chan *heldStream, 8)}}
		dp, done := start(t, h)
		var at []time.Time
		deadline := time.Now().Add(10 * time.Second)
		for len(at) < 6 {
			if time.Now().After(deadline) {
				t.Fatalf("%d tunnels, want 6", len(at))
			}
			// The fake lists a tunnel before it has written HelloAck; a
			// Revoke sent then can reach the ray first and fail its
			// handshake, which is a connect error with its own backoff, not
			// an unverified revocation. WaitTunnel returns the tunnel once
			// HelloAck is written, so the Revoke follows it.
			if len(dp.Tunnels()) > len(at) {
				tun := dp.WaitTunnel(wait)
				at = append(at, time.Now())
				_ = tun.Send(revoke)
			}
			select {
			case err := <-done:
				t.Fatalf("Run returned %v after an unverified revocation", err)
			default:
			}
			time.Sleep(2 * time.Millisecond)
		}
		// Pauses of jitter(20, 40, 80, 160, 320 ms): the last one is at least
		// 160 ms, far above the fixed 10 to 20 ms pause of a plain reconnect.
		if gap := at[5].Sub(at[4]); gap < 150*time.Millisecond {
			t.Errorf("pause before the sixth tunnel %s, want growing backoff", gap)
		}
		// Every tunnel but the last ended through an unverified revocation
		// the handler was asked about, none through a failed handshake.
		eventually(t, "the handler asked about all six revocations", func() bool { return h.asked.Load() >= 6 })
	})
	t.Run("confirmed", func(t *testing.T) {
		h := &confirmHandler{holdHandler: holdHandler{held: make(chan *heldStream, 8)}, confirm: true}
		dp, done := start(t, h)
		_ = dp.WaitTunnel(5 * time.Second).Send(revoke)
		select {
		case err := <-done:
			done <- err // for the cleanup
			if !errors.Is(err, tunnelclient.ErrRayRevoked) {
				t.Fatalf("Run returned %v, want ErrRayRevoked", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("client still running after a confirmed revocation")
		}
	})
}
