package tunnelclient_test

import (
	"context"
	"io"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/yamux"

	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/tunnelframe"
	"github.com/zerorayhq/zeroray/internal/ray/tunnelclient"
)

// replicaLB is a load balancer in front of several in-memory data plane
// replicas: every dial reaches the replica that pick names for it. Each
// replica answers Hello with HelloAck naming itself and records the Close
// frames the ray sends.
type replicaLB struct {
	t    *testing.T
	mu   sync.Mutex
	pick func(dial int) string
	dial int
	// closes are the Close frames the ray sent, by replica.
	closes map[string][]*tunnelv1.Close
}

func newReplicaLB(t *testing.T, pick func(int) string) *replicaLB {
	return &replicaLB{t: t, pick: pick, closes: map[string][]*tunnelv1.Close{}}
}

func (lb *replicaLB) setPick(pick func(int) string) {
	lb.mu.Lock()
	lb.pick = pick
	lb.mu.Unlock()
}

func (lb *replicaLB) dials() int {
	lb.mu.Lock()
	defer lb.mu.Unlock()
	return lb.dial
}

func (lb *replicaLB) closeFrames(replica string) []*tunnelv1.Close {
	lb.mu.Lock()
	defer lb.mu.Unlock()
	return slices.Clone(lb.closes[replica])
}

func (lb *replicaLB) DialSecured(context.Context, string) (net.Conn, error) {
	lb.mu.Lock()
	n := lb.dial
	lb.dial++
	replica := lb.pick(n)
	lb.mu.Unlock()
	ray, dp := net.Pipe()
	go lb.serve(dp, replica, n)
	return ray, nil
}

func (lb *replicaLB) serve(conn net.Conn, replica string, n int) {
	cfg := yamux.DefaultConfig()
	cfg.EnableKeepAlive = false
	cfg.LogOutput = io.Discard
	session, err := yamux.Server(conn, cfg)
	if err != nil {
		return
	}
	defer func() { _ = session.Close() }()
	control, err := session.Accept()
	if err != nil {
		return
	}
	first := &tunnelv1.ControlMessage{}
	if err := tunnelframe.Read(control, first, tunnelframe.MaxControlFrame); err != nil || first.GetHello() == nil {
		return
	}
	ack := &tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_HelloAck{HelloAck: &tunnelv1.HelloAck{
		SelectedVersion: first.GetHello().GetSupportedVersions()[0],
		TunnelId:        fakeTunnelID(n),
		ReplicaId:       replica,
	}}}
	// HelloAck and the initial Revoke, so the ray's tunnel is complete
	// (ADR-0010). Write errors are ignored: a ray that drops this replica
	// (spreading) closes its session as soon as it has read the HelloAck,
	// and yamux can then report the delivered write as a session shutdown.
	// The Close frame the ray sent before that is still read below.
	_ = tunnelframe.Write(control, ack, tunnelframe.MaxControlFrame)
	_ = tunnelframe.Write(control, &tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_Revoke{Revoke: &tunnelv1.Revoke{}}}, tunnelframe.MaxControlFrame)
	for {
		m := &tunnelv1.ControlMessage{}
		if err := tunnelframe.Read(control, m, tunnelframe.MaxControlFrame); err != nil {
			return
		}
		if cl := m.GetClose(); cl != nil {
			lb.mu.Lock()
			lb.closes[replica] = append(lb.closes[replica], cl)
			lb.mu.Unlock()
			return
		}
	}
}

func fakeTunnelID(n int) string {
	const hex = "0123456789abcdef"
	return "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a" + string(hex[(n/16)%16]) + string(hex[n%16])
}

func startSpreadClient(t *testing.T, lb *replicaLB, tunnels, attempts int, recheck time.Duration) *tunnelclient.Client {
	t.Helper()
	c, err := tunnelclient.New(tunnelclient.Config{
		Endpoints:      func() []string { return []string{"tunnel.example.test:443"} },
		DialSecured:    lb.DialSecured,
		Handler:        holdHandler{held: make(chan *heldStream, 16)},
		Tunnels:        tunnels,
		BackoffMin:     10 * time.Millisecond,
		BackoffMax:     50 * time.Millisecond,
		RetireCheck:    10 * time.Millisecond,
		SpreadAttempts: attempts,
		SpreadRecheck:  recheck,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = c.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return c
}

// replicasOf returns the sorted replica IDs of the client's open tunnels.
func replicasOf(c *tunnelclient.Client) []string {
	var out []string
	for _, tun := range c.Tunnels() {
		out = append(out, tun.ReplicaID)
	}
	slices.Sort(out)
	return out
}

func waitReplicas(t *testing.T, c *tunnelclient.Client, want []string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		got := replicasOf(c)
		if slices.Equal(got, want) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("tunnels on replicas %v, want %v", got, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// FR-CON-03, NFR-HA-01 (ADR-0080): the load balancer sends the first three
// dials to replica r1; the second tunnel is redialed until it reaches r2,
// so every replica holds a tunnel to the ray and can balance the group's
// streams across it.
func TestTunnelsSpreadAcrossReplicas(t *testing.T) {
	lb := newReplicaLB(t, func(n int) string {
		if n < 3 {
			return "r1"
		}
		return "r2"
	})
	c := startSpreadClient(t, lb, 2, 0, 0)
	waitReplicas(t, c, []string{"r1", "r2"})
	if got := lb.dials(); got != 4 {
		t.Errorf("dials = %d, want 4 (two tunnels, two redials)", got)
	}
	// The fake replica records a Close frame after it reads it, which can
	// be after the client already lists the tunnel that replaced it.
	var closes []*tunnelv1.Close
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if closes = lb.closeFrames("r1"); len(closes) >= 2 || time.Now().After(deadline) {
			break
		}
	}
	if len(closes) != 2 {
		t.Fatalf("Close frames to r1 = %d, want 2 (the redialed tunnels)", len(closes))
	}
	for _, cl := range closes {
		if cl.GetCode() != tunnelv1.CloseCode_CLOSE_CODE_SHUTDOWN {
			t.Errorf("redialed tunnel closed with %s, want SHUTDOWN", cl.GetCode())
		}
	}
}

// FR-CON-03 (ADR-0080): with a single replica the ray keeps both tunnels
// there after SpreadAttempts redials; once a second replica answers, the
// later tunnel moves there make-before-break (Drain, then Close).
func TestTunnelMovesWhenAnotherReplicaAppears(t *testing.T) {
	lb := newReplicaLB(t, func(int) string { return "r1" })
	c := startSpreadClient(t, lb, 2, 2, 20*time.Millisecond)
	waitReplicas(t, c, []string{"r1", "r1"})
	if got := lb.dials(); got != 4 {
		t.Errorf("dials = %d, want 4 (two tunnels, two redials of the second)", got)
	}
	lb.setPick(func(int) string { return "r2" })
	waitReplicas(t, c, []string{"r1", "r2"})
	deadline := time.Now().Add(5 * time.Second)
	for {
		closes := lb.closeFrames("r1")
		if len(closes) == 3 {
			if last := closes[2]; last.GetCode() != tunnelv1.CloseCode_CLOSE_CODE_SHUTDOWN || last.GetMessage() != "replaced by a tunnel to another replica" {
				t.Errorf("moved tunnel closed with %s %q", last.GetCode(), last.GetMessage())
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Close frames to r1 = %d, want 3 (two redials, one moved tunnel)", len(closes))
		}
		time.Sleep(5 * time.Millisecond)
	}
	// Spread: no further moves once each tunnel has a replica of its own.
	n := lb.dials()
	time.Sleep(200 * time.Millisecond)
	if got := lb.dials(); got != n {
		t.Errorf("dials went from %d to %d after the tunnels were spread", n, got)
	}
}

// ADR-0080: a negative SpreadAttempts keeps the earlier behaviour, every
// tunnel stays where the load balancer put it.
func TestTunnelSpreadingOff(t *testing.T) {
	lb := newReplicaLB(t, func(int) string { return "r1" })
	c := startSpreadClient(t, lb, 2, -1, 10*time.Millisecond)
	waitReplicas(t, c, []string{"r1", "r1"})
	time.Sleep(100 * time.Millisecond)
	if got := lb.dials(); got != 2 {
		t.Errorf("dials = %d, want 2 with spreading off", got)
	}
}

// FR-CON-03 (ADR-0080): with more tunnels than replicas every replica gets
// a tunnel, the extra tunnel is kept after SpreadAttempts redials, and the
// rechecks that cannot find a free replica back off instead of redialing
// continuously.
func TestMoreTunnelsThanReplicas(t *testing.T) {
	lb := newReplicaLB(t, func(n int) string { return []string{"r1", "r2"}[n%2] })
	c := startSpreadClient(t, lb, 3, 2, 20*time.Millisecond)
	deadline := time.Now().Add(5 * time.Second)
	for {
		got := replicasOf(c)
		if len(got) == 3 && slices.Contains(got, "r1") && slices.Contains(got, "r2") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("tunnels on replicas %v, want three covering r1 and r2", got)
		}
		time.Sleep(5 * time.Millisecond)
	}
	settled := lb.dials()
	if settled < 5 {
		t.Errorf("dials = %d, want at least 5 (three tunnels, two redials of the third)", settled)
	}
	// Rechecks double from 20 ms: within 400 ms at most a handful more dials.
	time.Sleep(400 * time.Millisecond)
	if extra := lb.dials() - settled; extra > 6 {
		t.Errorf("%d rechecks within 400 ms, want the recheck interval to double", extra)
	}
	if got := replicasOf(c); len(got) != 3 || !slices.Contains(got, "r1") || !slices.Contains(got, "r2") {
		t.Errorf("tunnels on replicas %v after the rechecks", got)
	}
}

// FR-CON-02, FR-CON-03 (ADR-0080): a certificate rotation while the
// tunnels are spread replaces both (the rotating tunnels do not count as
// holding their replica) and the tunnels end up spread again.
func TestRotateWhileSpread(t *testing.T) {
	lb := newReplicaLB(t, func(n int) string { return []string{"r1", "r2"}[n%2] })
	c := startSpreadClient(t, lb, 2, 0, 20*time.Millisecond)
	waitReplicas(t, c, []string{"r1", "r2"})
	before := map[string]bool{}
	for _, tun := range c.Tunnels() {
		before[tun.ID] = true
	}
	c.Rotate()
	deadline := time.Now().Add(5 * time.Second)
	for {
		tuns := c.Tunnels()
		fresh := 0
		for _, tun := range tuns {
			if !before[tun.ID] {
				fresh++
			}
		}
		if len(tuns) == 2 && fresh == 2 && slices.Equal(replicasOf(c), []string{"r1", "r2"}) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after Rotate: %d tunnels, %d new, on replicas %v; want 2 new on r1 and r2", len(tuns), fresh, replicasOf(c))
		}
		time.Sleep(5 * time.Millisecond)
	}
	// The old tunnels are retired in the background once their
	// replacements are up.
	deadline = time.Now().Add(5 * time.Second)
	for {
		rotated := 0
		for _, r := range []string{"r1", "r2"} {
			for _, cl := range lb.closeFrames(r) {
				if cl.GetMessage() == "replaced by a tunnel with the renewed certificate" {
					rotated++
				}
			}
		}
		if rotated == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("rotated tunnels closed = %d, want 2", rotated)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
