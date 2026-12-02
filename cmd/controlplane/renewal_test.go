package main

import (
	"context"
	"crypto/x509"
	"sync"
	"testing"
	"time"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/edgelink"
	"github.com/zerorayhq/zeroray/internal/controlplane/pki"
	"github.com/zerorayhq/zeroray/internal/dataplane/edge"
)

// leafOf returns the replica's current certificate.
func leafOf(t *testing.T, id *edge.Identity) *x509.Certificate {
	t.Helper()
	c := id.Certificate()
	if c == nil {
		t.Fatal("replica has no certificate")
	}
	if c.Leaf != nil {
		return c.Leaf
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

// linkWatch samples a replica's edge link count and certificate serial
// every 5 ms until stopped.
type linkWatch struct {
	stop    context.CancelFunc
	done    chan struct{}
	mu      sync.Mutex
	dropped time.Time       // first sample without a link; zero if none
	serials map[string]bool // certificates the replica held
}

func watchLinks(t *testing.T, links *edge.Links, id *edge.Identity) *linkWatch {
	t.Helper()
	ctx, stop := context.WithCancel(context.Background())
	w := &linkWatch{stop: stop, done: make(chan struct{}), serials: map[string]bool{}}
	go func() {
		defer close(w.done)
		for ctx.Err() == nil {
			n := links.Count()
			serial := ""
			if c := id.Certificate(); c != nil && len(c.Certificate) > 0 {
				if leaf, err := x509.ParseCertificate(c.Certificate[0]); err == nil {
					serial = leaf.SerialNumber.String()
				}
			}
			w.mu.Lock()
			if n == 0 && w.dropped.IsZero() {
				w.dropped = time.Now()
			}
			if serial != "" {
				w.serials[serial] = true
			}
			w.mu.Unlock()
			time.Sleep(5 * time.Millisecond)
		}
	}()
	t.Cleanup(w.end)
	return w
}

// end stops the watch; calling it again is harmless.
func (w *linkWatch) end() { w.stop(); <-w.done }

func (w *linkWatch) result() (time.Time, int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.dropped, len(w.serials)
}

// TestDataPlaneRenewalOverEdgeLink is WS1's part of the data plane
// renewal evidence (#130, section 8.2, ADR-0052). WS11's CA issues
// six-second component certificates (LeafBackdate one second, so renewal
// is due about four seconds after issue); both WS4 replicas renew over
// their edge links with RenewLoop. Each renewal publishes a configuration
// revision, and the control plane's link check, woken by the revision
// through a real distributor (the check interval stays at its one-minute
// default), replaces the superseded link make before break:
//   - each replica's certificate changes at least twice and a new link
//     presenting the newest certificate passes the link check;
//   - neither replica ever has zero edge links;
//   - WS11 audits no certificate_failure.
//
// Then replica 0 stops renewing: its link stays up until shortly before its
// certificate expires, is closed within five seconds after, and the
// control plane's redials are refused by the TLS handshake; replica 1 keeps
// renewing and keeps its link.
func TestDataPlaneRenewalOverEdgeLink(t *testing.T) {
	if edgeLinkCheckInterval < time.Minute {
		t.Fatalf("check interval %v; this test needs the default", edgeLinkCheckInterval)
	}
	ctx := context.Background()
	// Serials of the data plane leaves the link check judged with LinkKeep
	// (an admitted new link or a kept one).
	var keptMu sync.Mutex
	kept := map[string]bool{}
	wrap := func(check func(context.Context, [][]byte) (edgelink.LinkAction, error)) func(context.Context, [][]byte) (edgelink.LinkAction, error) {
		return func(ctx context.Context, chain [][]byte) (edgelink.LinkAction, error) {
			a, err := check(ctx, chain)
			if err == nil && a == edgelink.LinkKeep && len(chain) > 0 {
				if leaf, perr := x509.ParseCertificate(chain[0]); perr == nil {
					keptMu.Lock()
					kept[leaf.SerialNumber.String()] = true
					keptMu.Unlock()
				}
			}
			return a, err
		}
	}
	f := newLinkFixtureConfig(t, pki.Config{AllowSoftwareKeys: true, ComponentCertLifetime: 6 * time.Second, LeafBackdate: time.Second}, nil, wrap)
	dist := f.distributor(t)

	cctx, stopChecks := context.WithCancel(ctx)
	checks := make(chan struct{})
	go func() { defer close(checks); checkEdgeLinks(cctx, f.d, dist) }()
	stopChecking := func() { stopChecks(); <-checks }
	t.Cleanup(stopChecking)

	w0 := watchLinks(t, f.links0, f.dp0)
	w1 := watchLinks(t, f.links1, f.dp1)
	renew := func(ll *edge.LinkListener, links *edge.Links) func() {
		rctx, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); ll.RenewLoop(rctx, edgev1.NewEnrollmentServiceClient(links)) }()
		var once sync.Once
		end := func() { once.Do(func() { stop(); <-done }) }
		t.Cleanup(end)
		return end
	}
	stopRenew0 := renew(f.ll0, f.links0)
	renew(f.ll1, f.links1)

	deadline := time.Now().Add(25 * time.Second)
	for {
		_, n0 := w0.result()
		_, n1 := w1.result()
		if n0 >= 3 && n1 >= 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("certificates changed %d and %d times in 25s, want 2 each", n0-1, n1-1)
		}
		time.Sleep(20 * time.Millisecond)
	}
	newest := leafOf(t, f.dp0).SerialNumber.String()
	eventually(t, "a link presenting replica 0's newest certificate", func() bool {
		keptMu.Lock()
		defer keptMu.Unlock()
		return kept[newest]
	})
	for i, w := range []*linkWatch{w0, w1} {
		if at, _ := w.result(); !at.IsZero() {
			t.Fatalf("replica %d had no edge link at %s (make before break)", i, at.Format(time.StampMilli))
		}
	}
	var failures int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = 'certificate_failure'`).Scan(&failures); err != nil {
		t.Fatal(err)
	}
	if failures != 0 {
		t.Fatalf("%d certificate_failure events during renewal", failures)
	}

	// Replica 0 stops renewing. No revision marks its expiry, so the
	// periodic check closes the link: shorten the interval for this phase.
	stopRenew0()
	w0.end()
	stopChecking()
	edgeLinkCheckInterval = 200 * time.Millisecond
	t.Cleanup(func() { edgeLinkCheckInterval = time.Minute })
	cctx2, stopChecks2 := context.WithCancel(ctx)
	checks2 := make(chan struct{})
	go func() { defer close(checks2); checkEdgeLinks(cctx2, f.d, dist) }()
	t.Cleanup(func() { stopChecks2(); <-checks2 })

	expiry := leafOf(t, f.dp0).NotAfter
	for time.Now().Before(expiry.Add(-500 * time.Millisecond)) {
		if n := f.links0.Count(); n == 0 {
			t.Fatalf("replica 0 lost its link %s before its certificate expired", time.Until(expiry))
		}
		time.Sleep(10 * time.Millisecond)
	}
	deadline = expiry.Add(5 * time.Second)
	for f.links0.Count() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the expired replica still has %d links 5s after expiry", f.links0.Count())
		}
		time.Sleep(20 * time.Millisecond)
	}
	// The dialer keeps redialing; every attempt reaches the replica and is
	// refused (the expired certificate fails verification in the handshake).
	before := f.accepted0.Load()
	redialDeadline := time.Now().Add(10 * time.Second)
	for f.accepted0.Load() < before+2 {
		if n := f.links0.Count(); n != 0 {
			t.Fatalf("a redial with the expired certificate was accepted (%d links)", n)
		}
		if time.Now().After(redialDeadline) {
			t.Fatalf("%d redials in 10s, want 2", f.accepted0.Load()-before)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if n := f.links0.Count(); n != 0 {
		t.Fatalf("a redial with the expired certificate was accepted (%d links)", n)
	}
	if at, _ := w1.result(); !at.IsZero() {
		t.Fatalf("replica 1 had no edge link at %s", at.Format(time.StampMilli))
	}
}
