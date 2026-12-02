package edgelink

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	"github.com/zerorayhq/zeroray/internal/platform/mtls/mtlstest"
)

// TestDrainWaitsForTransport proves that a draining link is not closed
// while its transport still moves the last answer: gRPC counts a call as
// ended once its status is queued, so the call counter alone would close
// the link under a large answer the peer reads slowly (NFR-HA-01;
// section 8.2 certificate rotation, ADR-0052, #130).
func TestDrainWaitsForTransport(t *testing.T) {
	ca := mtlstest.NewCA(t, "internal CA")
	srvCert := ca.Issue(t, mtlstest.Options{DNSNames: []string{"edge"}, Server: true})
	a, b := net.Pipe()
	peer := tls.Server(b, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{srvCert}})
	tc := tls.Client(a, &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: ca.Pool, ServerName: "edge"})
	shook := make(chan error, 1)
	go func() { shook <- peer.Handshake() }()
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-shook; err != nil {
		t.Fatal(err)
	}
	c := &conn{Conn: tc, key: "drain-test", closed: make(chan struct{})}
	inflight.add(c.key)
	t.Cleanup(func() { _ = c.Close(); _ = peer.Close() })

	const size = 1 << 20
	wrote := make(chan error, 1)
	go func() { _, err := c.Write(make([]byte, size)); wrote <- err }() // blocks: the peer does not read yet
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.drain(ctx, time.Millisecond, 5*time.Millisecond)

	select {
	case <-c.closed:
		t.Fatal("the link closed while a write was blocked on the peer")
	case <-time.After(200 * time.Millisecond):
	}
	if _, err := io.ReadFull(peer, make([]byte, size)); err != nil {
		t.Fatalf("the peer lost the answer: %v", err)
	}
	go func() { _, _ = io.Copy(io.Discard, peer) }() // reads the close_notify alert
	if err := <-wrote; err != nil {
		t.Fatal(err)
	}
	select {
	case <-c.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the idle link did not close after the grace")
	}
}
