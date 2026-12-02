package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/zerorayhq/zeroray/internal/platform/mtls"
	"github.com/zerorayhq/zeroray/internal/platform/mtls/mtlstest"
)

// fakeClientCAs is the webhook client CA source of WS3 with a switchable
// result.
type fakeClientCAs struct {
	mu    sync.Mutex
	pool  *x509.CertPool
	err   error
	reads int
}

func (f *fakeClientCAs) set(pool *x509.CertPool, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pool, f.err = pool, err
}

func (f *fakeClientCAs) read(context.Context) (*x509.CertPool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	return f.pool, f.err
}

func (f *fakeClientCAs) readCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reads
}

// managementHandshake connects to a listener with cfg over loopback TCP,
// presenting client whenever asked when it is not nil, and returns the certificates the
// server verified.
func managementHandshake(t *testing.T, cfg *tls.Config, roots *x509.CertPool, client *tls.Certificate) ([]*x509.Certificate, error) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	type result struct {
		peers []*x509.Certificate
		err   error
	}
	got := make(chan result, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			got <- result{err: err}
			return
		}
		defer func() { _ = conn.Close() }()
		tc := conn.(*tls.Conn)
		_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
		err = tc.Handshake()
		if err == nil {
			// Wait for the client to close, so its handshake can finish.
			_, _ = tc.Read(make([]byte, 1))
		}
		got <- result{peers: tc.ConnectionState().PeerCertificates, err: err}
	}()
	ccfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: "127.0.0.1"}
	if client != nil {
		// Always offer the certificate when asked, whatever CAs the server
		// names, as a misconfigured or hostile client would.
		ccfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return client, nil }
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second, Deadline: time.Now().Add(10 * time.Second)}, "tcp", ln.Addr().String(), ccfg)
	if err == nil {
		// TLS 1.3 reports a rejected client certificate on the first read.
		_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		_, rerr := conn.Read(make([]byte, 1))
		var ne net.Error
		if rerr != nil && (!errors.As(rerr, &ne) || !ne.Timeout()) {
			err = rerr
		}
		_ = conn.Close()
	}
	r := <-got
	if err == nil {
		err = r.err
	}
	return r.peers, err
}

// TestManagementTLSClientCertificates proves the management listener side
// of ADR-0041 (FR-POL-07): without mutual TLS endpoints no client
// certificate is requested; with them, a client without a certificate (an
// administrator's browser) still connects, a certificate from an endpoint's
// client CA reaches the verdict handler, and a certificate from another CA
// fails the handshake. Endpoint changes apply after the next read, without
// a restart.
func TestManagementTLSClientCertificates(t *testing.T) {
	serverCA := mtlstest.NewCA(t, "server CA")
	server := serverCA.Issue(t, mtlstest.Options{IPs: []net.IP{net.IPv4(127, 0, 0, 1)}, Server: true})
	base := mtls.ServerConfig(func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &server, nil })
	external := mtlstest.NewCA(t, "external system CA")
	other := mtlstest.NewCA(t, "unrelated CA")
	extURI, _ := url.Parse("spiffe://siem.example.com/push")
	extClient := external.Issue(t, mtlstest.Options{URIs: []*url.URL{extURI}, Client: true})
	otherClient := other.Issue(t, mtlstest.Options{URIs: []*url.URL{extURI}, Client: true})

	src := &fakeClientCAs{}
	cas := &webhookClientCAs{read: src.read, ttl: time.Hour}
	cfg := managementTLS(base, cas)

	// No mutual TLS endpoint yet: no certificate is requested, so even an
	// offered one is not sent.
	peers, err := managementHandshake(t, cfg, serverCA.Pool, &extClient)
	if err != nil || len(peers) != 0 {
		t.Fatalf("without mutual TLS endpoints: peers %d, err %v", len(peers), err)
	}

	src.set(external.Pool, nil)
	if err := cas.refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if peers, err := managementHandshake(t, cfg, serverCA.Pool, nil); err != nil || len(peers) != 0 {
		t.Fatalf("browser without a certificate: peers %d, err %v", len(peers), err)
	}
	if peers, err := managementHandshake(t, cfg, serverCA.Pool, &extClient); err != nil || len(peers) == 0 || !peers[0].Equal(extClient.Leaf) {
		t.Fatalf("external system certificate: peers %d, err %v", len(peers), err)
	}
	if _, err := managementHandshake(t, cfg, serverCA.Pool, &otherClient); err == nil {
		t.Fatal("certificate from an unrelated CA accepted")
	}

	// The database is down: the last client CAs stay in use.
	src.set(nil, errors.New("database unavailable"))
	if err := cas.refresh(context.Background()); err == nil {
		t.Fatal("refresh succeeded with the database down")
	}
	if peers, err := managementHandshake(t, cfg, serverCA.Pool, &extClient); err != nil || len(peers) == 0 {
		t.Fatalf("after a failed read: peers %d, err %v", len(peers), err)
	}

	// The last mutual TLS endpoint is gone: no certificate is requested.
	src.set(nil, nil)
	if err := cas.refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if peers, err := managementHandshake(t, cfg, serverCA.Pool, &otherClient); err != nil || len(peers) != 0 {
		t.Fatalf("after the endpoints changed: peers %d, err %v", len(peers), err)
	}
}

// TestWebhookClientCAsRun proves that the cache reads the client CAs at
// start and then on its ticker, without any handshake (ADR-0041).
func TestWebhookClientCAsRun(t *testing.T) {
	external := mtlstest.NewCA(t, "external system CA")
	src := &fakeClientCAs{}
	cas := &webhookClientCAs{read: src.read, ttl: 20 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); cas.run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })

	deadline := time.Now().Add(5 * time.Second)
	for src.readCount() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("no read at start")
		}
		time.Sleep(5 * time.Millisecond)
	}
	src.set(external.Pool, nil)
	for cas.current() == nil {
		if time.Now().After(deadline) {
			t.Fatal("the ticker did not pick up the new client CA")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestManagementTLSWithoutPolicy proves that without the policy engine the
// listener configuration is unchanged.
func TestManagementTLSWithoutPolicy(t *testing.T) {
	base := &tls.Config{MinVersion: tls.VersionTLS13}
	if got := managementTLS(base, nil); got != base {
		t.Fatal("configuration changed without the policy engine")
	}
}
