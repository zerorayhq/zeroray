package main

import (
	"context"
	"crypto/sha256"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/coretest"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/edgelink"
	"github.com/zerorayhq/zeroray/internal/controlplane/pki"
	"github.com/zerorayhq/zeroray/internal/dataplane/edge"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
)

// joiningReplica runs WS4's 8443 listener for a replica without a
// certificate that joins with token.
func joiningReplica(t *testing.T, name, token string, caFingerprint []byte) (*edge.Identity, *edge.Links, string) {
	t.Helper()
	ll, addr, _ := joiningListener(t, name, token, caFingerprint)
	return ll.Identity, ll.Links, addr
}

// countingListener counts accepted connections.
type countingListener struct {
	net.Listener
	accepted *atomic.Int64
}

func (l countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.accepted.Add(1)
	}
	return c, err
}

// joiningListener is joiningReplica returning the replica's LinkListener,
// whose RenewLoop renews its certificate over its edge links, and the
// number of connections the replica accepted (dials of the control plane).
func joiningListener(t *testing.T, name, token string, caFingerprint []byte) (*edge.LinkListener, string, *atomic.Int64) {
	t.Helper()
	dir := t.TempDir()
	id, err := edge.NewIdentity(name, filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"), filepath.Join(dir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	links := edge.NewLinks(logger)
	ll := &edge.LinkListener{Identity: id, Links: links, Logger: logger, Version: "1.0.0",
		Join: edge.JoinConfig{Token: token, CAFingerprint: caFingerprint}}
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	accepted := new(atomic.Int64)
	ln := countingListener{Listener: raw, accepted: accepted}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = ll.Serve(ctx, ln) }()
	t.Cleanup(func() { cancel(); links.CloseAll(); <-done })
	return ll, ln.Addr().String(), accepted
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestDataPlaneJoinOverEdgeLink joins a WS4 data plane replica through the
// control plane's edge link dialer and WS11's CA: the replica pins the
// control plane by the CA fingerprint, the dialer answers its join request
// with the issued certificate, and the next connection is an edge link
// authenticated by that certificate (section 5.13, ADR-0003 decision 3;
// NFR-SEC-05: the control plane dials out, also for the join). A replica
// with an invalid token does not join (FR-CRT-04 acceptance: data plane
// join works once per token).
func TestDataPlaneJoinOverEdgeLink(t *testing.T) {
	pool := coretest.StartDB(t)
	ctx := context.Background()
	sink, err := audit.New(pool, audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := pki.New(pki.Config{AllowSoftwareKeys: true}, pki.Deps{DB: pool, Keys: pki.NewMemoryKeyStore(), Audit: sink})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	kind := adminapi.EnrollmentTokenCreateKindDataplane
	resp, err := svc.AdminHandlers().CreateEnrollmentToken(ctx, adminapi.CreateEnrollmentTokenRequestObject{Body: &adminapi.EnrollmentTokenCreate{Kind: &kind}})
	if err != nil {
		t.Fatal(err)
	}
	issued, ok := resp.(adminapi.CreateEnrollmentToken201JSONResponse)
	if !ok {
		t.Fatalf("create token: %T", resp)
	}
	tb, err := svc.TrustBundle(ctx)
	if err != nil || len(tb.GetComponentCaCertificates()) == 0 {
		t.Fatalf("trust bundle: %v", err)
	}
	pin := sha256.Sum256(tb.GetComponentCaCertificates()[0])

	good, goodLinks, goodAddr := joiningReplica(t, "dataplane-0", issued.Body.Token, pin[:])
	bad, _, badAddr := joiningReplica(t, "dataplane-1", strings.Repeat("x", 40), pin[:])

	tlsCfg, _, err := edgeLinkTLS(&Config{}, "cp-0", svc, nil)
	if err != nil {
		t.Fatal(err)
	}
	lis := edgelink.NewListener()
	gs := grpc.NewServer(edgelink.ServerOptions()...)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(gs.Stop)
	d := &edgelink.Dialer{Targets: []string{goodAddr, badAddr}, TLS: tlsCfg, Listener: lis, Join: svc,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	dctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); _ = d.Run(dctx) }()
	t.Cleanup(func() { cancel(); <-done })

	eventually(t, "the replica to join", good.Joined)
	if got, _ := mtls.IDFromCert(good.Certificate().Leaf); got != (mtls.ID{Role: mtls.RoleDataPlane, Name: "dataplane-0"}) {
		t.Fatalf("joined identity %v", got)
	}
	eventually(t, "the edge link after the join", func() bool {
		up := d.Up()
		return len(up) == 1 && up[0] == goodAddr && goodLinks.Count() == 1
	})
	// The invalid token reached WS11 and was refused there.
	eventually(t, "the refused join to be audited", func() bool {
		var n int
		err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = 'dataplane_join' AND outcome = 'failure'`).Scan(&n)
		return err == nil && n > 0
	})
	if bad.Joined() {
		t.Fatal("replica with an invalid token joined")
	}
}

// TestEdgeLinkConfigValidation checks when the edge link may rely on the
// built-in CA instead of certificate files (FR-CRT-04: the CA keys live
// in the PKCS#11 token, so the built-in CA needs key_provider pkcs11).
func TestEdgeLinkConfigValidation(t *testing.T) {
	base := func() *Config {
		c := defaultConfig()
		c.Database.URL = "postgres://localhost/zeroray"
		c.EdgeLink.Targets = []string{"dataplane.dmz.example.com"}
		return c
	}
	pkcs11 := func(c *Config) {
		c.KeyProvider.Type = "pkcs11"
		c.KeyProvider.PKCS11.ModulePath, c.KeyProvider.PKCS11.TokenLabel = "/usr/lib/softhsm/libsofthsm2.so", "zeroray"
		c.KeyProvider.PKCS11.PIN, c.KeyProvider.PKCS11.KeyLabel = "1234", "master"
	}
	for _, tc := range []struct {
		name string
		edit func(*Config)
		ok   bool
	}{
		{"no files, no token", func(*Config) {}, false},
		{"no files, pkcs11", pkcs11, true},
		{"all files", func(c *Config) { c.EdgeLink.CertFile, c.EdgeLink.KeyFile, c.EdgeLink.CAFile = "c", "k", "ca" }, true},
		{"some files, pkcs11", func(c *Config) { pkcs11(c); c.EdgeLink.CertFile = "c" }, false},
	} {
		c := base()
		tc.edit(c)
		if err := c.Validate(); (err == nil) != tc.ok {
			t.Errorf("%s: Validate() = %v", tc.name, err)
		}
	}
}
