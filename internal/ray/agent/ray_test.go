package agent_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/hashicorp/yamux"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/contracttest"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	"github.com/zerorayhq/zeroray/internal/contracts/raytrust"
	"github.com/zerorayhq/zeroray/internal/platform/metrics"
	"github.com/zerorayhq/zeroray/internal/ray/agent"
	"github.com/zerorayhq/zeroray/internal/ray/agent/agenttest"
	"github.com/zerorayhq/zeroray/internal/ray/tunnelclient"
)

const wait = 5 * time.Second

func newID(t testing.TB) string {
	u, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	return u.String()
}

// echoTarget is a TCP echo server that counts connections.
type echoTarget struct {
	addr  *net.TCPAddr
	conns atomic.Int64
}

func startEcho(t testing.TB) *echoTarget {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	e := &echoTarget{addr: ln.Addr().(*net.TCPAddr)}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			e.conns.Add(1)
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	return e
}

type harness struct {
	pki    *agenttest.PKI
	group  string
	app    string
	echo   *echoTarget
	enroll *agenttest.Enroll
	encURL string
	encCAs *x509.CertPool
	state  *agent.State
	store  *agent.ConfigStore
	agent  *agent.Agent
	client *tunnelclient.Client
	runErr chan error
	// dialTarget replaces the agent's target dialer when set before start.
	dialTarget func(ctx context.Context, network, addr string) (net.Conn, error)
	// remote is the agent's remote preparer when set before start.
	remote agent.RemotePreparer
	// healthInterval and probeInterval shorten the section 5.5 periods
	// when set before start.
	healthInterval, probeInterval time.Duration
	// metrics is the agent's metric set when set before start.
	metrics *metrics.Ray
	// logger is the agent's logger when set before start.
	logger *slog.Logger
}

// enrolledHarness enrolls a ray against the fake IF-4 endpoint.
func enrolledHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{pki: agenttest.NewPKI(t), group: newID(t), app: newID(t), echo: startEcho(t)}
	h.enroll = agenttest.NewEnroll(t, h.pki, h.group, "oset_TESTONLY_token_0000000000000000000000", []string{"tunnel.test.invalid:443"})
	srv := httptest.NewUnstartedServer(h.enroll)
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	h.encURL = srv.URL
	h.encCAs = x509.NewCertPool()
	h.encCAs.AddCert(srv.Certificate())
	st, err := agent.OpenState(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := h.enroller().Enroll(t.Context(), "oset_TESTONLY_token_0000000000000000000000", st, time.Now()); err != nil {
		t.Fatal(err)
	}
	h.state = st
	return h
}

func (h *harness) enroller() *agent.Enroller {
	return &agent.Enroller{BaseURL: h.encURL, RootCAs: h.encCAs, Version: "1.0.0", Hostname: "test-ray"}
}

func (h *harness) appEntry() *tunnelv1.RayApplication {
	return &tunnelv1.RayApplication{
		ApplicationId: h.app, Protocol: commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_HTTP,
		TargetHost: "127.0.0.1", TargetPort: uint32(h.echo.addr.Port), //nolint:gosec // test port
	}
}

// start runs agent and tunnel client through dial.
func (h *harness) start(t *testing.T, dial func(context.Context) (net.Conn, error)) {
	t.Helper()
	store, err := agent.NewConfigStore(h.state.Identity().RayGroupID, h.state.CAPool, h.state.ConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	h.store = store
	h.agent = agent.New(agent.Options{State: h.state, Config: store, Revocations: agent.NewRevocationList(), Version: "1.0.0", Hostname: "test-ray", DialTarget: h.dialTarget, ProbeInterval: h.probeInterval, Remote: h.remote, Metrics: h.metrics, Logger: h.logger})
	h.client, err = tunnelclient.New(tunnelclient.Config{
		Endpoints:   func() []string { return h.state.Identity().TunnelEndpoints },
		DialSecured: func(ctx context.Context, _ string) (net.Conn, error) { return dial(ctx) },
		Handler:     h.agent,
		Tunnels:     1,
		BackoffMin:  50 * time.Millisecond,
		// Zero keeps the contract value.
		HealthInterval: h.healthInterval,
	})
	if err != nil {
		t.Fatal(err)
	}
	h.agent.SetEventSink(func(recs []*commonv1.AuditRecord) { _ = h.client.SendEvents(recs) })
	ctx, cancel := context.WithCancel(context.Background())
	h.runErr = make(chan error, 1)
	go func() { h.runErr <- h.client.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-h.runErr:
			_ = err
		case <-time.After(wait):
			t.Error("tunnel client did not stop")
		}
	})
}

// TestTunnelRayContract_FR_CON_04 runs the IF-3 ray conformance suite
// against the real tunnel client and agent (FR-CON-04), with the ADR-0094
// checks of WithRayTrust (NFR-SEC-03, FR-CON-05): the ray announces
// trust.root-rotation, an unsigned or foreign-signed ray_revoked and an
// unsigned CLOSE_CODE_REVOKED end only their tunnel, a signed ray revocation
// in Revoke or Close stops the ray for good, and a TrustUpdate with a bad
// entry applies the good one without closing the tunnel. Every launch is a
// fresh ray whose only trust anchor is the suite's component CA root.
func TestTunnelRayContract_FR_CON_04(t *testing.T) {
	ca := fakes.NewComponentCA(t, "zeroray test component CA")
	var mu sync.Mutex
	var last *harness
	current := func() *harness {
		mu.Lock()
		defer mu.Unlock()
		return last
	}
	contracttest.RunTunnelRay(t, func(t *testing.T, dial func(context.Context) (net.Conn, error)) {
		h := enrolledHarness(t)
		pinAnchors(t, h.state, ca.Root)
		mu.Lock()
		last = h
		mu.Unlock()
		h.start(t, dial)
	}, contracttest.WithRayTrust(contracttest.TunnelRayTrust{
		CA:      ca,
		Revoked: func() bool { return current().state.IsRevoked() },
		Anchors: func() []string { return current().state.Anchors().Fingerprints() },
		Wait:    wait,
	}))
}

// pinAnchors replaces the trust anchors of an enrolled state with roots, as
// a ray enrolled by that CA would hold them, and reloads the state. The
// certificate stays; tunnels in these tests skip TLS (DialSecured).
func pinAnchors(t *testing.T, st *agent.State, roots ...*x509.Certificate) {
	t.Helper()
	raw, err := json.Marshal(raytrust.NewAnchors(roots))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st.Dir, "anchors.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.Load(); err != nil {
		t.Fatal(err)
	}
}

func open(t *testing.T, tun *fakes.DataPlaneTunnel, m *tunnelv1.StreamOpen) (*tunnelv1.StreamOpenResult, net.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	res, conn, err := tun.OpenStream(ctx, m)
	if err != nil {
		t.Fatal(err)
	}
	return res, conn
}

func expectReject(t *testing.T, tun *fakes.DataPlaneTunnel, m *tunnelv1.StreamOpen, want tunnelv1.StreamRejectCode) {
	t.Helper()
	res, conn := open(t, tun, m)
	if conn != nil {
		_ = conn.Close()
		t.Fatalf("stream accepted, want reject %s", want)
	}
	if got := res.GetReject().GetCode(); got != want {
		t.Fatalf("reject %s (%s), want %s", got, res.GetReject().GetMessage(), want)
	}
}

func (h *harness) tcpOpen(grant string) *tunnelv1.StreamOpen {
	return &tunnelv1.StreamOpen{StreamType: tunnelv1.StreamType_STREAM_TYPE_TCP, ApplicationId: h.app, AccessGrant: grant, RequestId: "test-request"}
}

func sendConfig(t *testing.T, tun *fakes.DataPlaneTunnel, sm *commonv1.SignedMessage) {
	t.Helper()
	if err := tun.Send(&tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_ConfigUpdate{ConfigUpdate: &tunnelv1.ConfigUpdate{Config: sm}}}); err != nil {
		t.Fatal(err)
	}
}

func sendRevoke(t *testing.T, tun *fakes.DataPlaneTunnel, r *tunnelv1.Revoke) {
	t.Helper()
	err := tun.Send(&tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_Revoke{Revoke: r}})
	// A revoked ray closes its tunnel as soon as it reads the message. The
	// multiplexer may report that shutdown to the write that carried the
	// message (it waits for the send loop and the shutdown together), so
	// for RayRevoked a shutdown is the expected answer; the callers check
	// the ray's reaction itself.
	if err != nil && (!r.GetRayRevoked() || !errors.Is(err, yamux.ErrSessionShutdown)) {
		t.Fatal(err)
	}
}

// initialRevoke sends the initial (empty) revocation list and waits until
// the agent's tunnels have applied it. Streams opened before that are
// rejected as REVOKED (ADR-0010), and the Revoke and a stream travel on
// different tunnel streams, so without the wait a loaded CI host can open
// the stream first.
func (h *harness) initialRevoke(t *testing.T, tun *fakes.DataPlaneTunnel) {
	t.Helper()
	sendRevoke(t, tun, &tunnelv1.Revoke{})
	eventually(t, "initial revocation list", func() bool {
		tuns := h.client.Tunnels()
		for _, x := range tuns {
			if !x.RevokeReady() {
				return false
			}
		}
		return len(tuns) > 0
	})
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(wait)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func echoOK(t *testing.T, c net.Conn) {
	t.Helper()
	msg := []byte("zeroray echo")
	_ = c.SetDeadline(time.Now().Add(wait))
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != string(msg) {
		t.Fatalf("echo %q, %v", buf, err)
	}
}

// TestMaliciousDataPlane_NFR_SEC_03 replaces the data plane with a test
// double that tries every stream it should not get: without a grant, with
// an expired, forged, foreign-group or revoked grant, for an application
// outside the allow-list, and with forged or replayed configuration. The
// ray rejects each one and never touches a target (NFR-SEC-03,
// FR-CON-04, section 8.4); only a valid grant reaches the echo target.
func TestMaliciousDataPlane_NFR_SEC_03(t *testing.T) {
	h := enrolledHarness(t)
	dp := fakes.StartTunnelDataPlane(t)
	h.start(t, dp.Dial)
	tun := dp.WaitTunnel(wait)

	valid := h.pki.Grant(t, agenttest.GrantSpec{App: h.app, CG: h.group})
	// Before the initial Revoke every stream is refused (ADR-0010).
	sendConfig(t, tun, h.pki.Sign(t, h.pki.Config(5, h.group, h.appEntry())))
	eventually(t, "configuration", func() bool { return h.store.Revision() == 5 })
	expectReject(t, tun, h.tcpOpen(valid), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_REVOKED)

	revokedJTI := newID(t)
	sendRevoke(t, tun, &tunnelv1.Revoke{Grants: []*tunnelv1.RevokedGrant{{Jti: revokedJTI, KeepUntil: timestamppb.New(time.Now().Add(time.Hour))}}})

	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	otherApp := newID(t)
	cases := []struct {
		name string
		open *tunnelv1.StreamOpen
		want tunnelv1.StreamRejectCode
	}{
		{"no grant", h.tcpOpen(""), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_GRANT_MISSING},
		{"garbage grant", h.tcpOpen("v4.public.not-a-grant"), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_MALFORMED},
		{"expired grant", h.tcpOpen(h.pki.Grant(t, agenttest.GrantSpec{App: h.app, CG: h.group, IAT: time.Now().Add(-10 * time.Minute).Truncate(time.Second)})), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_EXPIRED},
		{"forged signature", h.tcpOpen(h.pki.Grant(t, agenttest.GrantSpec{App: h.app, CG: h.group, Key: otherKey})), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_BAD_SIGNATURE},
		{"unknown key", h.tcpOpen(h.pki.Grant(t, agenttest.GrantSpec{App: h.app, CG: h.group, Key: otherKey, KID: agent.GrantKeyID(otherKey.Public().(ed25519.PublicKey))})), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNKNOWN_KEY},
		{"application outside allow-list", &tunnelv1.StreamOpen{StreamType: tunnelv1.StreamType_STREAM_TYPE_TCP, ApplicationId: otherApp, AccessGrant: h.pki.Grant(t, agenttest.GrantSpec{App: otherApp, CG: h.group}), RequestId: "r"}, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_APPLICATION_NOT_ALLOWED},
		{"grant for another application", &tunnelv1.StreamOpen{StreamType: tunnelv1.StreamType_STREAM_TYPE_TCP, ApplicationId: h.app, AccessGrant: h.pki.Grant(t, agenttest.GrantSpec{App: otherApp, CG: h.group}), RequestId: "r"}, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_APPLICATION_NOT_ALLOWED},
		{"grant for another group", h.tcpOpen(h.pki.Grant(t, agenttest.GrantSpec{App: h.app, CG: newID(t)})), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_APPLICATION_NOT_ALLOWED},
		{"revoked jti", h.tcpOpen(h.pki.Grant(t, agenttest.GrantSpec{JTI: revokedJTI, App: h.app, CG: h.group})), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_REVOKED},
		{"remote stream", &tunnelv1.StreamOpen{StreamType: tunnelv1.StreamType_STREAM_TYPE_REMOTE, ApplicationId: h.app, AccessGrant: valid, RequestId: "r"}, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSUPPORTED_STREAM_TYPE},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) { expectReject(t, tun, c.open, c.want) })
	}
	if n := h.echo.conns.Load(); n != 0 {
		t.Fatalf("target saw %d connections from rejected streams", n)
	}

	t.Run("forged configuration", func(t *testing.T) {
		// A data plane that mints its own CA and signer cannot widen the
		// allow-list.
		evil := agenttest.NewPKI(t)
		cfg := evil.Config(99, h.group, h.appEntry(), &tunnelv1.RayApplication{ApplicationId: otherApp, Protocol: commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_HTTP, TargetHost: "127.0.0.1", TargetPort: 22})
		sendConfig(t, tun, evil.Sign(t, cfg))
		// Configuration for another group, and an old revision, signed by
		// the real signer.
		sendConfig(t, tun, h.pki.Sign(t, h.pki.Config(100, newID(t), h.appEntry())))
		sendConfig(t, tun, h.pki.Sign(t, h.pki.Config(4, h.group)))
		time.Sleep(200 * time.Millisecond)
		if h.store.Revision() != 5 {
			t.Fatalf("revision %d after forged updates, want 5", h.store.Revision())
		}
	})

	t.Run("valid grant reaches the target", func(t *testing.T) {
		res, conn := open(t, tun, h.tcpOpen(valid))
		if conn == nil {
			t.Fatalf("valid stream rejected: %v", res)
		}
		defer func() { _ = conn.Close() }()
		if res.GetAccept().GetRayId() != h.state.Identity().RayID {
			t.Errorf("accept names %q", res.GetAccept().GetRayId())
		}
		echoOK(t, conn)
	})

	t.Run("revocation closes running streams", func(t *testing.T) {
		sid := newID(t)
		g := h.pki.Grant(t, agenttest.GrantSpec{SID: sid, App: h.app, CG: h.group})
		_, conn := open(t, tun, h.tcpOpen(g))
		if conn == nil {
			t.Fatal("stream rejected")
		}
		defer func() { _ = conn.Close() }()
		echoOK(t, conn)
		now := time.Now()
		sendRevoke(t, tun, &tunnelv1.Revoke{Scopes: []*tunnelv1.RevokedScope{{
			Target: &tunnelv1.RevokedScope_SessionId{SessionId: sid}, RevokedAt: timestamppb.New(now), KeepUntil: timestamppb.New(now.Add(330 * time.Second)),
		}}})
		_ = conn.SetReadDeadline(time.Now().Add(wait))
		if _, err := io.ReadAll(conn); err != nil && !errors.Is(err, io.EOF) {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				t.Fatal("stream still open after its session was revoked")
			}
		}
		expectReject(t, tun, h.tcpOpen(g), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_REVOKED)
	})

	t.Run("rejections are audited", func(t *testing.T) {
		got := tun.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return len(m.GetEvents().GetAudit()) > 0 })
		if len(got.GetEvents().GetAudit()[0].GetEventJson()) == 0 {
			t.Fatal("empty audit event")
		}
		if inv := tun.Invalid(); len(inv) > 0 {
			t.Fatalf("ray sent contract violations: %v", inv)
		}
	})
}

// TestRayRevoked_FR_CON_05 checks that a Revoke for the ray itself with a
// verified, control-plane-signed ray revocation closes its streams and
// tunnels and that it does not reconnect (ADR-0094 decision 2.4).
func TestRayRevoked_FR_CON_05(t *testing.T) {
	h := enrolledHarness(t)
	dp := fakes.StartTunnelDataPlane(t)
	h.start(t, dp.Dial)
	tun := dp.WaitTunnel(wait)
	sendConfig(t, tun, h.pki.Sign(t, h.pki.Config(1, h.group, h.appEntry())))
	h.initialRevoke(t, tun)
	eventually(t, "configuration", func() bool { return h.store.Revision() == 1 })
	_, conn := open(t, tun, h.tcpOpen(h.pki.Grant(t, agenttest.GrantSpec{App: h.app, CG: h.group})))
	if conn == nil {
		t.Fatal("stream rejected")
	}
	start := time.Now()
	sendRevoke(t, tun, &tunnelv1.Revoke{RayRevoked: true, RayRevocation: h.pki.RayRevocation(t, h.state.Identity().RayID, time.Now())})
	select {
	case err := <-h.runErr:
		h.runErr <- err // for cleanup
		if !errors.Is(err, tunnelclient.ErrRayRevoked) {
			t.Fatalf("Run returned %v, want ErrRayRevoked", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ray still running 10 s after revocation")
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("revocation took %s", d)
	}
	if !h.state.IsRevoked() {
		t.Error("revocation not recorded in the state directory")
	}
	select {
	case <-tun.Done():
	case <-time.After(wait):
		t.Fatal("tunnel still open")
	}
	_ = conn.SetReadDeadline(time.Now().Add(wait))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("stream still open after ray revocation")
	}
}

// TestEnrollmentAndRenewal_FR_CON_02 covers single-use enrollment through
// the relay and renewal that replaces the certificate without dropping an
// established stream.
func TestEnrollmentAndRenewal_FR_CON_02(t *testing.T) {
	h := enrolledHarness(t)
	t.Run("token is single use", func(t *testing.T) {
		st, _ := agent.OpenState(t.TempDir())
		err := h.enroller().Enroll(t.Context(), "oset_TESTONLY_token_0000000000000000000000", st, time.Now())
		var ee *agent.EnrollError
		if !errors.As(err, &ee) || ee.Status != http.StatusUnauthorized || !ee.Permanent() {
			t.Fatalf("second enrollment: %v, want permanent 401", err)
		}
	})
	id := h.state.Identity()
	if id.RayGroupID != h.group || len(id.CredentialKeys) != 1 {
		t.Fatalf("identity %+v", id)
	}
	if agenttest.KeyID(h.enroll.CredentialKey(id.RayID)) != id.CredentialKeys[0].KeyID {
		t.Fatal("stored credential key differs from the enrolled one")
	}

	dp := fakes.StartTunnelDataPlane(t)
	h.start(t, dp.Dial)
	tun := dp.WaitTunnel(wait)
	sendConfig(t, tun, h.pki.Sign(t, h.pki.Config(1, h.group, h.appEntry())))
	h.initialRevoke(t, tun)
	eventually(t, "configuration", func() bool { return h.store.Revision() == 1 })
	_, conn := open(t, tun, h.tcpOpen(h.pki.Grant(t, agenttest.GrantSpec{App: h.app, CG: h.group})))
	if conn == nil {
		t.Fatal("stream rejected")
	}
	defer func() { _ = conn.Close() }()
	echoOK(t, conn)

	oldSerial := h.state.Certificate().Leaf.SerialNumber
	if err := h.enroller().Renew(t.Context(), h.state, time.Now()); err != nil {
		t.Fatal(err)
	}
	if h.state.Certificate().Leaf.SerialNumber.Cmp(oldSerial) == 0 {
		t.Fatal("certificate not replaced")
	}
	if n := len(h.state.Identity().CredentialKeys); n != 2 {
		t.Fatalf("%d credential keys after renewal, want old and new", n)
	}
	echoOK(t, conn) // the established stream survived the renewal

	t.Run("renewal cannot replace the trust anchor NFR-SEC-03", func(t *testing.T) {
		// A compromised data plane answers the renewal with a certificate
		// from its own CA and that CA as the bundle. The ray must
		// keep its enrollment anchor, or the rogue CA could sign
		// configurations and grant keys.
		caBefore, _ := os.ReadFile(filepath.Join(h.state.Dir, "ca.pem"))
		anchorsBefore, _ := os.ReadFile(filepath.Join(h.state.Dir, "anchors.json"))
		serialBefore := h.state.Certificate().Leaf.SerialNumber
		h.enroll.SetRogueIssuer(agenttest.NewPKI(t))
		defer h.enroll.SetRogueIssuer(nil)
		err := h.enroller().Renew(t.Context(), h.state, time.Now())
		if !errors.Is(err, agent.ErrUntrustedCertificate) || !strings.Contains(err.Error(), "does not chain to the trust anchors") {
			t.Fatalf("rogue renewal: %v, want a chain error", err)
		}
		caAfter, _ := os.ReadFile(filepath.Join(h.state.Dir, "ca.pem"))
		if !bytes.Equal(caBefore, caAfter) {
			t.Fatal("ca.pem was replaced by the rogue bundle")
		}
		if anchorsAfter, _ := os.ReadFile(filepath.Join(h.state.Dir, "anchors.json")); !bytes.Equal(anchorsBefore, anchorsAfter) {
			t.Fatal("anchors.json was changed by the rogue renewal")
		}
		if h.state.Certificate().Leaf.SerialNumber.Cmp(serialBefore) != 0 {
			t.Fatal("rogue certificate was stored")
		}
		if _, err := h.state.Certificate().Leaf.Verify(x509.VerifyOptions{Roots: h.state.CAPool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
			t.Fatalf("current certificate no longer verifies against the held anchors: %v", err)
		}
	})

	// The state survives a restart.
	st2, _ := agent.OpenState(h.state.Dir)
	if err := st2.Load(); err != nil {
		t.Fatal(err)
	}
	if st2.Certificate().Leaf.SerialNumber.Cmp(h.state.Certificate().Leaf.SerialNumber) != 0 {
		t.Fatal("reloaded certificate differs")
	}
	for _, k := range st2.Identity().CredentialKeys {
		if _, ok := st2.CredentialKey(k.KeyID); !ok {
			t.Fatalf("credential key %s not reloaded", k.KeyID)
		}
	}
	// Stored configuration is loaded without re-verification.
	store, err := agent.NewConfigStore(h.group, st2.CAPool, st2.ConfigPath())
	if err != nil || store.Revision() != 1 {
		t.Fatalf("stored configuration: %v revision %d", err, store.Revision())
	}
}

// TestDrain covers the graceful drain of section 5.5: no new streams after
// SIGTERM, existing streams continue.
func TestDrain_FR_CON_03(t *testing.T) {
	h := enrolledHarness(t)
	dp := fakes.StartTunnelDataPlane(t)
	h.start(t, dp.Dial)
	tun := dp.WaitTunnel(wait)
	sendConfig(t, tun, h.pki.Sign(t, h.pki.Config(1, h.group, h.appEntry())))
	h.initialRevoke(t, tun)
	eventually(t, "configuration", func() bool { return h.store.Revision() == 1 })
	grant := h.pki.Grant(t, agenttest.GrantSpec{App: h.app, CG: h.group})
	_, conn := open(t, tun, h.tcpOpen(grant))
	if conn == nil {
		t.Fatal("stream rejected")
	}
	defer func() { _ = conn.Close() }()
	h.agent.StartDrain()
	h.client.Drain(time.Now().Add(time.Minute))
	tun.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return m.GetDrain() != nil })
	expectReject(t, tun, h.tcpOpen(grant), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_DRAINING)
	echoOK(t, conn)
	if h.agent.Health().GetStatus() != commonv1.ComponentStatus_COMPONENT_STATUS_DRAINING {
		t.Error("health does not report draining")
	}
}

// TestChangeDuringDial_FR_CON_04 revokes the grant, and in a second stream
// removes the application from the allow-list, while the ray is still
// dialling the target. The stream must be rejected, the dial aborted, and
// the ray must keep running (a malicious data plane can time a Revoke
// to any dial, NFR-SEC-03).
func TestChangeDuringDial_FR_CON_04(t *testing.T) {
	h := enrolledHarness(t)
	var hold atomic.Bool
	dialing := make(chan struct{}, 1)
	h.dialTarget = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if hold.Load() {
			dialing <- struct{}{}
			<-ctx.Done() // a slow target: only cancellation ends the dial
			return nil, ctx.Err()
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	dp := fakes.StartTunnelDataPlane(t)
	h.start(t, dp.Dial)
	tun := dp.WaitTunnel(wait)
	sendConfig(t, tun, h.pki.Sign(t, h.pki.Config(1, h.group, h.appEntry())))
	h.initialRevoke(t, tun)
	eventually(t, "configuration", func() bool { return h.store.Revision() == 1 })

	during := func(t *testing.T, grant string, want tunnelv1.StreamRejectCode, change func()) {
		t.Helper()
		hold.Store(true)
		defer hold.Store(false)
		type result struct {
			res  *tunnelv1.StreamOpenResult
			conn net.Conn
		}
		done := make(chan result, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), wait)
			defer cancel()
			res, conn, _ := tun.OpenStream(ctx, h.tcpOpen(grant))
			done <- result{res, conn}
		}()
		select {
		case <-dialing:
		case <-time.After(wait):
			t.Fatal("ray never dialled")
		}
		change()
		r := <-done
		if r.conn != nil {
			_ = r.conn.Close()
			t.Fatal("stream accepted after the change")
		}
		if got := r.res.GetReject().GetCode(); got != want {
			t.Fatalf("reject %s, want %s", got, want)
		}
		select {
		case err := <-h.runErr:
			t.Fatalf("ray stopped: %v", err)
		default:
		}
	}

	t.Run("grant revoked while dialling", func(t *testing.T) {
		jti := newID(t)
		during(t, h.pki.Grant(t, agenttest.GrantSpec{JTI: jti, App: h.app, CG: h.group}), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_REVOKED, func() {
			sendRevoke(t, tun, &tunnelv1.Revoke{Grants: []*tunnelv1.RevokedGrant{{Jti: jti, KeepUntil: timestamppb.New(time.Now().Add(time.Hour))}}})
		})
	})
	t.Run("application removed while dialling", func(t *testing.T) {
		during(t, h.pki.Grant(t, agenttest.GrantSpec{App: h.app, CG: h.group}), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_APPLICATION_NOT_ALLOWED, func() {
			sendConfig(t, tun, h.pki.Sign(t, h.pki.Config(2, h.group)))
		})
		expectReject(t, tun, h.tcpOpen(h.pki.Grant(t, agenttest.GrantSpec{App: h.app, CG: h.group})), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_APPLICATION_NOT_ALLOWED)
	})
}

// TestConcurrentConfigApply_FR_CON_04 delivers revisions from many tunnels
// at once: the stored configuration must end at the highest revision, so a
// restart cannot bring back an application that was removed.
func TestConcurrentConfigApply_FR_CON_04(t *testing.T) {
	pki := agenttest.NewPKI(t)
	group := newID(t)
	path := filepath.Join(t.TempDir(), "config.pb")
	roots := func() *x509.CertPool { return pki.CA.Pool }
	store, err := agent.NewConfigStore(group, roots, path)
	if err != nil {
		t.Fatal(err)
	}
	const n = 30
	updates := make([]*tunnelv1.ConfigUpdate, n)
	for i := range updates {
		updates[i] = &tunnelv1.ConfigUpdate{Config: pki.Sign(t, pki.Config(uint64(i+1), group))}
	}
	var wg sync.WaitGroup
	for i := n - 1; i >= 0; i-- {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = store.Apply(updates[i], time.Now())
		}()
	}
	wg.Wait()
	if store.Revision() != n {
		t.Fatalf("in-memory revision %d, want %d", store.Revision(), n)
	}
	reloaded, err := agent.NewConfigStore(group, roots, path)
	if err != nil || reloaded.Revision() != n {
		t.Fatalf("stored revision %d (%v), want %d", reloaded.Revision(), err, n)
	}
}

// lockedBuffer is a bytes.Buffer safe for the agent's goroutines to write
// while the test reads it.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestStreamAcceptedLogsRequestID_FR_MON_01 checks that the ray logs every
// accepted stream with the request ID of StreamOpen as request_id, so one
// request can be followed from the data plane into the ray (FR-MON-01,
// api/spec/observability.md section 4.1), and that the record carries the
// grant ID but never the grant itself (section 4.2).
func TestStreamAcceptedLogsRequestID_FR_MON_01(t *testing.T) {
	h := enrolledHarness(t)
	logs := &lockedBuffer{}
	h.logger = slog.New(slog.NewJSONHandler(logs, nil))
	dp := fakes.StartTunnelDataPlane(t)
	h.start(t, dp.Dial)
	tun := dp.WaitTunnel(wait)
	sendConfig(t, tun, h.pki.Sign(t, h.pki.Config(5, h.group, h.appEntry())))
	eventually(t, "configuration", func() bool { return h.store.Revision() == 5 })
	h.initialRevoke(t, tun)

	const reqID = "0193a6f0-0000-7000-8000-00000000a267"
	jti := newID(t)
	grant := h.pki.Grant(t, agenttest.GrantSpec{App: h.app, CG: h.group, JTI: jti})
	m := h.tcpOpen(grant)
	m.RequestId = reqID
	res, conn := open(t, tun, m)
	if conn == nil {
		t.Fatalf("stream rejected: %s", res.GetReject().GetMessage())
	}
	defer func() { _ = conn.Close() }()
	echoOK(t, conn)

	var rec map[string]any
	eventually(t, "stream accepted record", func() bool {
		for _, line := range strings.Split(logs.String(), "\n") {
			var r map[string]any
			if json.Unmarshal([]byte(line), &r) == nil && r["msg"] == "stream accepted" {
				rec = r
				return true
			}
		}
		return false
	})
	if rec["level"] != "INFO" || rec["request_id"] != reqID || rec["application_id"] != h.app ||
		rec["grant_jti"] != jti || rec["stream_type"] != "tcp" {
		t.Errorf("stream accepted record %v, want INFO with request_id %s, application_id %s, grant_jti %s, stream_type tcp", rec, reqID, h.app, jti)
	}
	if strings.Contains(logs.String(), grant) {
		t.Error("the log contains the access grant")
	}
}
