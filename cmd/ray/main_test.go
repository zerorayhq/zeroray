package main

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	dto "github.com/prometheus/client_model/go"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/tunnelframe"
	"github.com/zerorayhq/zeroray/internal/dataplane/tunnelserver"
	"github.com/zerorayhq/zeroray/internal/platform/app/apptest"
	"github.com/zerorayhq/zeroray/internal/platform/metrics"
	"github.com/zerorayhq/zeroray/internal/platform/mtls/mtlstest"
	"github.com/zerorayhq/zeroray/internal/ray/agent"
	"github.com/zerorayhq/zeroray/internal/ray/agent/agenttest"
)

const token = "oset_TESTONLY_e2e_token_00000000000000000000"

func id(t testing.TB) string {
	u, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	return u.String()
}

// dataPlane is a data plane stand-in on a real TLS listener: the IF-4
// endpoints (fake issuing side) and the real tunnel server behind ALPN, as
// the edge (WS4) wires them on the tunnel host.
type dataPlane struct {
	pki    *agenttest.PKI
	group  string
	app    string
	srv    *tunnelserver.Server
	url    string
	caFile string
	enroll *agenttest.Enroll
	signed *commonv1.SignedMessage
}

func startDataPlane(t *testing.T, echoPort int) *dataPlane {
	t.Helper()
	dp := &dataPlane{pki: agenttest.NewPKI(t), group: id(t), app: id(t)}
	public := mtlstest.NewCA(t, "test public CA")
	cert := public.Issue(t, mtlstest.Options{Server: true, IPs: []net.IP{net.IPv4(127, 0, 0, 1)}})
	dp.caFile = public.WriteCA(t, t.TempDir())

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	dp.url = "https://" + addr
	dp.enroll = agenttest.NewEnroll(t, dp.pki, dp.group, token, []string{addr})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	dp.srv = tunnelserver.New(tunnelserver.Options{ReplicaID: "dataplane-e2e"})
	cfg := dp.pki.Config(1, dp.group, &tunnelv1.RayApplication{
		ApplicationId: dp.app, Protocol: commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_HTTP,
		TargetHost: "127.0.0.1", TargetPort: uint32(echoPort), //nolint:gosec // test port
	})
	dp.signed = dp.pki.Sign(t, cfg)
	dp.srv.ApplyRevocations(nil, true)

	hs := &http.Server{
		Handler: dp.enroll,
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{tunnelframe.ALPN, "http/1.1"},
			ClientAuth:   tls.VerifyClientCertIfGiven,
			ClientCAs:    dp.pki.CA.Pool,
		},
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){
			tunnelframe.ALPN: func(_ *http.Server, c *tls.Conn, _ http.Handler) { _ = dp.srv.ServeTunnel(ctx, c) },
		},
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = hs.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = hs.Close() })
	return dp
}

// publish puts every enrolled ray into the group, as WS1's
// configuration distribution does.
func (dp *dataPlane) publish(t *testing.T) {
	t.Helper()
	g := &edgev1.RayGroup{RayGroupId: dp.group, RayConfig: dp.signed}
	for _, cid := range dp.enroll.RayIDs() {
		g.Rays = append(g.Rays, &edgev1.Ray{RayId: cid, State: edgev1.RayState_RAY_STATE_ACTIVE})
	}
	dp.srv.ApplyConfig(&edgev1.ConfigSnapshot{RayGroups: []*edgev1.RayGroup{g}})
}

func startEcho(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func rayEnv(dp *dataPlane, stateDir string) map[string]string {
	return map[string]string{
		"ZERORAY_ENROLLMENT_DATAPLANE_URL":  dp.url,
		"ZERORAY_ENROLLMENT_TOKEN":          token,
		"ZERORAY_STATE_DIR":                 stateDir,
		"ZERORAY_RAY_SERVER_CA_FILE":        dp.caFile,
		"ZERORAY_RAY_DRAIN_TIMEOUT":         "2s",
		"ZERORAY_RAY_TUNNELS":               "2",
		"ZERORAY_OBSERVABILITY_LISTEN_ADDR": "127.0.0.1:0",
		"ZERORAY_LOG_LEVEL":                 "debug",
		"ZERORAY_RAY_HOSTNAME":              "e2e-ray",
	}
}

func waitFor(t *testing.T, what string, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestEndToEnd_FR_CON_01 runs the ray binary with only the data plane
// URL and the enrollment token (plus a CA file for the test's private
// tunnel certificate): it enrolls through the data plane, opens two tunnels
// outbound, receives its configuration, and serves a TCP echo target
// through a grant-checked stream (FR-CON-01, FR-CON-02, FR-CON-04). Its only
// listener is the loopback observability endpoint (NFR-SEC-02). It also
// covers the WS0 skeleton criteria (health, metrics, JSON logs, graceful
// shutdown).
func TestEndToEnd_FR_CON_01(t *testing.T) {
	echoPort := startEcho(t)
	dp := startDataPlane(t, echoPort)
	stateDir := filepath.Join(t.TempDir(), "state")
	p := apptest.Start(t, run, rayEnv(dp, stateDir))
	if len(p.Addrs) != 1 {
		t.Fatalf("ray opened listeners %v, want only observability", p.Addrs)
	}
	if a, ok := p.Addrs["observability"].(*net.TCPAddr); !ok || !a.IP.IsLoopback() {
		t.Fatalf("observability listener %v is not on loopback", p.Addrs["observability"])
	}
	waitFor(t, "enrollment", 10*time.Second, func() bool { return dp.enroll.EnrollCount() == 1 })
	dp.publish(t)
	waitFor(t, "two tunnels", 15*time.Second, func() bool { return len(dp.srv.Tunnels()) == 2 })
	waitFor(t, "readiness", 10*time.Second, func() bool {
		code, _ := p.Get(t, "observability", "/readyz")
		return code == http.StatusOK
	})
	// The ray's checks are tunnel and config (observability.md
	// section 2.2, FR-MON-01).
	if _, body := p.Get(t, "observability", "/readyz"); !strings.Contains(body, `"tunnel":"ok"`) || !strings.Contains(body, `"config":"ok"`) {
		t.Fatalf("readyz body %s, want the checks tunnel and config", body)
	}

	grant := dp.pki.Grant(t, agenttest.GrantSpec{App: dp.app, CG: dp.group})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, res, err := dp.srv.OpenStream(ctx, dp.group, &tunnelv1.StreamOpen{
		StreamType: tunnelv1.StreamType_STREAM_TYPE_TCP, ApplicationId: dp.app, AccessGrant: grant, RequestId: "e2e-1",
	})
	if err != nil || conn == nil {
		t.Fatalf("OpenStream: %v %v\nlogs:\n%s", res, err, p.Logs.String())
	}
	msg := []byte("hello through the tunnel")
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != string(msg) {
		t.Fatalf("echo %q %v", buf, err)
	}
	_ = conn.Close()

	// Without a grant the ray refuses.
	_, res, err = dp.srv.OpenStream(ctx, dp.group, &tunnelv1.StreamOpen{StreamType: tunnelv1.StreamType_STREAM_TYPE_TCP, ApplicationId: dp.app, RequestId: "e2e-2"})
	if err != nil || res.GetReject().GetCode() != tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_GRANT_MISSING {
		t.Fatalf("stream without grant: %v %v", res, err)
	}

	// Metrics: every documented ray metric, no undocumented one, and
	// the stream above counted (FR-MON-02, api/spec/observability.md).
	waitFor(t, "tunnel gauge", 10*time.Second, func() bool {
		_, body := p.Get(t, "observability", "/metrics")
		return strings.Contains(body, "zeroray_ray_tunnels 2")
	})
	_, body := p.Get(t, "observability", "/metrics")
	mfs, err := metrics.ParseExposition(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	spec, err := metrics.LoadSpec()
	if err != nil {
		t.Fatal(err)
	}
	// The shared /metrics handler adds promhttp_* about itself; section 3.1
	// does not list that prefix yet (reported to WS10 on #106).
	mfs = slices.DeleteFunc(mfs, func(mf *dto.MetricFamily) bool { return strings.HasPrefix(mf.GetName(), "promhttp_") })
	for _, e := range metrics.CheckExposition(spec, component, mfs) {
		t.Error(e)
	}
	// The readiness checks of observability.md section 2.2 are exposed
	// under their specified names, on which the Zabbix template keys
	// (FR-MON-02, FR-MON-03, #43).
	checks, err := metrics.LoadChecks()
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range metrics.CheckReadiness(checks, component, mfs) {
		t.Error(e)
	}
	for _, want := range []string{
		`zeroray_ray_streams_open{stream_type="tcp"} 0`,
		`zeroray_ray_stream_rejects_total{reason="grant_missing"} 1`,
		`zeroray_ray_target_dial_duration_seconds_count{protocol="http"} 1`,
		`zeroray_ray_config_revision 1`,
		`zeroray_ray_grace_streams_total{stream_type="tcp"} 0`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics lack %s", want)
		}
	}
	if !strings.Contains(body, `zeroray_ray_stream_bytes_total{stream_type="tcp"} `) || strings.Contains(body, `zeroray_ray_stream_bytes_total{stream_type="tcp"} 0`+"\n") {
		t.Error("stream bytes not counted")
	}
	if strings.Contains(body, "zeroray_ray_certificate_expiry_timestamp_seconds 0\n") {
		t.Error("certificate expiry not set")
	}

	// State files are private.
	fi, err := os.Stat(filepath.Join(stateDir, "tls.pem"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("tls.pem: %v %v", fi.Mode(), err)
	}
	env := apptest.Env(map[string]string{"ZERORAY_OBSERVABILITY_LISTEN_ADDR": p.Addrs["observability"].String()})
	if err := run(t.Context(), []string{"healthcheck"}, env, &apptest.SyncBuffer{}, nil); err != nil {
		t.Fatalf("healthcheck against a ready ray: %v", err)
	}
	apptest.CheckSkeleton(t, p, component)

	// A restart reuses the stored identity; the used token is not needed.
	p2 := apptest.Start(t, run, rayEnv(dp, stateDir))
	waitFor(t, "reconnect", 15*time.Second, func() bool { return len(dp.srv.Tunnels()) == 2 })
	if n := dp.enroll.EnrollCount(); n != 1 {
		t.Fatalf("ray enrolled %d times", n)
	}
	_ = p2.Stop()
}

func TestInvalidConfig_FR_CON_01(t *testing.T) {
	err := run(t.Context(), nil, apptest.Env(map[string]string{"ZERORAY_LOG_LEVEL": "loud", "ZERORAY_ENROLLMENT_DATAPLANE_URL": "https://x"}), &apptest.SyncBuffer{}, nil)
	if err == nil {
		t.Fatal("invalid configuration accepted")
	}
	if err := run(t.Context(), []string{"extra"}, apptest.Env(nil), &apptest.SyncBuffer{}, nil); err == nil {
		t.Fatal("unexpected argument accepted")
	}
	for _, u := range []string{"", "http://tunnel.example.com", "https://tunnel.example.com/path"} {
		env := apptest.Env(map[string]string{"ZERORAY_ENROLLMENT_DATAPLANE_URL": u, "ZERORAY_STATE_DIR": t.TempDir()})
		if err := run(t.Context(), nil, env, &apptest.SyncBuffer{}, nil); err == nil {
			t.Errorf("data plane URL %q accepted", u)
		}
	}
	// guacd receives credentials in clear text: loopback only (NFR-SEC-02).
	for _, a := range []string{"10.0.0.5:4822", "guacd:4822", "localhost:4822", "127.0.0.1"} {
		env := apptest.Env(map[string]string{"ZERORAY_ENROLLMENT_DATAPLANE_URL": "https://tunnel.example.com", "ZERORAY_STATE_DIR": t.TempDir(), "ZERORAY_RAY_GUACD_ADDR": a})
		if err := run(t.Context(), nil, env, &apptest.SyncBuffer{}, nil); err == nil || !strings.Contains(err.Error(), "guacd_addr") {
			t.Errorf("guacd address %q: %v, want a guacd_addr error", a, err)
		}
	}
	// CA fingerprints must be one or two hex SHA-256 values (ADR-0094).
	fp := strings.Repeat("ab", 32)
	for _, v := range []string{"not-hex", strings.Repeat("ab", 20), fp + "," + strings.Repeat("cd", 32) + " " + strings.Repeat("ef", 32)} {
		env := apptest.Env(map[string]string{"ZERORAY_ENROLLMENT_DATAPLANE_URL": "https://tunnel.example.com", "ZERORAY_STATE_DIR": t.TempDir(), "ZERORAY_ENROLLMENT_CA_FINGERPRINTS": v})
		if err := run(t.Context(), nil, env, &apptest.SyncBuffer{}, nil); err == nil || !strings.Contains(err.Error(), "ca_fingerprints") {
			t.Errorf("CA fingerprints %q: %v, want a ca_fingerprints error", v, err)
		}
	}
	// Not enrolled and no token: a clear error, no retry loop.
	env := apptest.Env(map[string]string{"ZERORAY_ENROLLMENT_DATAPLANE_URL": "https://127.0.0.1:1", "ZERORAY_STATE_DIR": t.TempDir(), "ZERORAY_OBSERVABILITY_LISTEN_ADDR": "127.0.0.1:0"})
	if err := run(t.Context(), nil, env, &apptest.SyncBuffer{}, nil); err == nil {
		t.Fatal("started without identity and token")
	}
}

// TestPerformance covers the WS5 load criteria: one stream carries at least
// 500 Mbit/s on loopback, and 1,000 concurrent streams over one tunnel run
// without stall or leak. It needs ZERORAY_PERF=1 (it is timing-sensitive
// and meaningless under -race); ZERORAY_SOAK sets the soak duration
// (default 10s, the acceptance run uses 10m).
func TestPerformance_NFR_PERF_01(t *testing.T) {
	if os.Getenv("ZERORAY_PERF") != "1" {
		t.Skip("set ZERORAY_PERF=1 to run the throughput and soak test")
	}
	echoPort := startEcho(t)
	dp := startDataPlane(t, echoPort)
	env := rayEnv(dp, filepath.Join(t.TempDir(), "state"))
	env["ZERORAY_RAY_TUNNELS"] = "1"
	env["ZERORAY_LOG_LEVEL"] = "warn"
	p := apptest.Start(t, run, env)
	defer func() { _ = p.Stop() }()
	waitFor(t, "enrollment", 10*time.Second, func() bool { return dp.enroll.EnrollCount() == 1 })
	dp.publish(t)
	waitFor(t, "tunnel", 15*time.Second, func() bool { return len(dp.srv.Tunnels()) == 1 })
	time.Sleep(200 * time.Millisecond)
	open := func() net.Conn {
		g := dp.pki.Grant(t, agenttest.GrantSpec{App: dp.app, CG: dp.group})
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		c, res, err := dp.srv.OpenStream(ctx, dp.group, &tunnelv1.StreamOpen{StreamType: tunnelv1.StreamType_STREAM_TYPE_TCP, ApplicationId: dp.app, AccessGrant: g, RequestId: "perf"})
		if err != nil || c == nil {
			t.Fatalf("OpenStream: %v %v", res, err)
		}
		return c
	}

	t.Run("single stream throughput", func(t *testing.T) {
		c := open()
		defer func() { _ = c.Close() }()
		const total = 512 << 20
		go func() {
			buf := make([]byte, 256<<10)
			for sent := 0; sent < total; sent += len(buf) {
				if _, err := c.Write(buf); err != nil {
					return
				}
			}
		}()
		start := time.Now()
		n, err := io.CopyN(io.Discard, c, total)
		if err != nil {
			t.Fatal(err)
		}
		mbit := float64(n*8) / time.Since(start).Seconds() / 1e6
		t.Logf("single stream: %.0f Mbit/s (echo, each byte crosses the tunnel twice)", mbit)
		if mbit < 500 {
			t.Errorf("throughput %.0f Mbit/s, want at least 500", mbit)
		}
	})

	t.Run("1000 concurrent streams", func(t *testing.T) {
		d := 10 * time.Second
		if s := os.Getenv("ZERORAY_SOAK"); s != "" {
			var err error
			if d, err = time.ParseDuration(s); err != nil {
				t.Fatal(err)
			}
		}
		const n = 1000
		baseline := runtime.NumGoroutine()
		conns := make([]net.Conn, n)
		for i := range conns {
			conns[i] = open()
		}
		stop := time.Now().Add(d)
		errs := make(chan error, n)
		for _, c := range conns {
			go func() {
				msg := make([]byte, 1024)
				for time.Now().Before(stop) {
					_ = c.SetDeadline(time.Now().Add(30 * time.Second))
					if _, err := c.Write(msg); err != nil {
						errs <- err
						return
					}
					if _, err := io.ReadFull(c, msg); err != nil {
						errs <- err // a stall shows up as a deadline error
						return
					}
					time.Sleep(50 * time.Millisecond)
				}
				errs <- nil
			}()
		}
		for range n {
			if err := <-errs; err != nil {
				t.Fatal(err)
			}
		}
		for _, c := range conns {
			_ = c.Close()
		}
		// No leak: the ray reports zero open streams in its next
		// health report (every 10 s) and the goroutines of both ends are
		// released (data plane and ray share this process).
		waitFor(t, "ray to report zero open streams", 30*time.Second, func() bool {
			ts := dp.srv.Tunnels()
			return len(ts) == 1 && ts[0].GetOpenStreams() == 0
		})
		waitFor(t, "stream goroutines to exit", 30*time.Second, func() bool {
			return runtime.NumGoroutine() <= baseline+20
		})
	})
}

// TestRemoteBindingGrace_NFR_HA_02 checks that the gateway gets the grant's
// degraded grace only for a stream VerifyGrant admitted in its grace period
// (ADR-0042), and none for a live grant carrying a dgr claim.
func TestRemoteBindingGrace_NFR_HA_02(t *testing.T) {
	exp := time.Now().Truncate(time.Second)
	live := &agent.GrantClaims{JTI: "j", AppID: "a", ExpiresAt: exp, Clipboard: true, DegradedGrace: 300 * time.Second}
	if b := remoteBinding(live); b.Grace != 0 || b.JTI != "j" || b.AppID != "a" || !b.ExpiresAt.Equal(exp) || !b.Clipboard || b.FileTransfer {
		t.Fatalf("live grant binding %+v", b)
	}
	inGrace := *live
	inGrace.InGrace = true
	if b := remoteBinding(&inGrace); b.Grace != 300*time.Second {
		t.Fatalf("grace binding %v, want 300s", b.Grace)
	}
}

// TestRemotePreparerAdapter_FR_ACC_06 drives the cmd/ray adapter
// around WS6's gateway: disabled remote sessions give no preparer, and a
// gateway refusal (unverifiable parameters) comes back as a nil session with
// the gateway's code, never as a non-nil interface holding a nil pointer.
func TestRemotePreparerAdapter_FR_ACC_06(t *testing.T) {
	st, err := agent.OpenState(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c := &ray{s: Settings{RemoteDisabled: true}, state: st, log: slog.New(slog.DiscardHandler)}
	if c.remotePreparer() != nil {
		t.Fatal("preparer built with remote sessions disabled")
	}
	c.s = Settings{GuacdAddr: "127.0.0.1:4822"}
	prep := c.remotePreparer()
	claims := &agent.GrantClaims{JTI: "0193a6f0-0000-7000-8000-000000000001", AppID: "0193a6f0-0000-7000-8000-00000000a001", ExpiresAt: time.Now().Add(time.Minute)}
	app := &tunnelv1.RayApplication{ApplicationId: claims.AppID, Protocol: commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_SSH, TargetHost: "ssh.internal.test", TargetPort: 22}
	sess, code, _ := prep(&commonv1.SignedMessage{PayloadType: "zeroray.tunnel.v1.RemoteConnectionParameters", Payload: []byte("x")}, claims, app)
	if sess != nil {
		t.Fatalf("session %#v for unverifiable parameters", sess)
	}
	if code != tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_PARAMETERS_INVALID {
		t.Fatalf("code %s, want PARAMETERS_INVALID", code)
	}
}

// TestDriveRootFollowsStateDir_FR_ACC_05 checks that the RDP drives live
// in drive/ below a non-default state_dir and that drives left there by an
// earlier run are removed when the ray builds its gateway (ADR-0064).
func TestDriveRootFollowsStateDir_FR_ACC_05(t *testing.T) {
	stateDir := t.TempDir()
	if got, want := driveRoot(stateDir), filepath.Join(stateDir, "drive"); got != want {
		t.Fatalf("drive root %q, want %q", got, want)
	}
	if driveRoot("") != "" {
		t.Fatal("empty state_dir must leave the gateway default")
	}
	st, err := agent.OpenState(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	leftover := filepath.Join(stateDir, "drive", "0193a6f0-0000-7000-8000-000000000001")
	if err := os.MkdirAll(leftover, 0o700); err != nil {
		t.Fatal(err)
	}
	c := &ray{s: Settings{StateDir: stateDir, GuacdAddr: "127.0.0.1:4822"}, state: st, log: slog.New(slog.DiscardHandler)}
	if c.remotePreparer() == nil {
		t.Fatal("no preparer")
	}
	if _, err := os.Lstat(leftover); !os.IsNotExist(err) {
		t.Fatalf("leftover drive below state_dir not swept: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(stateDir, "drive")); err != nil {
		t.Fatalf("drive root removed: %v", err)
	}
}

// TestPinnedEnrollmentEndToEnd_NFR_SEC_03_FR_CRT_05 runs the ray binary against the
// real tunnel server (ADR-0094, NFR-SEC-03, FR-CON-02, FR-CON-05): with
// ZERORAY_ENROLLMENT_CA_FINGERPRINTS naming another root the enrollment is
// refused for good; with the right one the ray enrolls, trusts only the
// pinned root, takes a new root from a TrustUpdate the tunnel server relays
// from the trust bundle, and stops for good on a signed ray revocation.
func TestPinnedEnrollmentEndToEnd_NFR_SEC_03_FR_CRT_05(t *testing.T) {
	echoPort := startEcho(t)
	dp := startDataPlane(t, echoPort)

	wrong := rayEnv(dp, filepath.Join(t.TempDir(), "state"))
	wrong["ZERORAY_ENROLLMENT_CA_FINGERPRINTS"] = agenttest.NewPKI(t).Fingerprint()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	err := run(ctx, nil, apptest.Env(wrong), &apptest.SyncBuffer{}, nil)
	if err == nil || !strings.Contains(err.Error(), "enrollment refused") {
		t.Fatalf("enrollment with a foreign pin: %v, want a permanent refusal", err)
	}
	dp.enroll.AddToken(token) // the refused enrollment consumed the token

	stateDir := filepath.Join(t.TempDir(), "state")
	env := rayEnv(dp, stateDir)
	env["ZERORAY_ENROLLMENT_CA_FINGERPRINTS"] = strings.ToUpper(dp.pki.Fingerprint())
	p := apptest.Start(t, run, env)
	// The fake counts the enrollment when it answers; the ray stores its
	// state after verifying the answer, the identity file last, so the
	// state loads only once the enrollment is complete on disk.
	st, err := agent.OpenState(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "enrollment stored", 10*time.Second, func() bool { return st.Load() == nil })
	if n := dp.enroll.EnrollCount(); n != 2 {
		t.Fatalf("%d enrollments, want 2 (the refused one and this one)", n)
	}
	if got := st.Anchors().Fingerprints(); !slices.Equal(got, []string{dp.pki.Fingerprint()}) {
		t.Fatalf("anchors %v, want the pinned root", got)
	}

	next := agenttest.NewPKI(t)
	rotation := dp.pki.RootRotation(t, next, tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_PUBLISHED, time.Now(), dp.pki)
	g := &edgev1.RayGroup{RayGroupId: dp.group, RayConfig: dp.signed}
	rayID := st.Identity().RayID
	g.Rays = append(g.Rays, &edgev1.Ray{RayId: rayID, State: edgev1.RayState_RAY_STATE_ACTIVE})
	dp.srv.ApplyConfig(&edgev1.ConfigSnapshot{RayGroups: []*edgev1.RayGroup{g},
		TrustBundle: &edgev1.TrustBundle{RayRootRotations: []*commonv1.SignedMessage{rotation}}})
	waitFor(t, "two tunnels", 15*time.Second, func() bool { return len(dp.srv.Tunnels()) == 2 })
	waitFor(t, "root rotation applied", 10*time.Second, func() bool {
		st2, _ := agent.OpenState(stateDir)
		return st2.Load() == nil && slices.Contains(st2.Anchors().Fingerprints(), next.Fingerprint())
	})

	dp.srv.ApplyRevocations([]*edgev1.Revocation{{Sequence: 1, Target: &edgev1.Revocation_RayId{RayId: rayID},
		SignedRayRevocation: dp.pki.RayRevocation(t, rayID, time.Now())}}, false)
	// The ray writes its marker once the signed revocation verified, then
	// stops by itself.
	waitFor(t, "revoked marker", 10*time.Second, st.IsRevoked)
	waitFor(t, "tunnels closed", 10*time.Second, func() bool { return len(dp.srv.Tunnels()) == 0 })
	// The marker is written while the tunnel client is still being told;
	// run ends by itself shortly after and logs why. Stop before that
	// would be a SIGTERM racing the revocation.
	waitFor(t, "ray stopped by itself", 10*time.Second, func() bool {
		return strings.Contains(p.Logs.String(), `"msg":"ray stopped"`)
	})
	if err := p.Stop(); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("ray result %v, want revoked\nlogs:\n%s", err, p.Logs.String())
	}
}
