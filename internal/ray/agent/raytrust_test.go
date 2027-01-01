package agent_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/yamux"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	"github.com/zerorayhq/zeroray/internal/contracts/tunnelframe"
	"github.com/zerorayhq/zeroray/internal/ray/agent"
	"github.com/zerorayhq/zeroray/internal/ray/agent/agenttest"
	"github.com/zerorayhq/zeroray/internal/ray/tunnelclient"
)

const (
	published = tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_PUBLISHED
	switched  = tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_SWITCHED
)

// enrollServer is a fake IF-4 endpoint with its own token, for enrollments
// whose response a test shapes with SetEnrollResponse.
type enrollServer struct {
	fake  *agenttest.Enroll
	url   string
	roots *x509.CertPool
}

const testToken = "oset_TESTONLY_token_1111111111111111111111"

func newEnrollServer(t *testing.T, pki *agenttest.PKI) *enrollServer {
	t.Helper()
	fake := agenttest.NewEnroll(t, pki, newID(t), testToken, []string{"tunnel.test.invalid:443"})
	srv := httptest.NewUnstartedServer(fake)
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	return &enrollServer{fake: fake, url: srv.URL, roots: roots}
}

func (s *enrollServer) enroll(t *testing.T, pins ...string) (*agent.State, error) {
	t.Helper()
	st, err := agent.OpenState(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e := &agent.Enroller{BaseURL: s.url, RootCAs: s.roots, Version: "1.0.0", Hostname: "test-ray", CAFingerprints: pins}
	return st, e.Enroll(t.Context(), testToken, st, time.Now())
}

func bundle(pkis ...*agenttest.PKI) []byte {
	var out []byte
	for _, p := range pkis {
		out = append(out, p.CAPEM()...)
	}
	return out
}

// TestEnrollmentPinning_NFR_SEC_03_FR_CRT_05 covers ADR-0094 decision 1 (NFR-SEC-03,
// FR-CON-02): with ZERORAY_ENROLLMENT_CA_FINGERPRINTS the ray keeps only the
// pinned roots of the relayed CA bundle, refuses a response without one for
// good, accepts a certificate from a root switched to after the token was
// created only through a signed root rotation from a pinned root, and
// without a pin keeps the whole bundle as before.
func TestEnrollmentPinning_NFR_SEC_03_FR_CRT_05(t *testing.T) {
	cur := agenttest.NewPKI(t)
	rogue := agenttest.NewPKI(t)

	t.Run("pinned root kept, others dropped", func(t *testing.T) {
		s := newEnrollServer(t, cur)
		s.fake.SetEnrollResponse(nil, bundle(cur, rogue), nil)
		st, err := s.enroll(t, cur.Fingerprint())
		if err != nil {
			t.Fatal(err)
		}
		if got := st.Anchors().Fingerprints(); !slices.Equal(got, []string{cur.Fingerprint()}) {
			t.Fatalf("anchors %v, want only the pinned root", got)
		}
		// Persisted before use, and kept over a restart.
		st2, _ := agent.OpenState(st.Dir)
		if err := st2.Load(); err != nil {
			t.Fatal(err)
		}
		if got := st2.Anchors().Fingerprints(); !slices.Equal(got, []string{cur.Fingerprint()}) {
			t.Fatalf("reloaded anchors %v", got)
		}
	})

	t.Run("rogue bundle refused for good", func(t *testing.T) {
		// A compromised data plane answers with its own CA and a
		// certificate from it.
		s := newEnrollServer(t, cur)
		s.fake.SetEnrollResponse(rogue, nil, nil)
		st, err := s.enroll(t, cur.Fingerprint())
		if !errors.Is(err, agent.ErrUntrustedCertificate) {
			t.Fatalf("enrollment with a rogue bundle: %v, want ErrUntrustedCertificate", err)
		}
		if st.Identity() != nil || st.Anchors() != nil {
			t.Fatal("a refused enrollment left state behind")
		}
		if _, err := os.Stat(filepath.Join(st.Dir, "anchors.json")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("anchors.json written for a refused enrollment")
		}
	})

	t.Run("pinned root in the bundle but certificate from another", func(t *testing.T) {
		s := newEnrollServer(t, cur)
		s.fake.SetEnrollResponse(rogue, bundle(cur, rogue), nil)
		if _, err := s.enroll(t, cur.Fingerprint()); !errors.Is(err, agent.ErrUntrustedCertificate) {
			t.Fatalf("certificate from an unpinned root: %v, want ErrUntrustedCertificate", err)
		}
	})

	t.Run("emergency switch through a signed root rotation", func(t *testing.T) {
		next := agenttest.NewPKI(t)
		s := newEnrollServer(t, cur)
		// After the switch the bundle holds the new root and the previous
		// one, which stays live until it retires.
		s.fake.SetEnrollResponse(next, bundle(next, cur), []*commonv1.SignedMessage{
			cur.RootRotation(t, next, switched, time.Now(), cur),
		})
		st, err := s.enroll(t, cur.Fingerprint())
		if err != nil {
			t.Fatal(err)
		}
		if got := st.Anchors().Fingerprints(); !slices.Equal(got, []string{cur.Fingerprint(), next.Fingerprint()}) {
			t.Fatalf("anchors %v, want the pinned root and the switched-to root", got)
		}
	})

	t.Run("emergency switch without root rotations refused", func(t *testing.T) {
		// An older data plane drops root_rotations (ADR-0094 compatibility
		// table): the certificate chains to a root the ray did not pin.
		next := agenttest.NewPKI(t)
		s := newEnrollServer(t, cur)
		s.fake.SetEnrollResponse(next, bundle(next, cur), nil)
		if _, err := s.enroll(t, cur.Fingerprint()); !errors.Is(err, agent.ErrUntrustedCertificate) {
			t.Fatalf("enrollment after a switch without rotations: %v, want ErrUntrustedCertificate", err)
		}
	})

	t.Run("root rotation not signed under a pinned root refused", func(t *testing.T) {
		next := agenttest.NewPKI(t)
		s := newEnrollServer(t, cur)
		// The rotation names the pinned root as previous but is signed by
		// the rogue CA's signer.
		s.fake.SetEnrollResponse(next, bundle(next), []*commonv1.SignedMessage{
			cur.RootRotation(t, next, switched, time.Now(), rogue),
		})
		if _, err := s.enroll(t, cur.Fingerprint()); !errors.Is(err, agent.ErrUntrustedCertificate) {
			t.Fatalf("enrollment with a forged rotation: %v, want ErrUntrustedCertificate", err)
		}
	})

	t.Run("without a pin the bundle is trusted on first use", func(t *testing.T) {
		s := newEnrollServer(t, cur)
		s.fake.SetEnrollResponse(nil, bundle(cur, rogue), nil)
		st, err := s.enroll(t)
		if err != nil {
			t.Fatal(err)
		}
		if got := st.Anchors().Fingerprints(); !slices.Equal(got, []string{cur.Fingerprint(), rogue.Fingerprint()}) {
			t.Fatalf("anchors %v, want the whole bundle", got)
		}
	})
}

// TestTrustUpdateCatchUp_NFR_SEC_03_FR_CRT_05 covers ADR-0094 decisions 3.3 and 3.7
// (NFR-SEC-03, FR-CON-02): a TrustUpdate with a SWITCHED rotation signed
// under the held root adds the new root and persists it before use; the ray
// then accepts a configuration signed under the new root and a renewal
// issued from it, with no new enrollment. A renewal from a root that no
// rotation added is still refused.
func TestTrustUpdateCatchUp_NFR_SEC_03_FR_CRT_05(t *testing.T) {
	h := enrolledHarness(t)
	next := agenttest.NewPKI(t)
	dp := fakes.StartTunnelDataPlane(t)
	h.start(t, dp.Dial)
	tun := dp.WaitTunnel(wait)

	// Before the rotation a configuration signed under the new root is
	// refused.
	sendConfig(t, tun, next.Sign(t, next.Config(1, h.group, h.appEntry())))
	time.Sleep(100 * time.Millisecond)
	if h.store.Revision() != 0 {
		t.Fatal("configuration signed under an unknown root accepted")
	}

	if err := tun.Send(&tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_TrustUpdate{TrustUpdate: &tunnelv1.TrustUpdate{
		RootRotations: []*commonv1.SignedMessage{h.pki.RootRotation(t, next, switched, time.Now(), h.pki)},
	}}}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "new root added", func() bool { return slices.Contains(h.state.Anchors().Fingerprints(), next.Fingerprint()) })
	st2, _ := agent.OpenState(h.state.Dir)
	if err := st2.Load(); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(st2.Anchors().Fingerprints(), next.Fingerprint()) {
		t.Fatal("the new root is not persisted")
	}
	pemCopy, _ := os.ReadFile(filepath.Join(h.state.Dir, "ca.pem"))
	if !bytes.Contains(pemCopy, next.CAPEM()) {
		t.Fatal("ca.pem does not mirror the anchors")
	}

	sendConfig(t, tun, next.Sign(t, next.Config(2, h.group, h.appEntry())))
	eventually(t, "configuration signed under the new root", func() bool { return h.store.Revision() == 2 })

	h.enroll.SetRogueIssuer(agenttest.NewPKI(t))
	if err := h.enroller().Renew(t.Context(), h.state, time.Now()); !errors.Is(err, agent.ErrUntrustedCertificate) {
		t.Fatalf("renewal from an unknown root: %v, want ErrUntrustedCertificate", err)
	}
	h.enroll.SetRogueIssuer(next) // the control plane now issues from the new root
	defer h.enroll.SetRogueIssuer(nil)
	if err := h.enroller().Renew(t.Context(), h.state, time.Now()); err != nil {
		t.Fatalf("renewal from the switched-to root: %v", err)
	}
}

// syncLog is a goroutine-safe log buffer.
type syncLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *syncLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

// lines returns the log lines that contain all of the substrings.
func (l *syncLog) lines(subs ...string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for _, line := range strings.Split(l.buf.String(), "\n") {
		ok := line != ""
		for _, s := range subs {
			ok = ok && strings.Contains(line, s)
		}
		if ok {
			out = append(out, line)
		}
	}
	return out
}

// TestTrustUpdateBoundsAndLogging_NFR_SEC_03 covers how the ray handles a
// TrustUpdate it cannot use (ADR-0094 decision 3, NFR-SEC-03): a rotation
// endorsed by a root the ray does not hold is skipped at Debug level, one
// with a bad signature is skipped with a warning, and entries beyond
// MaxTrustUpdateRotations are ignored with a warning, even a valid one.
func TestTrustUpdateBoundsAndLogging_NFR_SEC_03(t *testing.T) {
	h := enrolledHarness(t)
	store, err := agent.NewConfigStore(h.state.Identity().RayGroupID, h.state.CAPool, h.state.ConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	var logs syncLog
	a := agent.New(agent.Options{State: h.state, Config: store,
		Logger: slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))})
	tun := &tunnelclient.Tunnel{ID: "tunnel-test"}
	next, stranger := agenttest.NewPKI(t), agenttest.NewPKI(t)
	unknown := stranger.RootRotation(t, next, switched, time.Now(), stranger)
	forged := h.pki.RootRotation(t, next, switched, time.Now(), stranger)

	a.HandleTrustUpdate(tun, &tunnelv1.TrustUpdate{RootRotations: []*commonv1.SignedMessage{unknown}})
	if got := logs.lines("root rotation skipped", "level=DEBUG"); len(got) != 1 {
		t.Fatalf("rotation from an unknown root logged at Debug %d times, want 1; log:\n%s", len(got), logs.buf.String())
	}
	if got := logs.lines("level=WARN"); len(got) != 0 {
		t.Fatalf("rotation from an unknown root logged a warning: %v", got)
	}

	a.HandleTrustUpdate(tun, &tunnelv1.TrustUpdate{RootRotations: []*commonv1.SignedMessage{forged}})
	if got := logs.lines("root rotation skipped", "level=WARN"); len(got) != 1 {
		t.Fatalf("rotation with a bad signature logged as a warning %d times, want 1", len(got))
	}

	// MaxTrustUpdateRotations unusable entries, then a valid one: ignored.
	long := make([]*commonv1.SignedMessage, 0, agent.MaxTrustUpdateRotations+1)
	for range agent.MaxTrustUpdateRotations {
		long = append(long, unknown)
	}
	long = append(long, h.pki.RootRotation(t, next, switched, time.Now(), h.pki))
	a.HandleTrustUpdate(tun, &tunnelv1.TrustUpdate{RootRotations: long})
	if slices.Contains(h.state.Anchors().Fingerprints(), next.Fingerprint()) {
		t.Fatal("a rotation beyond the bound was applied")
	}
	if got := logs.lines("more root rotations than the ray applies", "level=WARN"); len(got) != 1 {
		t.Fatalf("oversized TrustUpdate logged %d times, want 1", len(got))
	}
	// Within the bound the same rotation applies.
	a.HandleTrustUpdate(tun, &tunnelv1.TrustUpdate{RootRotations: long[agent.MaxTrustUpdateRotations-1:]})
	if !slices.Contains(h.state.Anchors().Fingerprints(), next.Fingerprint()) {
		t.Fatal("a valid rotation within the bound was not applied")
	}
}

// TestLegacyStateAnchors_NFR_OPS_01 covers the upgrade of a ray enrolled
// before ADR-0094: its state has only ca.pem, whose certificates become the
// trust anchors on load.
func TestLegacyStateAnchors_NFR_OPS_01(t *testing.T) {
	h := enrolledHarness(t)
	if err := os.Remove(filepath.Join(h.state.Dir, "anchors.json")); err != nil {
		t.Fatal(err)
	}
	st, _ := agent.OpenState(h.state.Dir)
	if err := st.Load(); err != nil {
		t.Fatal(err)
	}
	if got := st.Anchors().Fingerprints(); !slices.Equal(got, []string{h.pki.Fingerprint()}) {
		t.Fatalf("anchors from ca.pem %v", got)
	}
	if err := h.enroller().Renew(t.Context(), st, time.Now()); err != nil {
		t.Fatalf("renewal of a legacy state: %v", err)
	}
}

// refusingDataPlane answers every tunnel's Hello with the given Close, as a
// data plane that refuses a revoked ray during the handshake does.
type refusingDataPlane struct {
	cl    *tunnelv1.Close
	dials atomic.Int64
	mu    sync.Mutex
	at    []time.Time
}

func (d *refusingDataPlane) dial(context.Context) (net.Conn, error) {
	d.dials.Add(1)
	d.mu.Lock()
	d.at = append(d.at, time.Now())
	d.mu.Unlock()
	client, server := net.Pipe()
	go func() {
		defer func() { _ = server.Close() }()
		cfg := yamux.DefaultConfig()
		cfg.LogOutput = io.Discard
		sess, err := yamux.Server(server, cfg)
		if err != nil {
			return
		}
		defer func() { _ = sess.Close() }()
		control, err := sess.Accept()
		if err != nil {
			return
		}
		if err := tunnelframe.Read(control, &tunnelv1.ControlMessage{}, tunnelframe.MaxControlFrame); err != nil {
			return
		}
		_ = tunnelframe.Write(control, &tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_Close{Close: d.cl}}, tunnelframe.MaxControlFrame)
		_ = control.Close()
		_ = control.SetReadDeadline(time.Now().Add(time.Second))
		_, _ = io.Copy(io.Discard, control)
	}()
	return client, nil
}

// TestHandshakeRevokedClose_FR_CON_05 covers ADR-0094 decisions 2.3 and 2.5
// for a refusal during the handshake: a CLOSE_CODE_REVOKED with a verified
// ray revocation stops the ray for good; without one, the ray keeps its
// identity and retries with growing backoff (NFR-SEC-03).
func TestHandshakeRevokedClose_FR_CON_05(t *testing.T) {
	t.Run("signed", func(t *testing.T) {
		h := enrolledHarness(t)
		d := &refusingDataPlane{cl: &tunnelv1.Close{Code: tunnelv1.CloseCode_CLOSE_CODE_REVOKED, Message: "ray revoked",
			RayRevocation: h.pki.RayRevocation(t, h.state.Identity().RayID, time.Now())}}
		h.start(t, d.dial)
		select {
		case err := <-h.runErr:
			h.runErr <- err
			if !errors.Is(err, tunnelclient.ErrRayRevoked) {
				t.Fatalf("Run returned %v, want ErrRayRevoked", err)
			}
		case <-time.After(wait):
			t.Fatal("ray still running after a signed REVOKED refusal")
		}
		if !h.state.IsRevoked() {
			t.Fatal("revoked marker not written")
		}
	})
	t.Run("unsigned", func(t *testing.T) {
		h := enrolledHarness(t)
		other := agenttest.NewPKI(t)
		d := &refusingDataPlane{cl: &tunnelv1.Close{Code: tunnelv1.CloseCode_CLOSE_CODE_REVOKED, Message: "ray revoked",
			RayRevocation: other.RayRevocation(t, h.state.Identity().RayID, time.Now())}}
		h.start(t, d.dial)
		eventually(t, "retries", func() bool { return d.dials.Load() >= 4 })
		select {
		case err := <-h.runErr:
			h.runErr <- err
			t.Fatalf("Run returned %v after an unverified revocation", err)
		default:
		}
		if h.state.IsRevoked() || h.agent.Revoked() {
			t.Fatal("an unverified revocation stopped the ray")
		}
		d.mu.Lock()
		at := slices.Clone(d.at)
		d.mu.Unlock()
		// Backoff from 50 ms, doubling with jitter in [d/2, d): the gap
		// before the fourth dial is at least 100 ms.
		if gap := at[3].Sub(at[2]); gap < 90*time.Millisecond {
			t.Errorf("gap before the fourth dial %s, want growing backoff", gap)
		}
	})
}
