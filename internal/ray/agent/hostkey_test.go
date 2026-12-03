package agent_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"golang.org/x/crypto/ssh"

	"github.com/zerorayhq/zeroray/api"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	"github.com/zerorayhq/zeroray/internal/contracts/hostkey"
	"github.com/zerorayhq/zeroray/internal/ray/agent"
	"github.com/zerorayhq/zeroray/internal/ray/agent/agenttest"
)

// sshTarget is an SSH server that completes the key exchange with its host
// keys and accepts no authentication.
type sshTarget struct {
	host string
	port uint32
	keys map[string]string // key type -> `<type> <base64>`
}

func startSSHTarget(t *testing.T, signers ...ssh.Signer) *sshTarget {
	t.Helper()
	cfg := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
		return nil, errors.New("no login")
	}}
	st := &sshTarget{keys: map[string]string{}}
	for _, s := range signers {
		cfg.AddHostKey(s)
		pub := s.PublicKey()
		st.keys[pub.Type()] = pub.Type() + " " + base64.StdEncoding.EncodeToString(pub.Marshal())
	}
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
			go func() {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(wait))
				_, _, _, _ = ssh.NewServerConn(c, cfg)
			}()
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	st.host = addr.IP.String()
	st.port = uint32(addr.Port) //nolint:gosec // a TCP port fits
	return st
}

func ed25519Signer(t *testing.T) ssh.Signer {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func ecdsaSigner(t *testing.T) ssh.Signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func rsaSigner(t *testing.T) ssh.Signer {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// hostKeySession is a fake WS6 SSH session with a pinned key.
type hostKeySession struct {
	echoSession
	pinned  string
	failUse atomic.Bool // UseHostKey refuses every key
	mu      sync.Mutex
	used    string
}

func (s *hostKeySession) PinnedHostKey() string { return s.pinned }

// UseHostKey follows the WS6 contract: an empty key, an invalid key or one
// other than the pin is refused.
func (s *hostKeySession) UseHostKey(k string) error {
	if s.failUse.Load() {
		return errors.New("refused by the gateway")
	}
	key, err := hostkey.Parse(k)
	if err != nil {
		return err
	}
	if s.pinned != "" {
		if p, err := hostkey.Parse(s.pinned); err != nil || !p.Equal(key) {
			return errors.New("key differs from the pin")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.used = k
	return nil
}

func (s *hostKeySession) usedKey() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.used
}

type sshHarness struct {
	*remoteHarness
	sshApp string
	sess   *hostKeySession
}

// startSSH runs the agent with one SSH application whose target is target
// and a gateway that hands out sess (nil: a session without HostKeySession).
func startSSH(t *testing.T, host string, port uint32, pinned string, withHostKey bool) *sshHarness {
	t.Helper()
	h := &sshHarness{remoteHarness: &remoteHarness{harness: enrolledHarness(t), f: newFakeRemote()}}
	h.sshApp = newID(t)
	h.sess = &hostKeySession{echoSession: echoSession{h.f}, pinned: pinned}
	h.remote = func(params *commonv1.SignedMessage, claims *agent.GrantClaims, app *tunnelv1.RayApplication) (agent.RemoteSession, tunnelv1.StreamRejectCode, string) {
		if !withHostKey {
			return echoSession{h.f}, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSPECIFIED, ""
		}
		return h.sess, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSPECIFIED, ""
	}
	dp := fakes.StartTunnelDataPlane(t)
	h.start(t, dp.Dial)
	h.tun = dp.WaitTunnel(wait)
	entry := &tunnelv1.RayApplication{
		ApplicationId: h.sshApp, Protocol: commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_SSH,
		TargetHost: host, TargetPort: port,
	}
	sendConfig(t, h.tun, h.pki.Sign(t, h.pki.Config(1, h.group, entry)))
	h.initialRevoke(t, h.tun)
	eventually(t, "configuration", func() bool { return h.store.Revision() == 1 })
	return h
}

func (h *sshHarness) grant(t *testing.T) (string, string) {
	t.Helper()
	jti := newID(t)
	return jti, h.pki.Grant(t, agenttest.GrantSpec{JTI: jti, App: h.sshApp, CG: h.group})
}

func reports(h *sshHarness) []*tunnelv1.SshHostKeyReport {
	var out []*tunnelv1.SshHostKeyReport
	for _, m := range h.tun.Received() {
		if r := m.GetSshHostKeyReport(); r != nil {
			out = append(out, r)
		}
	}
	return out
}

// TestSSHHostKeyFirstUse_FR_ACC_03 checks ADR-0050 decisions 1 and 3: with
// no pinned key the ray learns the target's key with its own key
// exchange, in guacd's host key order (ECDSA before Ed25519), hands it to
// the gateway before the stream is accepted, and
// sends one SshHostKeyReport signed by its client certificate that
// hostkey.Verify accepts, bound to the configuration revision the target
// came from (ADR-0050 decision 12).
func TestSSHHostKeyFirstUse_FR_ACC_03(t *testing.T) {
	target := startSSHTarget(t, ed25519Signer(t), ecdsaSigner(t), rsaSigner(t))
	h := startSSH(t, target.host, target.port, "", true)
	jti, g := h.grant(t)
	before := time.Now().Add(-time.Second)
	res, conn := open(t, h.tun, h.remoteOpen(h.sshApp, g))
	if conn == nil {
		t.Fatalf("first-use ssh stream rejected: %v", res)
	}
	defer func() { _ = conn.Close() }()
	want := target.keys[ssh.KeyAlgoECDSA256]
	if got := h.sess.usedKey(); got != want {
		t.Fatalf("gateway host key %q, want the target's ECDSA key %q", got, want)
	}
	m := h.tun.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return m.GetSshHostKeyReport() != nil })
	r := m.GetSshHostKeyReport()
	if r.GetApplicationId() != h.sshApp || r.GetGrantJti() != jti || r.GetHostKey() != want || r.GetConfigRevision() != 1 {
		t.Fatalf("report %v", r)
	}
	if at := r.GetObservedAt().AsTime(); at.Before(before) || at.After(time.Now().Add(time.Second)) {
		t.Fatalf("observed_at %s not around now", at)
	}
	cert := h.state.Certificate().Leaf
	if err := hostkey.Verify(hostkey.Report{
		ApplicationID: r.GetApplicationId(), GrantJTI: r.GetGrantJti(), HostKey: r.GetHostKey(),
		CertificateSerial: r.GetCertificateSerial(), ObservedAt: r.GetObservedAt().AsTime(), ConfigRevision: r.GetConfigRevision(),
	}, r.GetSignature(), cert); err != nil {
		t.Fatalf("report signature: %v", err)
	}
	echoOK(t, conn)
	time.Sleep(100 * time.Millisecond)
	if n := len(reports(h)); n != 1 {
		t.Fatalf("%d reports, want exactly one per stream", n)
	}
}

// TestSSHHostKeyPinnedMatches_FR_ACC_03 checks that a stream whose target
// presents the pinned key is accepted with that key and sends no report.
func TestSSHHostKeyPinnedMatches_FR_ACC_03(t *testing.T) {
	target := startSSHTarget(t, ed25519Signer(t), rsaSigner(t))
	pinned := target.keys[ssh.KeyAlgoED25519]
	h := startSSH(t, target.host, target.port, pinned, true)
	_, g := h.grant(t)
	res, conn := open(t, h.tun, h.remoteOpen(h.sshApp, g))
	if conn == nil {
		t.Fatalf("ssh stream with the pinned key rejected: %v", res)
	}
	defer func() { _ = conn.Close() }()
	if got := h.sess.usedKey(); got != pinned {
		t.Fatalf("gateway host key %q, want the pinned %q", got, pinned)
	}
	echoOK(t, conn)
	time.Sleep(100 * time.Millisecond)
	if n := len(reports(h)); n != 0 {
		t.Fatalf("%d reports for a pinned application, want none", n)
	}
}

// TestSSHHostKeyPinnedTypeNotPreferred_FR_ACC_03 checks ADR-0050 decision
// 11 (issue #71): on a target that offers ECDSA, Ed25519 and RSA keys, like
// a default OpenSSH host, a correct pin of a type that guacd's libssh2
// would not prefer (Ed25519 or RSA, ECDSA preferred) is accepted. The ray
// compares the target's key of the pinned type and hands that key to the
// gateway, whose guacd then negotiates that type. Nothing is audited or
// reported.
func TestSSHHostKeyPinnedTypeNotPreferred_FR_ACC_03(t *testing.T) {
	target := startSSHTarget(t, ecdsaSigner(t), ed25519Signer(t), rsaSigner(t))
	for _, keyType := range []string{ssh.KeyAlgoED25519, ssh.KeyAlgoRSA, ssh.KeyAlgoECDSA256} {
		t.Run(keyType, func(t *testing.T) {
			pinned := target.keys[keyType]
			h := startSSH(t, target.host, target.port, pinned, true)
			_, g := h.grant(t)
			res, conn := open(t, h.tun, h.remoteOpen(h.sshApp, g))
			if conn == nil {
				t.Fatalf("stream with a correct %s pin rejected: %v", keyType, res)
			}
			defer func() { _ = conn.Close() }()
			if got := h.sess.usedKey(); got != pinned {
				t.Fatalf("gateway host key %q, want the pinned %q", got, pinned)
			}
			echoOK(t, conn)
			time.Sleep(100 * time.Millisecond)
			for _, m := range h.tun.Received() {
				for _, a := range m.GetEvents().GetAudit() {
					if strings.Contains(string(a.GetEventJson()), "host_key_mismatch") {
						t.Fatalf("mismatch audited for a correct pin: %s", a.GetEventJson())
					}
				}
			}
			if n := len(reports(h)); n != 0 {
				t.Fatalf("%d reports for a pinned application, want none", n)
			}
		})
	}
}

// TestSSHHostKeyPinnedTypeMismatch_NFR_SEC_03 checks that, on a target
// that offers ECDSA and Ed25519 keys, an Ed25519 pin that differs from the
// target's Ed25519 key is refused and audited with the fingerprint of the
// target's Ed25519 key, not of the ECDSA key that libssh2 would prefer.
func TestSSHHostKeyPinnedTypeMismatch_NFR_SEC_03(t *testing.T) {
	target := startSSHTarget(t, ecdsaSigner(t), ed25519Signer(t))
	pinned := startSSHTarget(t, ed25519Signer(t)).keys[ssh.KeyAlgoED25519]
	h := startSSH(t, target.host, target.port, pinned, true)
	_, g := h.grant(t)
	expectReject(t, h.tun, h.remoteOpen(h.sshApp, g), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_HOST_KEY_MISMATCH)
	if h.f.running.Load() != 0 || h.sess.usedKey() != "" {
		t.Fatal("gateway session ran or got a host key after a mismatch")
	}
	presented, _ := hostkey.Parse(target.keys[ssh.KeyAlgoED25519])
	var d map[string]any
	h.tun.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool {
		for _, a := range m.GetEvents().GetAudit() {
			var e map[string]any
			if json.Unmarshal(a.GetEventJson(), &e) == nil && e["action"] == "host_key_mismatch" {
				d, _ = e["details"].(map[string]any)
				return true
			}
		}
		return false
	})
	if d["algorithm"] != ssh.KeyAlgoED25519 || d["fingerprint_sha256"] != presented.Fingerprint() {
		t.Fatalf("details %v, want the target's Ed25519 key %s", d, presented.Fingerprint())
	}
}

// TestSSHHostKeyMismatch_NFR_SEC_03 checks ADR-0050 decision 2: a target
// whose key differs from the pinned one is refused with HOST_KEY_MISMATCH
// before the gateway runs, and system.host_key_mismatch is audited with
// detected_by ray_refusal and both fingerprints. A target that offers
// no key of the pinned type at all mismatches too.
func TestSSHHostKeyMismatch_NFR_SEC_03(t *testing.T) {
	other := startSSHTarget(t, ed25519Signer(t))
	for name, target := range map[string]*sshTarget{
		"same type":  startSSHTarget(t, ed25519Signer(t)),
		"other type": startSSHTarget(t, rsaSigner(t)),
	} {
		t.Run(name, func(t *testing.T) {
			pinned := other.keys[ssh.KeyAlgoED25519]
			h := startSSH(t, target.host, target.port, pinned, true)
			_, g := h.grant(t)
			expectReject(t, h.tun, h.remoteOpen(h.sshApp, g), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_HOST_KEY_MISMATCH)
			if h.f.running.Load() != 0 || h.sess.usedKey() != "" {
				t.Fatal("gateway session ran or got a host key after a mismatch")
			}
			var ev map[string]any
			var raw []byte
			h.tun.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool {
				for _, a := range m.GetEvents().GetAudit() {
					var e map[string]any
					if json.Unmarshal(a.GetEventJson(), &e) == nil && e["action"] == "host_key_mismatch" {
						ev, raw = e, a.GetEventJson()
						return true
					}
				}
				return false
			})
			validateAuditEvent(t, raw)
			pk, _ := hostkey.Parse(pinned)
			var presented hostkey.Key
			for _, k := range target.keys {
				presented, _ = hostkey.Parse(k)
			}
			d, _ := ev["details"].(map[string]any)
			actor, _ := ev["actor"].(map[string]any)
			tgt, _ := ev["target"].(map[string]any)
			switch {
			case ev["class"] != "system" || ev["outcome"] != "failure" || ev["component"] != "ray":
				t.Fatalf("event %v", ev)
			case actor["type"] != "ray" || actor["id"] != h.state.Identity().RayID:
				t.Fatalf("actor %v", actor)
			case tgt["type"] != "application" || tgt["id"] != h.sshApp:
				t.Fatalf("target %v", tgt)
			case d["detected_by"] != "ray_refusal" || d["pinned_fingerprint_sha256"] != pk.Fingerprint() ||
				d["fingerprint_sha256"] != presented.Fingerprint() || d["algorithm"] != presented.Type:
				t.Fatalf("details %v", d)
			}
			if n := len(reports(h)); n != 0 {
				t.Fatalf("%d reports after a mismatch, want none", n)
			}
		})
	}
}

// TestSSHHostKeyFailsClosed_NFR_SEC_03 checks that an SSH stream is
// refused when the gateway session cannot take a host key, when the pinned
// key is not a valid key, when the gateway refuses the learned key, when
// the target's key is not acceptable (RSA below 2048 bits, ADR-0050
// decision 8) and when the key exchange fails.
func TestSSHHostKeyFailsClosed_NFR_SEC_03(t *testing.T) {
	target := startSSHTarget(t, ed25519Signer(t))
	t.Run("session without host key support", func(t *testing.T) {
		h := startSSH(t, target.host, target.port, "", false)
		_, g := h.grant(t)
		expectReject(t, h.tun, h.remoteOpen(h.sshApp, g), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_PARAMETERS_INVALID)
	})
	t.Run("invalid pinned key", func(t *testing.T) {
		h := startSSH(t, target.host, target.port, "ssh-ed25519 AAAA", true)
		_, g := h.grant(t)
		expectReject(t, h.tun, h.remoteOpen(h.sshApp, g), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_PARAMETERS_INVALID)
	})
	t.Run("gateway refuses the learned key", func(t *testing.T) {
		h := startSSH(t, target.host, target.port, "", true)
		h.sess.failUse.Store(true)
		_, g := h.grant(t)
		expectReject(t, h.tun, h.remoteOpen(h.sshApp, g), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_HOST_KEY_MISMATCH)
		time.Sleep(100 * time.Millisecond)
		if h.f.running.Load() != 0 || len(reports(h)) != 0 {
			t.Fatal("session ran or a report was sent after the gateway refused the key")
		}
	})
	t.Run("weak RSA host key", func(t *testing.T) {
		k, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // the weak key under test
		if err != nil {
			t.Fatal(err)
		}
		weakSigner, err := ssh.NewSignerFromKey(k)
		if err != nil {
			t.Fatal(err)
		}
		weak := startSSHTarget(t, weakSigner)
		h := startSSH(t, weak.host, weak.port, "", true)
		_, g := h.grant(t)
		expectReject(t, h.tun, h.remoteOpen(h.sshApp, g), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_HOST_KEY_MISMATCH)
		time.Sleep(100 * time.Millisecond)
		if h.sess.usedKey() != "" || len(reports(h)) != 0 {
			t.Fatal("weak key handed to the gateway or reported")
		}
	})
	t.Run("second key exchange fails", func(t *testing.T) {
		// The target answers the first key exchange (Ed25519, while RSA is
		// pinned) and then drops connections: a transient failure of the
		// type-restricted exchange is not evidence of another key, so the
		// stream is TARGET_UNREACHABLE and nothing is audited.
		ed, rs := ed25519Signer(t), rsaSigner(t)
		cfg := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
			return nil, errors.New("no login")
		}}
		cfg.AddHostKey(ed)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		var served atomic.Int32
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				if served.Add(1) > 1 {
					_ = c.Close()
					continue
				}
				go func() {
					defer func() { _ = c.Close() }()
					_, _, _, _ = ssh.NewServerConn(c, cfg)
				}()
			}
		}()
		pinned := rs.PublicKey().Type() + " " + base64.StdEncoding.EncodeToString(rs.PublicKey().Marshal())
		addr := ln.Addr().(*net.TCPAddr)
		h := startSSH(t, addr.IP.String(), uint32(addr.Port), pinned, true) //nolint:gosec // a TCP port fits
		_, g := h.grant(t)
		expectReject(t, h.tun, h.remoteOpen(h.sshApp, g), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_TARGET_UNREACHABLE)
		time.Sleep(100 * time.Millisecond)
		for _, m := range h.tun.Received() {
			for _, a := range m.GetEvents().GetAudit() {
				if strings.Contains(string(a.GetEventJson()), "host_key_mismatch") {
					t.Fatalf("transient failure audited as a mismatch: %s", a.GetEventJson())
				}
			}
		}
	})
	t.Run("key exchange fails", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				_ = c.Close() // not an SSH server
			}
		}()
		defer func() { _ = ln.Close() }()
		_, portStr, _ := net.SplitHostPort(ln.Addr().String())
		port, _ := strconv.ParseUint(portStr, 10, 16)
		h := startSSH(t, "127.0.0.1", uint32(port), "", true)
		_, g := h.grant(t)
		expectReject(t, h.tun, h.remoteOpen(h.sshApp, g), tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_TARGET_UNREACHABLE)
	})
}

// validateAuditEvent checks an event against api/schema/audit-event.json.
func validateAuditEvent(t *testing.T, raw []byte) {
	t.Helper()
	data, err := api.Schemas.ReadFile("schema/audit-event.json")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	c.AssertFormat()
	const id = "https://zeroray.dev/schema/audit-event.json"
	if err := c.AddResource(id, doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile(id)
	if err != nil {
		t.Fatal(err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(inst); err != nil {
		t.Fatalf("audit event %s violates audit-event.json: %v", raw, err)
	}
}

// TestSSHHostKeyReportConfigRevision_FR_ACC_03 covers ADR-0050 decision 12
// (#123): the report carries the revision of the configuration whose
// application entry the stream dialed, inside the v2 signature, so the
// same report without the revision does not verify; ConfigStore returns the
// entry with that revision.
func TestSSHHostKeyReportConfigRevision_FR_ACC_03(t *testing.T) {
	target := startSSHTarget(t, ed25519Signer(t))
	h := startSSH(t, target.host, target.port, "", true)
	entry := &tunnelv1.RayApplication{
		ApplicationId: h.sshApp, Protocol: commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_SSH,
		TargetHost: target.host, TargetPort: target.port,
	}
	sendConfig(t, h.tun, h.pki.Sign(t, h.pki.Config(4, h.group, entry)))
	eventually(t, "configuration 4", func() bool { return h.store.Revision() == 4 })
	if app, rev, ok := h.store.ApplicationWithRevision(h.sshApp); !ok || rev != 4 || app.GetTargetHost() != target.host {
		t.Fatalf("ApplicationWithRevision: %v %d %v", app, rev, ok)
	}
	if _, rev, ok := h.store.ApplicationWithRevision(newID(t)); ok || rev != 0 {
		t.Fatalf("unknown application: %d %v", rev, ok)
	}

	_, g := h.grant(t)
	res, conn := open(t, h.tun, h.remoteOpen(h.sshApp, g))
	if conn == nil {
		t.Fatalf("first-use ssh stream rejected: %v", res)
	}
	defer func() { _ = conn.Close() }()
	m := h.tun.WaitFor(wait, func(m *tunnelv1.ControlMessage) bool { return m.GetSshHostKeyReport() != nil })
	r := m.GetSshHostKeyReport()
	if r.GetConfigRevision() != 4 {
		t.Fatalf("config_revision %d, want 4", r.GetConfigRevision())
	}
	signed := hostkey.Report{
		ApplicationID: r.GetApplicationId(), GrantJTI: r.GetGrantJti(), HostKey: r.GetHostKey(),
		CertificateSerial: r.GetCertificateSerial(), ObservedAt: r.GetObservedAt().AsTime(), ConfigRevision: 4,
	}
	cert := h.state.Certificate().Leaf
	if err := hostkey.Verify(signed, r.GetSignature(), cert); err != nil {
		t.Fatalf("v2 report signature: %v", err)
	}
	signed.ConfigRevision = 0
	if err := hostkey.Verify(signed, r.GetSignature(), cert); err == nil {
		t.Fatal("the report verifies without its configuration revision")
	}
	echoOK(t, conn)
}
