package remote

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/dataplane/remote/guac"
)

const (
	tApp  = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a73"
	tJTI  = "0193a6f0-0000-7000-8000-000000000001"
	tConn = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a75"
	// TEST-ONLY values; never real credentials.
	tPassword = "TEST-ONLY-target-password"
)

type fixture struct {
	t       *testing.T
	signKey ed25519.PrivateKey
	credKey *ecdh.PrivateKey
	exp     time.Time
	guacd   *fakeGuacd
	logs    *bytes.Buffer
	gw      *Gateway
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	_, sk, _ := ed25519.GenerateKey(rand.Reader)
	ck, _ := ecdh.P256().GenerateKey(rand.Reader)
	f := &fixture{t: t, signKey: sk, credKey: ck, exp: time.Now().Add(5 * time.Minute).Truncate(time.Second), guacd: startFakeGuacd(t), logs: &bytes.Buffer{}}
	f.gw = New(Options{
		GuacdAddr: f.guacd.addr,
		RayID:     func() string { return tConn },
		CredentialKey: func(kid string) (*ecdh.PrivateKey, bool) {
			if kid == keyID(ck.PublicKey()) {
				return ck, true
			}
			return nil, false
		},
		Verify: func(m *commonv1.SignedMessage, pt string) ([]byte, error) {
			if m.GetPayloadType() != pt || !ed25519.Verify(sk.Public().(ed25519.PublicKey), m.GetPayload(), m.GetSignature()) {
				return nil, errors.New("bad signature")
			}
			return m.GetPayload(), nil
		},
		Logger: slog.New(slog.NewTextHandler(f.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	return f
}

func keyID(pub *ecdh.PublicKey) string {
	sum := sha256.Sum256(pub.Bytes())
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

func (f *fixture) params(mut func(*tunnelv1.RemoteConnectionParameters)) *commonv1.SignedMessage {
	rp := &tunnelv1.RemoteConnectionParameters{
		ApplicationId: tApp, GrantJti: tJTI, ExpiresAt: timestamppb.New(f.exp),
		Protocol: commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_SSH, Flags: &commonv1.GrantFlags{},
		CredentialsMode:   tunnelv1.RemoteCredentialsMode_REMOTE_CREDENTIALS_MODE_STORED,
		SealedCredentials: f.seal(&tunnelv1.RemoteCredentials{Username: "svc-jump", Password: tPassword}, tConn),
		ProtocolOptions:   map[string]string{"font-size": "12", "hostname": "evil.example", "recording-path": "/tmp/x"},
		SshHostKey:        tHostKey,
	}
	if mut != nil {
		mut(rp)
	}
	payload, _ := proto.Marshal(rp)
	return &commonv1.SignedMessage{PayloadType: ParametersPayloadType, Payload: payload, Signature: ed25519.Sign(f.signKey, payload)}
}

func (f *fixture) seal(creds *tunnelv1.RemoteCredentials, ray string) *tunnelv1.SealedCredentials {
	pt, _ := proto.Marshal(creds)
	ck := make([]byte, 32)
	_, _ = rand.Read(ck)
	block, _ := aes.NewCipher(ck)
	gcm, _ := cipher.NewGCM(block)
	ct := gcm.Seal(nil, make([]byte, 12), pt, []byte("zeroray/remote-credentials/v1\x00"+tJTI+"\x00"+tApp))
	pub, _ := hpke.NewDHKEMPublicKey(f.credKey.PublicKey())
	enc, s, _ := hpke.NewSender(pub, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte("zeroray/remote-credentials-key/v1"))
	sealed, _ := s.Seal([]byte(tJTI+"\x00"+tApp+"\x00"+ray), ck)
	return &tunnelv1.SealedCredentials{Ciphertext: ct, Recipients: []*tunnelv1.CredentialKeyRecipient{{
		RayId: ray, RecipientKeyId: keyID(f.credKey.PublicKey()), EncapsulatedKey: enc, SealedContentKey: sealed,
	}}}
}

func (f *fixture) binding() Binding { return Binding{JTI: tJTI, AppID: tApp, ExpiresAt: f.exp} }

var sshTarget = Target{Protocol: commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_SSH, Host: "ssh.internal.example", Port: 22}

// The ray refuses parameters that are unsigned, forged, or bound to
// another application, grant, expiry, protocol or flag set (FR-ACC-06,
// section 8.4, IF-3 PARAMETERS_INVALID).
func TestPrepareRejectsForgedParameters_FR_ACC_06(t *testing.T) {
	f := newFixture(t)
	forged := f.params(nil)
	forged.Payload = append([]byte(nil), forged.Payload...)
	forged.Payload[len(forged.Payload)-1] ^= 1
	cases := map[string]*commonv1.SignedMessage{
		"missing":       nil,
		"bad signature": forged,
		"other app":     f.params(func(p *tunnelv1.RemoteConnectionParameters) { p.ApplicationId = "0193a3e5-6c1e-7a40-9b6e-000000000000" }),
		"other grant":   f.params(func(p *tunnelv1.RemoteConnectionParameters) { p.GrantJti = "0193a6f0-0000-7000-8000-000000000002" }),
		"other expiry":  f.params(func(p *tunnelv1.RemoteConnectionParameters) { p.ExpiresAt = timestamppb.New(f.exp.Add(time.Hour)) }),
		"other proto": f.params(func(p *tunnelv1.RemoteConnectionParameters) {
			p.Protocol = commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_RDP
		}),
		"more flags": f.params(func(p *tunnelv1.RemoteConnectionParameters) { p.Flags = &commonv1.GrantFlags{Clipboard: true} }),
	}
	for name, p := range cases {
		s, code, _ := f.gw.Prepare(p, f.binding(), sshTarget)
		if s != nil || code != tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_PARAMETERS_INVALID {
			t.Errorf("%s: code %v", name, code)
		}
	}
}

// Degraded mode (NFR-HA-02, ADR-0042): a remote reconnect after the grant
// expired is accepted only within the grace the agent's VerifyGrant applied
// (Binding.Grace) on top of the 30 s clock skew, never beyond 300 s, and the
// parameters must still match the grant's jti, application and expiry.
func TestPrepareDegradedGrace_NFR_HA_02(t *testing.T) {
	f := newFixture(t)
	p := f.params(nil)
	at := func(d time.Duration) { f.gw.o.Now = func() time.Time { return f.exp.Add(d) } }
	prepare := func(b Binding) tunnelv1.StreamRejectCode {
		s, code, _ := f.gw.Prepare(p, b, sshTarget)
		if s != nil {
			return tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSPECIFIED
		}
		return code
	}
	ok := tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSPECIFIED
	invalid := tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_PARAMETERS_INVALID
	b := f.binding()

	at(29 * time.Second)
	if c := prepare(b); c != ok {
		t.Fatalf("within clock skew: %v", c)
	}
	at(31 * time.Second)
	if c := prepare(b); c != invalid {
		t.Fatalf("no grace after skew: %v", c)
	}
	b.Grace = 2 * time.Minute
	if c := prepare(b); c != ok {
		t.Fatalf("within grace: %v", c)
	}
	at(30*time.Second + 2*time.Minute)
	if c := prepare(b); c != invalid {
		t.Fatalf("grace end is exclusive: %v", c)
	}
	// Grace is clamped to 300 s whatever the caller passes.
	b.Grace = time.Hour
	at(30*time.Second + MaxDegradedGrace - time.Second)
	if c := prepare(b); c != ok {
		t.Fatalf("within max grace: %v", c)
	}
	at(30*time.Second + MaxDegradedGrace)
	if c := prepare(b); c != invalid {
		t.Fatalf("beyond max grace: %v", c)
	}
	// Grace never relaxes the binding to the grant.
	at(time.Minute)
	b.Grace = MaxDegradedGrace
	other := b
	other.JTI = "0193a6f0-0000-7000-8000-000000000002"
	if c := prepare(other); c != invalid {
		t.Fatalf("other grant under grace: %v", c)
	}
	other = b
	other.ExpiresAt = f.exp.Add(MaxDegradedGrace)
	if c := prepare(other); c != invalid {
		t.Fatalf("extended expiry under grace: %v", c)
	}
	b.Grace = -time.Minute
	if c := prepare(b); c != invalid {
		t.Fatalf("negative grace: %v", c)
	}
}

// Stored credentials sealed to another ray or key are unavailable
// (remote-channel.md section 6.1).
func TestPrepareCredentialsUnavailable_FR_ACC_06(t *testing.T) {
	f := newFixture(t)
	p := f.params(func(p *tunnelv1.RemoteConnectionParameters) {
		p.SealedCredentials = f.seal(&tunnelv1.RemoteCredentials{Password: tPassword}, "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a91")
	})
	if _, code, _ := f.gw.Prepare(p, f.binding(), sshTarget); code != tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_CREDENTIALS_UNAVAILABLE {
		t.Fatalf("code %v", code)
	}
	p = f.params(func(p *tunnelv1.RemoteConnectionParameters) { p.SealedCredentials = nil })
	if _, code, _ := f.gw.Prepare(p, f.binding(), sshTarget); code != tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_CREDENTIALS_UNAVAILABLE {
		t.Fatalf("no sealed credentials: code %v", code)
	}
}

// A revocation (grant, session termination or policy change) during the
// guacd handshake closes the guacd connection at
// once instead of waiting for the 15 s handshake timeout, so guacd cannot
// finish opening the target session (FR-CON-05).
func TestHandshakeStopsOnRevocation_FR_CON_05_FR_IDN_07_FR_POL_07(t *testing.T) {
	f := newFixture(t)
	s, code, msg := f.gw.Prepare(f.params(nil), f.binding(), sshTarget)
	if s == nil {
		t.Fatalf("prepare: %v %s", code, msg)
	}
	guacdSide, gwSide := net.Pipe()
	f.gw.o.Dial = func(context.Context, string, string) (net.Conn, error) { return gwSide, nil }
	dp, conn := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { s.Run(ctx, conn); close(done) }()
	go func() {
		_ = guac.NewWriter(dp).Write(guac.New("size", "1280", "720", "96"))
		_, _ = io.Copy(io.Discard, dp)
	}()
	// guacd receives `select` and stalls before answering `args`.
	if in, err := guac.NewReader(guacdSide, 0).Read(); err != nil || in.Opcode != "select" {
		t.Fatalf("select: %v %v", in, err)
	}
	cancel()
	closed := make(chan error, 1)
	go func() {
		_, err := guacdSide.Read(make([]byte, 1))
		closed <- err
	}()
	select {
	case err := <-closed:
		if err == nil {
			t.Fatal("guacd connection still open")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("guacd connection not closed after revocation")
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after revocation")
	}
}

// Revocation while the ray still waits for the initial size ends Run
// at once.
func TestRunStopsOnRevocationBeforeSize_FR_CON_05_FR_IDN_07_FR_POL_07(t *testing.T) {
	f := newFixture(t)
	s, code, msg := f.gw.Prepare(f.params(nil), f.binding(), sshTarget)
	if s == nil {
		t.Fatalf("prepare: %v %s", code, msg)
	}
	_, conn := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx, conn); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after revocation")
	}
}

// The guacd handshake uses only the signed parameters and the target from
// the ray configuration: instructions the stream sends before
// `ready` cannot change the protocol, target or credentials, protocol
// options outside the allow-list are ignored, and disabled transfers are
// switched off in guacd too (FR-ACC-03, FR-ACC-05, FR-ACC-06, section 8.4).
func TestHandshakeFromSignedParametersOnly_FR_ACC_06(t *testing.T) {
	f := newFixture(t)
	s, code, msg := f.gw.Prepare(f.params(nil), f.binding(), sshTarget)
	if s == nil {
		t.Fatalf("prepare: %v %s", code, msg)
	}
	dp, conn := net.Pipe()
	done := make(chan struct{})
	go func() { s.Run(context.Background(), conn); close(done) }()
	// The data plane writes the initial size; a forged client tries to
	// smuggle a handshake right behind it.
	go func() {
		_ = guac.NewWriter(dp).Write(
			guac.New("size", "1280", "720", "96"),
			guac.New("select", "vnc"),
			guac.New("connect", "VERSION_1_5_0", "evil.example", "5900", "root", "x"),
			guac.New("key", "65", "1"),
		)
	}()
	r := guac.NewReader(dp, 0)
	f.guacd.send(guac.New("name", "jump"), guac.New("error", "Authentication failed for svc-jump with password "+tPassword, "769"))
	var got []guac.Instruction
	for len(got) < 2 {
		in, err := r.Read()
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		got = append(got, in)
	}
	if got[1].Opcode != "error" || strings.Contains(got[1].String(), tPassword) || got[1].Arg(0) != "Client unauthorized" {
		t.Fatalf("error not rewritten: %s", got[1])
	}
	hs := f.guacd.handshake()
	if hs.selected != "ssh" {
		t.Fatalf("selected %q", hs.selected)
	}
	want := map[string]string{
		"hostname": "ssh.internal.example", "port": "22", "username": "svc-jump", "password": tPassword,
		"font-size": "12", "disable-copy": "true", "disable-paste": "true", "enable-sftp": "",
		"host-key": "ssh.internal.example " + tHostKey, "recording-path": "",
	}
	for k, v := range want {
		if hs.values[k] != v {
			t.Errorf("%s = %q, want %q", k, hs.values[k], v)
		}
	}
	if hs.version != guacdVersion || hs.size != "4.size,4.1280,3.720,2.96;" {
		t.Fatalf("version %q size %q", hs.version, hs.size)
	}
	// What came after the size reached guacd only after ready, where guacd
	// ignores handshake opcodes.
	f.guacd.waitAfterReady(t, "key")
	_ = dp.Close()
	<-done
	if strings.Contains(f.logs.String(), tPassword) {
		t.Fatalf("credentials logged:\n%s", f.logs.String())
	}
	if !strings.Contains(f.logs.String(), "hostname") {
		t.Fatalf("ignored options not logged by name:\n%s", f.logs.String())
	}
}

// With file transfer and clipboard allowed, guacd gets them enabled.
func TestHandshakeEnablesAllowedTransfers_FR_ACC_05(t *testing.T) {
	rp := &tunnelv1.RemoteConnectionParameters{GrantJti: tJTI}
	rdp := Target{Protocol: commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_RDP, Host: "win.internal.example", Port: 3389}
	v, _ := buildParameters(rdp, rp, &tunnelv1.RemoteCredentials{Username: "u", Domain: "CORP"}, true, true, DefaultDriveRoot)
	if v["disable-copy"] != "" || v["enable-drive"] != "true" || v["disable-upload"] != "" || v["domain"] != "CORP" || !strings.HasSuffix(v["drive-path"], tJTI) {
		t.Fatalf("rdp allowed: %v", v)
	}
	v, _ = buildParameters(rdp, rp, nil, false, false, DefaultDriveRoot)
	if v["disable-copy"] != "true" || v["enable-drive"] != "" || v["drive-path"] != "" || v["disable-download"] != "true" || v["username"] != "" {
		t.Fatalf("rdp disabled: %v", v)
	}
}

// guacd creates only the last element of drive-path, so Run creates the
// drive root on the state volume before the handshake; otherwise RDP file
// transfer fails with "Unable to create directory" (FR-ACC-05).
func TestRunCreatesDriveRoot_FR_ACC_05(t *testing.T) {
	f := newFixture(t)
	root := filepath.Join(t.TempDir(), "state", "drive")
	f.gw.o.DriveRoot = root
	rp := &tunnelv1.RemoteConnectionParameters{GrantJti: tJTI}
	rdp := Target{Protocol: commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_RDP, Host: "win.internal.example", Port: 3389}
	v, _ := buildParameters(rdp, rp, nil, false, true, root)
	if v["drive-path"] != filepath.Join(root, tJTI) {
		t.Fatalf("drive-path %q", v["drive-path"])
	}
	runUntilHandshake(t, f, v)
	st, err := os.Lstat(root)
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0o700 {
		t.Fatalf("drive root %v %v", st, err)
	}
}

// An existing drive root is tightened to owner-only access; a symbolic
// link as the root disables the drive instead of following it (FR-ACC-05,
// section 8.4).
func TestEnsureDriveRoot_FR_ACC_05(t *testing.T) {
	dir := t.TempDir()
	loose := filepath.Join(dir, "loose")
	if err := os.Mkdir(loose, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ensureDriveRoot(loose); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Lstat(loose); st.Mode().Perm() != 0o700 {
		t.Fatalf("mode %v", st.Mode())
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(loose, link); err != nil {
		t.Fatal(err)
	}
	if err := ensureDriveRoot(link); err == nil {
		t.Fatal("symbolic link accepted as drive root")
	}
	v := map[string]string{"enable-drive": "true", "drive-path": filepath.Join(link, tJTI), "drive-name": "ZeroRay", "create-drive-path": "true"}
	disableDrive(v)
	if v["enable-drive"] != "" || v["disable-upload"] != "true" || v["disable-download"] != "true" || v["drive-path"] != "" {
		t.Fatalf("drive not disabled: %v", v)
	}
}

// runUntilHandshake runs a session until it has passed the drive set-up
// and reached the guacd handshake, then cancels it.
func runUntilHandshake(t *testing.T, f *fixture, v map[string]string) {
	t.Helper()
	s := &Session{g: f.gw, protocol: "rdp", values: v, jti: tJTI, appID: tApp}
	dp, conn := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx, conn); close(done) }()
	go func() {
		_ = guac.NewWriter(dp).Write(guac.New("size", "1280", "720", "96"))
		_, _ = io.Copy(io.Discard, dp)
	}()
	root := filepath.Dir(v["drive-path"])
	deadline := time.Now().Add(5 * time.Second)
	for {
		if st, err := os.Lstat(root); err == nil && st.IsDir() && st.Mode().Perm() == 0o700 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("drive root not prepared")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
}

// An invalid initial size ends the stream without contacting guacd.
func TestRunRequiresInitialSize_FR_ACC_03(t *testing.T) {
	f := newFixture(t)
	s, _, _ := f.gw.Prepare(f.params(nil), f.binding(), sshTarget)
	dp, conn := net.Pipe()
	done := make(chan struct{})
	go func() { s.Run(context.Background(), conn); close(done) }()
	_ = guac.NewWriter(dp).Write(guac.New("size", "1", "1", "1"))
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not end")
	}
	if f.guacd.connections() != 0 {
		t.Fatal("guacd contacted")
	}
}

// A refused guacd connection is reported to the data plane as an error
// instruction.
func TestRunReportsGuacdFailure_FR_ACC_03(t *testing.T) {
	f := newFixture(t)
	f.gw.o.GuacdAddr = "127.0.0.1:1"
	s, _, _ := f.gw.Prepare(f.params(nil), f.binding(), sshTarget)
	dp, conn := net.Pipe()
	go s.Run(context.Background(), conn)
	go func() { _ = guac.NewWriter(dp).Write(guac.New("size", "1280", "720", "96")) }()
	in, err := guac.NewReader(dp, 0).Read()
	if err != nil || in.Opcode != "error" || in.Arg(1) != statusUpstreamUnavailable {
		t.Fatalf("got %v %v", in, err)
	}
}

// fakeGuacd speaks the server side of the Guacamole handshake.
type fakeGuacd struct {
	addr string
	mu   sync.Mutex
	hs   *handshakeRecord
	conn net.Conn
	n    int
	post []guac.Instruction
	rdy  chan struct{}
}

type handshakeRecord struct {
	selected string
	version  string
	size     string
	values   map[string]string
}

var fakeArgs = []string{"VERSION_1_5_0", "hostname", "port", "host-key", "username", "password", "private-key", "passphrase",
	"font-size", "disable-copy", "disable-paste", "enable-sftp", "sftp-disable-download", "sftp-disable-upload", "recording-path"}

func startFakeGuacd(t *testing.T) *fakeGuacd {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	g := &fakeGuacd{addr: l.Addr().String(), rdy: make(chan struct{})}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			g.mu.Lock()
			g.n++
			g.mu.Unlock()
			go g.serve(c)
		}
	}()
	return g
}

func (g *fakeGuacd) serve(c net.Conn) {
	r := guac.NewReader(c, 0)
	w := guac.NewWriter(c)
	sel, err := r.Read()
	if err != nil {
		return
	}
	rec := &handshakeRecord{selected: sel.Arg(0), values: map[string]string{}}
	_ = w.Write(guac.New("args", fakeArgs...))
	for {
		in, err := r.Read()
		if err != nil {
			return
		}
		if in.Opcode == "size" {
			rec.size = in.String()
		}
		if in.Opcode == "connect" {
			rec.version = in.Arg(0)
			for i, name := range fakeArgs[1:] {
				rec.values[name] = in.Arg(i + 1)
			}
			break
		}
	}
	g.mu.Lock()
	g.hs, g.conn = rec, c
	g.mu.Unlock()
	_ = w.Write(guac.New("ready", "$TEST"))
	close(g.rdy)
	for {
		in, err := r.Read()
		if err != nil {
			return
		}
		g.mu.Lock()
		g.post = append(g.post, in)
		g.mu.Unlock()
	}
}

func (g *fakeGuacd) send(ins ...guac.Instruction) {
	go func() {
		<-g.rdy
		g.mu.Lock()
		c := g.conn
		g.mu.Unlock()
		_ = guac.NewWriter(c).Write(ins...)
	}()
}

func (g *fakeGuacd) handshake() *handshakeRecord {
	<-g.rdy
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.hs
}

func (g *fakeGuacd) connections() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.n
}

func (g *fakeGuacd) waitAfterReady(t *testing.T, op string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		g.mu.Lock()
		for _, in := range g.post {
			if in.Opcode == op {
				g.mu.Unlock()
				return
			}
		}
		g.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("guacd never received %q after ready", op)
}

// Test host keys (valid ed25519 encodings, not real keys).
const (
	tHostKey      = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f"
	tOtherHostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4/"
)

// The ray's own key exchange hands the verified or learned host key
// to the session; guacd receives it as a known_hosts line for the target
// host. A key that is malformed or differs from the pin is refused and the
// pinned key stays in place (FR-ACC-03, section 5.6, ADR-0050).
func TestSessionHostKeyHandOff_FR_ACC_03(t *testing.T) {
	f := newFixture(t)
	s, code, msg := f.gw.Prepare(f.params(nil), f.binding(), sshTarget)
	if s == nil {
		t.Fatalf("prepare: %v %s", code, msg)
	}
	if s.PinnedHostKey() != tHostKey {
		t.Fatalf("pinned %q", s.PinnedHostKey())
	}
	want := "ssh.internal.example " + tHostKey
	if s.values["host-key"] != want {
		t.Fatalf("host-key %q", s.values["host-key"])
	}
	if err := s.UseHostKey(tOtherHostKey); !errors.Is(err, ErrHostKeyMismatch) {
		t.Fatalf("other key with a pin: %v", err)
	}
	for _, bad := range []string{"", "ssh-ed25519 AAAATEST", "ssh-ed25519", tHostKey + "\nevil.example " + tOtherHostKey} {
		if err := s.UseHostKey(bad); err == nil {
			t.Errorf("UseHostKey(%q) accepted", bad)
		}
	}
	if s.values["host-key"] != want {
		t.Fatalf("host-key changed to %q", s.values["host-key"])
	}
	if err := s.UseHostKey(tHostKey); err != nil || s.values["host-key"] != want {
		t.Fatalf("pinned key: %v %q", err, s.values["host-key"])
	}

	// Before first use the learned key is taken as it is.
	p := f.params(func(rp *tunnelv1.RemoteConnectionParameters) { rp.SshHostKey = "" })
	s, _, _ = f.gw.Prepare(p, f.binding(), sshTarget)
	if s.PinnedHostKey() != "" || s.values["host-key"] != "" {
		t.Fatalf("unpinned session has a key: %q", s.values["host-key"])
	}
	if err := s.UseHostKey(tOtherHostKey); err != nil || s.values["host-key"] != "ssh.internal.example "+tOtherHostKey {
		t.Fatalf("learned key: %v %q", err, s.values["host-key"])
	}

	rdp := &Session{protocol: "rdp", values: map[string]string{}, host: "win.internal.example"}
	if err := rdp.UseHostKey(tHostKey); err == nil || rdp.values["host-key"] != "" {
		t.Fatal("host-key set for RDP")
	}
}

// A malformed pinned key or a target host that cannot appear in a
// known_hosts line is refused before the session (FR-ACC-03, ADR-0050).
func TestPrepareRejectsUnusableHostKey_FR_ACC_03(t *testing.T) {
	f := newFixture(t)
	p := f.params(func(rp *tunnelv1.RemoteConnectionParameters) { rp.SshHostKey = "ssh-ed25519 AAAATEST" })
	if _, code, _ := f.gw.Prepare(p, f.binding(), sshTarget); code != tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_PARAMETERS_INVALID {
		t.Fatalf("malformed pin: %v", code)
	}
	for _, host := range []string{"", "a b", "*.example", "a,b", "|1|hashed", "x\ny"} {
		tg := sshTarget
		tg.Host = host
		if _, code, _ := f.gw.Prepare(f.params(nil), f.binding(), tg); code != tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_PARAMETERS_INVALID {
			t.Errorf("host %q: %v", host, code)
		}
	}
	for _, host := range []string{"ssh.internal.example", "10.0.0.5", "fd00::5", "[fd00::5]"} {
		if _, err := knownHostsLine(host, tHostKey); err != nil {
			t.Errorf("host %q refused: %v", host, err)
		}
	}
}

// An SSH session without a pinned or learned host key never reaches guacd,
// which would otherwise connect unverified (FR-ACC-03, ADR-0050).
func TestRunRefusesSSHWithoutHostKey_FR_ACC_03(t *testing.T) {
	f := newFixture(t)
	p := f.params(func(rp *tunnelv1.RemoteConnectionParameters) { rp.SshHostKey = "" })
	s, _, _ := f.gw.Prepare(p, f.binding(), sshTarget)
	dp, conn := net.Pipe()
	done := make(chan struct{})
	go func() { s.Run(context.Background(), conn); close(done) }()
	_ = guac.NewWriter(dp).Write(guac.New("size", "1280", "720", "96"))
	in, err := guac.NewReader(dp, 0).Read()
	if err != nil || in.Opcode != "error" {
		t.Fatalf("got %v %v, want error", in, err)
	}
	<-done
	if n := f.guacd.connections(); n != 0 {
		t.Fatalf("guacd contacted %d times", n)
	}
}
