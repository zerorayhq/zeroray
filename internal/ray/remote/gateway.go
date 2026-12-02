// Package remote is the ray side of the WS6 remote access gateway
// (specification section 5.6, api/spec/remote-channel.md section 3 steps 6
// and 7). For every accepted IF-3 stream of type `remote` it verifies the
// control-plane-signed connection parameters against the grant, opens the
// sealed stored credentials (section 6.1, FR-ACC-06), reads the initial
// display size, performs the Guacamole handshake with the local guacd from
// the signed parameters and the ray's own configuration only, and then
// relays the running session.
//
// The browser cannot reach the handshake: the data plane writes only the
// initial size before the session (ADR-0029 decision 1), and the ray
// takes nothing else from the stream until guacd has answered `ready`.
//
// WS5's agent (internal/ray/agent) calls Prepare after its own grant
// checks and Run after it has sent StreamAccept.
package remote

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hpke"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/hostkey"
	"github.com/zerorayhq/zeroray/internal/dataplane/remote/guac"
)

// ParametersPayloadType is the SignedMessage payload type of the remote
// connection parameters (IF-3).
const ParametersPayloadType = "zeroray.tunnel.v1.RemoteConnectionParameters"

// guacdVersion is the Guacamole protocol version the ray speaks.
const guacdVersion = "VERSION_1_5_0"

// Defaults.
const (
	DefaultGuacdAddr = "127.0.0.1:4822"
	// DefaultDriveRoot is on the ray state volume (WS12 chart).
	DefaultDriveRoot        = "/var/lib/zeroray/ray/drive"
	defaultHandshakeTimeout = 15 * time.Second
	sizeReadTimeout         = 10 * time.Second
	maxSizeInstruction      = 64
	maxGuacdInstruction     = 1 << 20
	expirySlack             = time.Second
	// expiryGrace matches the IF-5 clock skew allowance.
	expiryGrace = 30 * time.Second
	// MaxDegradedGrace is the largest degraded-mode extension (ADR-0042, NFR-HA-02).
	MaxDegradedGrace = 300 * time.Second
)

// Options configures a Gateway.
type Options struct {
	// GuacdAddr is the loopback address of guacd; empty means
	// 127.0.0.1:4822.
	GuacdAddr string
	// DriveRoot is the directory under which each RDP session with file
	// transfer gets its drive (one subdirectory per grant); empty means
	// DefaultDriveRoot. Run creates it, since guacd creates only the last
	// path element, and removes a session's drive when the last session
	// using it ends (ADR-0064). The ray derives it from state_dir.
	DriveRoot string
	// Dial dials guacd; nil uses net.Dialer.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// RayID returns this ray's ID.
	RayID func() string
	// CredentialKey returns a held credential private key by key ID.
	CredentialKey func(kid string) (*ecdh.PrivateKey, bool)
	// Verify checks a control-plane-signed envelope and returns its payload
	// (agent.VerifySigned with the internal CA bundle).
	Verify func(m *commonv1.SignedMessage, payloadType string) ([]byte, error)
	// HandshakeTimeout bounds the guacd handshake; 0 means 15 s.
	HandshakeTimeout time.Duration
	Logger           *slog.Logger
	Now              func() time.Time
}

// Gateway prepares and runs remote sessions.
type Gateway struct {
	o Options

	mu     sync.Mutex
	drives map[string]int // drive directory -> running sessions using it
}

// New returns a gateway.
func New(o Options) *Gateway {
	if o.GuacdAddr == "" {
		o.GuacdAddr = DefaultGuacdAddr
	}
	if o.DriveRoot == "" {
		o.DriveRoot = DefaultDriveRoot
	}
	if o.Dial == nil {
		d := &net.Dialer{}
		o.Dial = d.DialContext
	}
	if o.HandshakeTimeout <= 0 {
		o.HandshakeTimeout = defaultHandshakeTimeout
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Gateway{o: o}
}

// Binding is what the agent verified in the access grant (IF-5).
type Binding struct {
	JTI          string
	AppID        string
	ExpiresAt    time.Time
	Clipboard    bool
	FileTransfer bool
	// Grace is the degraded-mode extension the agent's VerifyGrant applied
	// to this grant (ADR-0042: the grant's dgr claim and the configuration
	// issued_at <= exp rule), 0 to MaxDegradedGrace. Prepare never decides
	// grace itself; 0 means none. Values outside the range are clamped.
	Grace time.Duration
}

// Target is the application target from the ray's signed
// configuration; the stream never chooses it (FR-CON-04).
type Target struct {
	Protocol commonv1.ApplicationProtocol
	Host     string
	Port     uint32
}

// Session is a prepared remote session. It holds opened credentials in
// memory until Run returns; it is never logged.
type Session struct {
	g        *Gateway
	protocol string
	values   map[string]string
	jti      string
	appID    string
	host     string
	// pinnedHostKey is the signed ssh_host_key, empty before first use;
	// pin is its parsed form.
	pinnedHostKey string
	pin           hostkey.Key
}

// ErrHostKeyMismatch is returned by UseHostKey for a key that differs from
// the pinned one (section 5.6, ADR-0050 decision 2).
var ErrHostKeyMismatch = errors.New("remote: host key differs from the pinned key")

// PinnedHostKey returns the SSH host key pinned in the signed parameters
// (`<algorithm> <base64>`, already checked with hostkey.Parse), or "" when
// none is pinned (ADR-0050).
func (s *Session) PinnedHostKey() string { return s.pinnedHostKey }

// UseHostKey sets the host key guacd must see from an SSH target to the
// key the ray verified or learned in its own key exchange before the
// session (`<algorithm> <base64>`, ADR-0050). The key must pass
// hostkey.Parse and, when a key is pinned, equal the pinned key
// (ErrHostKeyMismatch); on error the session keeps its previous key. An
// SSH session never runs without a host key (Run fails closed).
func (s *Session) UseHostKey(key string) error {
	if s.protocol != "ssh" {
		return errors.New("remote: host key for a session that is not SSH")
	}
	k, err := hostkey.Parse(key)
	if err != nil {
		return err
	}
	if s.pinnedHostKey != "" && !k.Equal(s.pin) {
		return ErrHostKeyMismatch
	}
	line, err := knownHostsLine(s.host, key)
	if err != nil {
		return err
	}
	s.values["host-key"] = line
	return nil
}

// Prepare verifies the signed parameters against the grant and the target,
// and opens stored credentials. On failure it returns the IF-3 reject code
// and a short non-sensitive message.
func (g *Gateway) Prepare(params *commonv1.SignedMessage, b Binding, t Target) (*Session, tunnelv1.StreamRejectCode, string) {
	invalid := tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_PARAMETERS_INVALID
	if params == nil {
		return nil, invalid, "remote parameters missing"
	}
	payload, err := g.o.Verify(params, ParametersPayloadType)
	if err != nil {
		return nil, invalid, "remote parameters not verifiable"
	}
	var rp tunnelv1.RemoteConnectionParameters
	if err := proto.Unmarshal(payload, &rp); err != nil {
		return nil, invalid, "remote parameters malformed"
	}
	switch {
	case rp.GetApplicationId() != b.AppID:
		return nil, invalid, "remote parameters name another application"
	case rp.GetGrantJti() != b.JTI:
		return nil, invalid, "remote parameters bound to another grant"
	case rp.GetExpiresAt() == nil || absDur(rp.GetExpiresAt().AsTime().Sub(b.ExpiresAt)) > expirySlack:
		return nil, invalid, "remote parameters expiry differs from the grant"
	case !g.o.Now().Before(rp.GetExpiresAt().AsTime().Add(expiryGrace + clampGrace(b.Grace))):
		return nil, invalid, "remote parameters expired"
	case rp.GetProtocol() != t.Protocol:
		return nil, invalid, "remote parameters name another protocol"
	case rp.GetFlags().GetClipboard() != b.Clipboard || rp.GetFlags().GetFileTransfer() != b.FileTransfer:
		return nil, invalid, "remote parameters flags differ from the grant"
	}
	pname := protocolName(t.Protocol)
	if pname == "" {
		return nil, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSUPPORTED_STREAM_TYPE, "application is not a remote application"
	}
	// A pinned SSH host key must be a valid key and the target host usable
	// in a known_hosts line (section 5.6, ADR-0050).
	var pin hostkey.Key
	if pname == "ssh" {
		if _, err := knownHostsLine(t.Host, "ssh-ed25519 AAAA"); err != nil {
			return nil, invalid, "target host not usable for host key verification"
		}
		if k := rp.GetSshHostKey(); k != "" {
			if pin, err = hostkey.Parse(k); err != nil {
				return nil, invalid, "pinned host key malformed"
			}
		}
	}
	var creds *tunnelv1.RemoteCredentials
	if rp.GetCredentialsMode() == tunnelv1.RemoteCredentialsMode_REMOTE_CREDENTIALS_MODE_STORED {
		creds, err = g.openCredentials(rp.GetSealedCredentials(), b.JTI, b.AppID)
		if err != nil {
			return nil, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_CREDENTIALS_UNAVAILABLE, "stored credentials unavailable"
		}
	}
	values, dropped := buildParameters(t, &rp, creds, b.Clipboard && rp.GetFlags().GetClipboard(), b.FileTransfer && rp.GetFlags().GetFileTransfer(), g.o.DriveRoot)
	if len(dropped) > 0 {
		g.o.Logger.Info("remote: protocol options not on the allow-list ignored", "application_id", b.AppID, "options", dropped)
	}
	return &Session{g: g, protocol: pname, values: values, jti: b.JTI, appID: b.AppID, host: t.Host, pinnedHostKey: rp.GetSshHostKey(), pin: pin}, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSPECIFIED, ""
}

func absDur(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

// openCredentials implements remote-channel.md section 6.1 step 4.
func (g *Gateway) openCredentials(sc *tunnelv1.SealedCredentials, jti, app string) (*tunnelv1.RemoteCredentials, error) {
	if sc == nil {
		return nil, errors.New("no sealed credentials")
	}
	me := g.o.RayID()
	for _, r := range sc.GetRecipients() {
		if r.GetRayId() != me {
			continue
		}
		key, ok := g.o.CredentialKey(r.GetRecipientKeyId())
		if !ok {
			continue
		}
		hk, err := hpke.NewDHKEMPrivateKey(key)
		if err != nil {
			continue
		}
		rc, err := hpke.NewRecipient(r.GetEncapsulatedKey(), hk, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte("zeroray/remote-credentials-key/v1"))
		if err != nil {
			continue
		}
		ck, err := rc.Open([]byte(jti+"\x00"+app+"\x00"+me), r.GetSealedContentKey())
		if err != nil || len(ck) != 32 {
			continue
		}
		block, err := aes.NewCipher(ck)
		if err != nil {
			continue
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			continue
		}
		pt, err := gcm.Open(nil, make([]byte, 12), sc.GetCiphertext(), []byte("zeroray/remote-credentials/v1\x00"+jti+"\x00"+app))
		if err != nil {
			return nil, errors.New("credentials do not open")
		}
		var creds tunnelv1.RemoteCredentials
		if err := proto.Unmarshal(pt, &creds); err != nil {
			return nil, errors.New("credentials malformed")
		}
		return &creds, nil
	}
	return nil, errors.New("no recipient entry for this ray and its keys")
}

func protocolName(p commonv1.ApplicationProtocol) string {
	switch p {
	case commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_RDP:
		return "rdp"
	case commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_VNC:
		return "vnc"
	case commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_SSH:
		return "ssh"
	case commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_TELNET:
		return "telnet"
	}
	return ""
}

// Run reads the initial size from the accepted stream, performs the guacd
// handshake and relays the session until either side ends. Failures after
// the accept are reported to the data plane as a Guacamole `error`
// instruction before the stream closes (ADR-0029 decision 1). Run closes
// conn.
func (s *Session) Run(ctx context.Context, conn net.Conn) {
	defer func() { _ = conn.Close() }()
	defer s.wipe()
	log := s.g.o.Logger.With("application_id", s.appID, "jti", s.jti)
	// Revocation (ctx) ends the session at any point, including while the
	// initial size is read and during the guacd handshake (FR-CON-05).
	stopConn := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopConn()
	_ = conn.SetReadDeadline(s.g.o.Now().Add(sizeReadTimeout))
	sr := guac.NewReader(conn, maxSizeInstruction)
	size, err := sr.Read()
	_ = conn.SetReadDeadline(time.Time{})
	if ctx.Err() != nil {
		log.Info("remote: session revoked before the handshake")
		return
	}
	if err != nil || !guac.ValidHandshakeSize(size) {
		log.Info("remote: initial size missing or invalid")
		return
	}
	// guacd creates only the last element of drive-path; the per-grant
	// drive needs its parent on the state volume (FR-ACC-05).
	if dp := s.values["drive-path"]; dp != "" {
		if err := ensureDriveRoot(filepath.Dir(dp)); err != nil {
			log.Warn("remote: drive root not usable, file transfer disabled for this session", "error", err)
			disableDrive(s.values)
		} else {
			defer s.g.acquireDrive(dp, log)()
		}
	}
	// guacd connects without verifying the target when host-key is empty,
	// so an SSH session without a pinned or learned key never starts
	// (section 5.6, ADR-0050).
	if s.protocol == "ssh" && s.values["host-key"] == "" {
		log.Warn("remote: SSH session without a verified host key refused")
		_ = guac.NewWriter(conn).Write(guac.New("error", "Upstream unavailable", statusUpstreamUnavailable))
		return
	}
	hctx, cancel := context.WithTimeout(ctx, s.g.o.HandshakeTimeout)
	defer cancel()
	gd, gr, err := s.handshake(hctx, size)
	if err != nil {
		log.Info("remote: guacd handshake failed", "error", err)
		_ = guac.NewWriter(conn).Write(guac.New("error", "Upstream unavailable", statusUpstreamUnavailable))
		return
	}
	defer func() { _ = gd.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close(); _ = gd.Close() })
	defer stop()
	relay(conn, sr, gd, gr)
}

// Guacamole status codes used in ray-generated errors.
const (
	statusUpstreamUnavailable = "520" // 0x0208 UPSTREAM_UNAVAILABLE
)

// statusNames are the names the ray puts into guacd `error`
// instructions instead of guacd's own text, so that no message can carry
// credentials (remote-channel.md section 5).
var statusNames = map[string]string{
	"256": "Unsupported", "512": "Server error", "513": "Server busy", "514": "Upstream timeout",
	"515": "Upstream error", "516": "Resource not found", "517": "Resource conflict", "518": "Resource closed",
	"519": "Upstream not found", "520": "Upstream unavailable", "521": "Session conflict", "522": "Session timeout",
	"523": "Session closed", "768": "Client bad request", "769": "Client unauthorized", "771": "Client forbidden",
	"776": "Client timeout", "781": "Client overrun", "783": "Client bad type", "797": "Client too many",
}

// handshake runs select, args, client capabilities, connect and ready.
func (s *Session) handshake(ctx context.Context, size guac.Instruction) (net.Conn, *guac.Reader, error) {
	gd, err := s.g.o.Dial(ctx, "tcp", s.g.o.GuacdAddr)
	if err != nil {
		return nil, nil, fmt.Errorf("dial guacd: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = gd.Close()
		}
	}()
	if dl, has := ctx.Deadline(); has {
		_ = gd.SetDeadline(dl)
	}
	// Closing the guacd connection on cancellation stops a pending read or
	// write at once, so a revoked grant cannot finish opening the target
	// session with the stored credentials (FR-CON-05).
	stop := context.AfterFunc(ctx, func() { _ = gd.Close() })
	defer stop()
	w := guac.NewWriter(gd)
	r := guac.NewReader(gd, maxGuacdInstruction)
	if err := w.Write(guac.New("select", s.protocol)); err != nil {
		return nil, nil, err
	}
	args, err := r.Read()
	if err != nil {
		return nil, nil, fmt.Errorf("read args: %w", err)
	}
	if args.Opcode != "args" {
		return nil, nil, fmt.Errorf("guacd answered %q instead of args", args.Opcode)
	}
	values := make([]string, len(args.Args))
	for i, name := range args.Args {
		if i == 0 && len(name) > 8 && name[:8] == "VERSION_" {
			values[i] = guacdVersion
			continue
		}
		values[i] = s.values[name]
	}
	if err := w.Write(
		guac.New("size", size.Args...),
		guac.New("audio", "audio/L16"),
		guac.New("video"),
		guac.New("image", "image/png", "image/jpeg", "image/webp"),
		guac.New("connect", values...),
	); err != nil {
		return nil, nil, err
	}
	for {
		in, err := r.Read()
		if err != nil {
			return nil, nil, fmt.Errorf("read ready: %w", err)
		}
		switch in.Opcode {
		case "ready":
			// stop reports false when the cancellation already closed (or
			// is closing) gd: a revocation or the handshake timeout that
			// raced `ready` ends here.
			if !stop() {
				return nil, nil, fmt.Errorf("handshake cancelled: %w", context.Cause(ctx))
			}
			_ = gd.SetDeadline(time.Time{})
			ok = true
			return gd, r, nil
		case "error":
			return nil, nil, fmt.Errorf("guacd refused the connection (status %s)", in.Arg(1))
		}
	}
}

// wipe drops the opened credentials from the session.
func (s *Session) wipe() {
	for _, k := range sensitiveParameters {
		delete(s.values, k)
	}
}

// relay copies browser instructions (already filtered by the data plane)
// to guacd unchanged and guacd instructions to the stream, rewriting the
// text of `error` instructions.
func relay(stream net.Conn, sr *guac.Reader, gd net.Conn, gr *guac.Reader) {
	done := make(chan struct{}, 2)
	go func() {
		defer func() { done <- struct{}{} }()
		w := guac.NewWriter(gd)
		// The size reader may hold buffered bytes, so it keeps reading, now
		// with the IF-7 browser instruction limit.
		sr.SetLimit(8192)
		for {
			in, err := sr.Read()
			if err != nil {
				return
			}
			if err := w.Write(in); err != nil {
				return
			}
		}
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		w := guac.NewWriter(stream)
		var batch []guac.Instruction
		for {
			in, err := gr.Read()
			if err != nil {
				_ = w.Write(batch...)
				return
			}
			if in.Opcode == "error" {
				code := in.Arg(1)
				name := statusNames[code]
				if name == "" {
					name = "Error"
				}
				in = guac.New("error", name, code)
			}
			batch = append(batch, in)
			if gr.Buffered() == 0 || len(batch) >= 256 {
				if err := w.Write(batch...); err != nil {
					return
				}
				batch = batch[:0]
			}
		}
	}()
	<-done
	_ = stream.Close()
	_ = gd.Close()
	<-done
}

// clampGrace bounds the degraded-mode extension to 0..MaxDegradedGrace.
func clampGrace(d time.Duration) time.Duration {
	switch {
	case d < 0:
		return 0
	case d > MaxDegradedGrace:
		return MaxDegradedGrace
	}
	return d
}

// ensureDriveRoot creates the drive root with owner-only access, tightens
// the mode of an existing root and refuses a root that is a symbolic link
// or not a directory, so guacd never writes outside the state volume
// (FR-ACC-05, section 8.4).
func ensureDriveRoot(root string) error {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	st, err := os.Lstat(root)
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
		return fmt.Errorf("drive root %s is not a directory", root)
	}
	if st.Mode().Perm() != 0o700 {
		return os.Chmod(root, 0o700) //nolint:gosec // a directory needs the search bit for its owner
	}
	return nil
}

// acquireDrive records a running session on the drive directory dp and
// returns the release function. Releasing the last session removes the
// directory and the files the user transferred, so uploads do not outlive
// the session on the ray state volume (FR-ACC-05, ADR-0064). Two sessions
// with the same grant share one drive, so the count keeps the first one to
// end from removing the files of the other.
func (g *Gateway) acquireDrive(dp string, log *slog.Logger) func() {
	g.mu.Lock()
	if g.drives == nil {
		g.drives = make(map[string]int)
	}
	g.drives[dp]++
	g.mu.Unlock()
	return func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.drives[dp]--; g.drives[dp] > 0 {
			return
		}
		delete(g.drives, dp)
		// Only a direct child of the drive root is ever removed.
		if filepath.Dir(filepath.Clean(dp)) != filepath.Clean(g.o.DriveRoot) {
			log.Warn("remote: drive outside the drive root not removed", "path", dp)
			return
		}
		if err := os.RemoveAll(dp); err != nil {
			log.Warn("remote: session drive not removed, the next start sweeps it", "error", err)
		}
	}
}

// SweepDrives removes every entry below the drive root. Remote sessions
// never survive a ray restart, so whatever is there at start is left over
// from a ray that stopped before its sessions ended (ADR-0064). The ray
// calls it once at start, before it accepts streams. A missing root is not
// an error; a root that is a symbolic link or not a directory is left alone.
func (g *Gateway) SweepDrives() error {
	root := g.o.DriveRoot
	st, err := os.Lstat(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
		return fmt.Errorf("drive root %s is not a directory", root)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range entries {
		// RemoveAll removes a symbolic link itself, never its target.
		if err := os.RemoveAll(filepath.Join(root, e.Name())); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// disableDrive turns the RDP drive and its transfers off.
func disableDrive(v map[string]string) {
	v["enable-drive"] = ""
	v["disable-download"] = "true"
	v["disable-upload"] = "true"
	delete(v, "drive-name")
	delete(v, "drive-path")
	delete(v, "create-drive-path")
}
