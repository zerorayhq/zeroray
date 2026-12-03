package agent

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/hostkey"
	"github.com/zerorayhq/zeroray/internal/ray/tunnelclient"
)

// HostKeySession is implemented by the remote session of an SSH
// application (WS6). PinnedHostKey returns the signed
// RemoteConnectionParameters.ssh_host_key, "" before first use. UseHostKey
// sets the key the ray learned in its own key exchange, as
// `<key type> <base64>`, as the protocol gateway's host key, so the gateway
// cannot accept another key during the stream (ADR-0050 decision 1). It
// refuses an empty or invalid key and one that differs from the pin, so the
// pin stays enforced by the gateway too; the agent then refuses the stream.
type HostKeySession interface {
	PinnedHostKey() string
	UseHostKey(key string) error
}

// keyExchangeTimeout bounds the ray's own SSH key exchange.
const keyExchangeTimeout = 10 * time.Second

// errNoKeyOfType is returned when the target offers no host key of the
// requested type.
var errNoKeyOfType = errors.New("target offers no host key of the pinned type")

// errKeyExchangeDone ends the SSH handshake right after the host key
// arrives; the ray never authenticates to the target.
var errKeyExchangeDone = errors.New("host key received")

// gatewayHostKeyOrder is the host key algorithm preference of guacd's
// libssh2 (1.11, no LIBSSH2_METHOD_HOSTKEY preference set by guacd 1.6), so
// the ray learns the key of the type guacd will negotiate and check
// against the host-key parameter.
var gatewayHostKeyOrder = []string{
	ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoED25519,
	ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA,
}

// hostKeyAlgorithms are the SSH host key signature algorithms that prove
// possession of a key of the given type, so a pinned key is compared with a
// key of its own type even when the target has several; "" is the
// gateway's order.
func hostKeyAlgorithms(keyType string) []string {
	switch keyType {
	case ssh.KeyAlgoRSA:
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	case "":
		return gatewayHostKeyOrder
	default:
		return []string{keyType}
	}
}

// learnHostKey performs an SSH key exchange with the application's target
// and returns its host key in `<key type> <base64>` form. With prefer set it
// offers only algorithms of that key type. It authenticates nothing and
// closes the connection after the key exchange.
func (a *Agent) learnHostKey(ctx context.Context, app *tunnelv1.RayApplication, prefer string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, keyExchangeTimeout)
	defer cancel()
	c, err := a.dial(ctx, app)
	if err != nil {
		return "", err
	}
	defer func() { _ = c.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	var learned ssh.PublicKey
	cfg := &ssh.ClientConfig{
		User:              "zeroray-host-key-probe",
		HostKeyAlgorithms: hostKeyAlgorithms(prefer),
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			learned = key
			return errKeyExchangeDone
		},
		Timeout: keyExchangeTimeout,
	}
	_, _, _, err = ssh.NewClientConn(c, targetAddr(app), cfg)
	if learned == nil {
		if err == nil {
			err = errors.New("no host key received")
		}
		if prefer != "" && strings.Contains(err.Error(), "no common algorithm for host key") {
			return "", fmt.Errorf("%w: %w", errNoKeyOfType, err)
		}
		return "", err
	}
	return learned.Type() + " " + base64.StdEncoding.EncodeToString(learned.Marshal()), nil
}

// checkHostKey runs the key exchange of ADR-0050 for an SSH stream before
// StreamAccept. It returns the learned key and whether a report is due
// (no key was pinned), or a reject code. A pinned key that differs from the
// presented one is refused with HOST_KEY_MISMATCH and audited as
// system.host_key_mismatch (decision 2).
func (a *Agent) checkHostKey(ctx context.Context, sess HostKeySession, open *tunnelv1.StreamOpen, claims *GrantClaims, app *tunnelv1.RayApplication) (string, bool, tunnelv1.StreamRejectCode, string) {
	pinnedRaw := sess.PinnedHostKey()
	var pinned hostkey.Key
	if pinnedRaw != "" {
		var err error
		if pinned, err = hostkey.Parse(pinnedRaw); err != nil {
			return "", false, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_PARAMETERS_INVALID, "pinned host key invalid"
		}
	}
	// The key of the type guacd will negotiate (gatewayHostKeyOrder).
	presented, presentedRaw, code, msg := a.presentedKey(ctx, app, "", claims)
	if code != tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSPECIFIED {
		return "", false, code, msg
	}
	if pinnedRaw == "" {
		return presentedRaw, true, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSPECIFIED, ""
	}
	if presented.Equal(pinned) {
		return presentedRaw, false, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSPECIFIED, ""
	}
	if presented.Type != pinned.Type {
		// Compare with the target's key of the pinned type, if it has one.
		raw, err := a.learnHostKey(ctx, app, pinned.Type)
		switch {
		case err == nil:
			if k, perr := hostkey.Parse(raw); perr == nil {
				if k.Equal(pinned) {
					// The pin is right, but guacd would negotiate the other
					// key type and refuse the session; say so instead of
					// letting it fail later. Not a mismatch, so no audit.
					a.log.Warn("pinned ssh host key is not of the type the gateway negotiates; pin the target's key of that type",
						"application_id", claims.AppID, "pinned_type", pinned.Type, "negotiated_type", presented.Type)
					return "", false, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_HOST_KEY_MISMATCH, "pinned host key type is not negotiated by the gateway; pin the target's " + presented.Type + " key"
				}
				presented = k
			}
		case !errors.Is(err, errNoKeyOfType):
			// A transient failure is not evidence of a different key.
			a.log.Info("ssh key exchange with the target failed", "application_id", claims.AppID, "key_type", pinned.Type, "error", err)
			return "", false, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_TARGET_UNREACHABLE, "ssh key exchange with the target failed"
		}
		// The target offers no key of the pinned type: the key it
		// presents mismatches.
	}
	a.log.Warn("ssh host key mismatch; stream refused", "application_id", claims.AppID, "jti", claims.JTI,
		"presented", presented.Fingerprint(), "pinned", pinned.Fingerprint())
	a.auditHostKeyMismatch(open, claims, presented, pinned)
	return "", false, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_HOST_KEY_MISMATCH, "target host key differs from the pinned key"
}

// presentedKey learns and parses the target's key, offering only keyType
// when set.
func (a *Agent) presentedKey(ctx context.Context, app *tunnelv1.RayApplication, keyType string, claims *GrantClaims) (hostkey.Key, string, tunnelv1.StreamRejectCode, string) {
	raw, err := a.learnHostKey(ctx, app, keyType)
	if err != nil {
		a.log.Info("ssh key exchange with the target failed", "application_id", claims.AppID, "key_type", keyType, "error", err)
		return hostkey.Key{}, "", tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_TARGET_UNREACHABLE, "ssh key exchange with the target failed"
	}
	k, err := hostkey.Parse(raw)
	if err != nil {
		// A key the control plane would not accept (for example RSA below
		// 2048 bits) is never used on first use either.
		a.log.Warn("target presented an unacceptable ssh host key", "application_id", claims.AppID, "error", err)
		return hostkey.Key{}, "", tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_HOST_KEY_MISMATCH, "target host key not acceptable"
	}
	return k, raw, tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_UNSPECIFIED, ""
}

// auditHostKeyMismatch emits system.host_key_mismatch with detected_by
// ray_refusal (ADR-0050 decision 2, audit-event.json).
func (a *Agent) auditHostKeyMismatch(open *tunnelv1.StreamOpen, claims *GrantClaims, presented, pinned hostkey.Key) {
	a.mu.Lock()
	sink := a.sink
	a.mu.Unlock()
	if sink == nil || !resourceID.MatchString(claims.AppID) {
		return
	}
	eid, err := uuid.NewV7()
	if err != nil {
		return
	}
	ev := map[string]any{
		"id":        eid.String(),
		"time":      a.o.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		"class":     "system",
		"action":    "host_key_mismatch",
		"outcome":   "failure",
		"component": "ray",
		"actor":     map[string]any{"type": "ray", "id": a.o.State.Identity().RayID},
		"target":    map[string]any{"type": "application", "id": claims.AppID},
		"details": map[string]any{
			"algorithm":                 presented.Type,
			"fingerprint_sha256":        presented.Fingerprint(),
			"pinned_fingerprint_sha256": pinned.Fingerprint(),
			"detected_by":               "ray_refusal",
			"grant_jti":                 claims.JTI,
		},
	}
	if claims.SessionID != "" {
		ev["session_id"] = claims.SessionID
	}
	if requestIDPattern.MatchString(open.GetRequestId()) {
		ev["request_id"] = open.GetRequestId()
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return
	}
	sink([]*commonv1.AuditRecord{{EventId: eid.String(), EventJson: raw}})
}

// reportHostKey sends the signed IF-3 SshHostKeyReport for a first-use
// stream on the tunnel that carried it (ADR-0050 decision 3), signed with
// the key of the client certificate that tunnel presented (IF-3
// certificate_serial). A tunnel whose certificate is not known (a test
// connection without TLS) uses the ray's current certificate.
func (a *Agent) reportHostKey(t *tunnelclient.Tunnel, claims *GrantClaims, key string, observed time.Time) {
	cert, ok := reportCertificate(t.ClientCertificate(), a.o.State.Certificate())
	if !ok {
		// The tunnel still runs on a superseded certificate, which the
		// control plane accepts only briefly; the tunnel is being rotated
		// (Client.Rotate) and a later first-use stream reports the key.
		// Logged at Info, at most once per interval, so a superseded
		// tunnel that lingers is visible at the default level.
		if ok, suppressed := a.supersededLog.allow(a.o.Now()); ok {
			a.log.Info("ssh host key report skipped: tunnel certificate superseded, tunnel rotating",
				"application_id", claims.AppID, "jti", claims.JTI, "tunnel_id", t.ID,
				"suppressed_since_last", suppressed)
		}
		return
	}
	if cert == nil || cert.Leaf == nil {
		a.log.Warn("ssh host key not reported: no client certificate", "application_id", claims.AppID)
		return
	}
	signer, ok := cert.PrivateKey.(crypto.Signer)
	if pub, isEC := cert.Leaf.PublicKey.(*ecdsa.PublicKey); !ok || !isEC || pub.Curve != elliptic.P256() {
		a.log.Warn("ssh host key not reported: client certificate key is not ECDSA P-256", "application_id", claims.AppID)
		return
	}
	r := hostkey.Report{
		ApplicationID:     claims.AppID,
		GrantJTI:          claims.JTI,
		HostKey:           key,
		CertificateSerial: hostkey.SerialHex(cert.Leaf.SerialNumber),
		ObservedAt:        observed.UTC(),
	}
	sum := sha256.Sum256(hostkey.SigningInput(r))
	sig, err := signer.Sign(rand.Reader, sum[:], crypto.SHA256)
	if err != nil {
		a.log.Warn("ssh host key not reported: signing failed", "application_id", claims.AppID, "error", err)
		return
	}
	err = t.Send(&tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_SshHostKeyReport{SshHostKeyReport: &tunnelv1.SshHostKeyReport{
		ApplicationId:     r.ApplicationID,
		GrantJti:          r.GrantJTI,
		HostKey:           r.HostKey,
		ObservedAt:        timestamppb.New(r.ObservedAt),
		CertificateSerial: r.CertificateSerial,
		Signature:         sig,
	}}})
	if err != nil {
		a.log.Warn("ssh host key report not sent", "application_id", claims.AppID, "error", err)
		return
	}
	a.log.Info("ssh host key learned on first use and reported", "application_id", claims.AppID, "jti", claims.JTI,
		"fingerprint", fingerprintOf(key))
}

// reportCertificate picks the certificate that signs a report: the one the
// tunnel presented, which must be the ray's current certificate
// (false when it was superseded by a renewal), or the current one when the
// tunnel's certificate is not known (a connection without TLS).
func reportCertificate(tunnel, current *tls.Certificate) (*tls.Certificate, bool) {
	if tunnel == nil {
		return current, true
	}
	if current == nil || tunnel.Leaf == nil || current.Leaf == nil || tunnel.Leaf.SerialNumber.Cmp(current.Leaf.SerialNumber) != 0 {
		return nil, false
	}
	return tunnel, true
}

func fingerprintOf(key string) string {
	k, err := hostkey.Parse(key)
	if err != nil {
		return ""
	}
	return k.Fingerprint()
}

// supersededLogInterval is the minimum gap between two "report skipped,
// tunnel superseded" log lines.
const supersededLogInterval = time.Minute

// logThrottle lets one log line through per supersededLogInterval and
// counts the ones it held back.
type logThrottle struct {
	mu         sync.Mutex
	last       time.Time
	suppressed int
}

// allow reports whether a line may be logged at now and, if so, how many
// were suppressed since the last one.
func (l *logThrottle) allow(now time.Time) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.last.IsZero() && now.Sub(l.last) < supersededLogInterval {
		l.suppressed++
		return false, 0
	}
	n := l.suppressed
	l.last, l.suppressed = now, 0
	return true, n
}
