// Package hostkey implements the shared rules for SSH host keys pinned on
// first use (ADR-0050, section 5.6): the accepted key format of IF-1
// `remote.ssh_host_key.public_key` and IF-3/IF-2 `SshHostKeyReport.host_key`,
// the SHA-256 fingerprint written to the audit log (IF-8), and the input the
// ray signs and the control plane verifies for a report. The ray
// (WS5), the data plane relay (WS4) and the control plane (WS1) use it, so
// the rules cannot drift apart.
package hostkey

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strings"
	"time"
)

// MaxLen is the maximum length of a host key in known_hosts form.
const MaxLen = 16384

// MinRSABits is the smallest accepted RSA modulus.
const MinRSABits = 2048

// SignatureContext prefixes the signing input of a report without a
// configuration revision (Report.ConfigRevision 0).
const SignatureContext = "zeroray/ssh-host-key-report/v1"

// SignatureContextV2 prefixes the signing input of a report bound to the
// ray configuration revision it was made under (Report.ConfigRevision set,
// ADR-0050 decision 11).
const SignatureContextV2 = "zeroray/ssh-host-key-report/v2"

// Key types accepted as a host key. RSA keys are always `ssh-rsa`;
// `rsa-sha2-256` and `rsa-sha2-512` are signature algorithms.
var keyTypes = map[string]bool{
	"ssh-ed25519":         true,
	"ecdsa-sha2-nistp256": true,
	"ecdsa-sha2-nistp384": true,
	"ecdsa-sha2-nistp521": true,
	"ssh-rsa":             true,
}

var ecdhCurves = map[string]ecdh.Curve{
	"ecdsa-sha2-nistp256": ecdh.P256(),
	"ecdsa-sha2-nistp384": ecdh.P384(),
	"ecdsa-sha2-nistp521": ecdh.P521(),
}

// validExponent accepts an SSH mpint exponent that is odd, at least 3 and
// below 2^31 (what crypto/rsa and OpenSSH accept).
func validExponent(b []byte) bool {
	e := new(big.Int).SetBytes(b)
	return e.BitLen() <= 31 && e.Int64() >= 3 && e.Bit(0) == 1
}

// ErrInvalid wraps every format error.
var ErrInvalid = errors.New("hostkey: invalid host key")

// Key is a parsed host key.
type Key struct {
	// Type is the key type, for example ssh-ed25519.
	Type string
	// Blob is the SSH wire encoding of the public key.
	Blob []byte
}

// Parse checks a host key in `<key type> <base64>` known_hosts form: a
// listed key type, at most MaxLen bytes, standard base64, a blob that
// parses, the key type inside the blob equal to the prefix, and an RSA
// modulus of at least MinRSABits.
func Parse(s string) (Key, error) {
	if len(s) > MaxLen {
		return Key{}, fmt.Errorf("%w: longer than %d bytes", ErrInvalid, MaxLen)
	}
	typ, b64, ok := strings.Cut(s, " ")
	if !ok || !keyTypes[typ] || strings.ContainsAny(b64, " \t\r\n") {
		return Key{}, fmt.Errorf("%w: want one of the listed key types, a space and base64", ErrInvalid)
	}
	blob, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return Key{}, fmt.Errorf("%w: base64: %w", ErrInvalid, err)
	}
	r := reader{b: blob}
	inner := r.str()
	if r.err != nil || string(inner) != typ {
		return Key{}, fmt.Errorf("%w: key type inside the blob does not match %q", ErrInvalid, typ)
	}
	switch typ {
	case "ssh-ed25519":
		if k := r.str(); r.err != nil || len(k) != 32 {
			return Key{}, fmt.Errorf("%w: malformed ed25519 key", ErrInvalid)
		}
	case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
		curve := r.str()
		point := r.str()
		if r.err != nil || string(curve) != strings.TrimPrefix(typ, "ecdsa-sha2-") {
			return Key{}, fmt.Errorf("%w: malformed ECDSA key", ErrInvalid)
		}
		// NewPublicKey accepts only an uncompressed point of the curve's
		// length that lies on the curve.
		if _, err := ecdhCurves[typ].NewPublicKey(point); err != nil {
			return Key{}, fmt.Errorf("%w: ECDSA point: %w", ErrInvalid, err)
		}
	case "ssh-rsa":
		e := r.str()
		n := r.str()
		if r.err != nil {
			return Key{}, fmt.Errorf("%w: malformed RSA key", ErrInvalid)
		}
		if !validExponent(e) {
			return Key{}, fmt.Errorf("%w: RSA public exponent must be odd, at least 3 and below 2^31", ErrInvalid)
		}
		if mod := new(big.Int).SetBytes(n); mod.BitLen() < MinRSABits || mod.Bit(0) == 0 {
			return Key{}, fmt.Errorf("%w: RSA modulus even or shorter than %d bits", ErrInvalid, MinRSABits)
		}
	}
	if r.err != nil || len(r.b) != 0 {
		return Key{}, fmt.Errorf("%w: trailing data in the blob", ErrInvalid)
	}
	return Key{Type: typ, Blob: blob}, nil
}

// Fingerprint is the OpenSSH SHA-256 fingerprint, `SHA256:` followed by 43
// unpadded base64 characters (IF-8 `details.fingerprint_sha256`).
func (k Key) Fingerprint() string {
	sum := sha256.Sum256(k.Blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// Equal reports whether two keys are the same key.
func (k Key) Equal(o Key) bool { return k.Type == o.Type && bytes.Equal(k.Blob, o.Blob) }

// Report holds the signed fields of an SshHostKeyReport (IF-3 and IF-2).
type Report struct {
	ApplicationID     string
	GrantJTI          string
	HostKey           string
	CertificateSerial string
	ObservedAt        time.Time
	// ConfigRevision is the revision of the ray configuration whose
	// application entry the ray dialed for the key exchange (IF-3
	// `config_revision`); 0 when the ray does not report it.
	ConfigRevision uint64
}

// SigningInput returns the bytes the ray signs. With ConfigRevision 0:
// SignatureContext, a 0x00 byte, the four strings each as a 4-byte
// big-endian length and its bytes, then ObservedAt as 8-byte big-endian
// Unix seconds and 4-byte big-endian nanoseconds. With ConfigRevision set,
// the context is SignatureContextV2 and ConfigRevision follows as 8-byte
// big-endian; a different context means a v2 report stripped of its
// revision never verifies as a v1 report (ADR-0050 decision 11).
func SigningInput(r Report) []byte {
	var b bytes.Buffer
	if r.ConfigRevision == 0 {
		b.WriteString(SignatureContext)
	} else {
		b.WriteString(SignatureContextV2)
	}
	b.WriteByte(0)
	for _, s := range []string{r.ApplicationID, r.GrantJTI, r.HostKey, r.CertificateSerial} {
		_ = binary.Write(&b, binary.BigEndian, length32(len(s)))
		b.WriteString(s)
	}
	_ = binary.Write(&b, binary.BigEndian, r.ObservedAt.Unix())
	_ = binary.Write(&b, binary.BigEndian, length32(r.ObservedAt.Nanosecond()))
	if r.ConfigRevision != 0 {
		_ = binary.Write(&b, binary.BigEndian, r.ConfigRevision)
	}
	return b.Bytes()
}

// length32 is n as a uint32 prefix. Every field is far below 4 GiB (a host
// key is at most MaxLen bytes, nanoseconds are below 10^9), so the bounds
// only satisfy the integer conversion check and never change the encoding
// of a report that passes the other checks.
func length32(n int) uint32 {
	if n < 0 {
		return 0
	}
	if uint64(n) > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(n)
}

// SerialHex is the serial form of the contract: lower-case hex of the
// serial's big-endian bytes, two digits per byte, as the control plane
// stores it and lists it in TrustBundle.revoked_certificate_serials.
func SerialHex(n *big.Int) string { return hex.EncodeToString(n.Bytes()) }

// Verify checks an ECDSA P-256 SHA-256 ASN.1 DER signature over
// SigningInput(r) with the public key of cert, that the key is on P-256 and
// that cert's serial in SerialHex form is r.CertificateSerial. Revocation,
// validity at ObservedAt and the subject are the caller's checks (ADR-0050).
func Verify(r Report, sig []byte, cert *x509.Certificate) error {
	if SerialHex(cert.SerialNumber) != r.CertificateSerial {
		return errors.New("hostkey: certificate serial does not match the report")
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return errors.New("hostkey: certificate key is not ECDSA P-256")
	}
	sum := sha256.Sum256(SigningInput(r))
	if !ecdsa.VerifyASN1(pub, sum[:], sig) {
		return errors.New("hostkey: signature does not verify")
	}
	return nil
}

type reader struct {
	b   []byte
	err error
}

func (r *reader) str() []byte {
	if r.err != nil {
		return nil
	}
	if len(r.b) < 4 {
		r.err = ErrInvalid
		return nil
	}
	n := binary.BigEndian.Uint32(r.b)
	if int64(n) > int64(len(r.b))-4 {
		r.err = ErrInvalid
		return nil
	}
	s := r.b[4 : 4+n]
	r.b = r.b[4+n:]
	return s
}
