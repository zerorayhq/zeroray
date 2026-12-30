//go:build pkcs11

package pki

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
	"sync"

	"github.com/miekg/pkcs11"

	"github.com/zerorayhq/zeroray/internal/platform/envelope"
)

// PKCS11Available reports whether this binary was built with PKCS#11
// support.
const PKCS11Available = true

// PKCS#11 3.0 identifiers for Ed25519, missing from the binding's constants.
const (
	ckkECEdwards            = 0x00000040
	ckmECEdwardsKeyPairGen  = 0x00001055
	ckmEdDSA                = 0x00001057
	ckrUserAlreadyLoggedIn  = pkcs11.CKR_USER_ALREADY_LOGGED_IN
	ckrCryptokiInitialized  = pkcs11.CKR_CRYPTOKI_ALREADY_INITIALIZED
	ecdsaP256SignatureBytes = 64
)

var (
	// DER of the OID 1.2.840.10045.3.1.7 (prime256v1).
	oidP256Params = []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}
	// DER of the OID 1.3.101.112 (id-Ed25519, RFC 8410).
	oidEd25519Params = []byte{0x06, 0x03, 0x2b, 0x65, 0x70}
)

// PKCS11KeyStore keeps keys in a PKCS#11 token (SoftHSM2 in version 1, a
// hardware HSM later; section 5.14). Private keys are created with
// CKA_SENSITIVE true and CKA_EXTRACTABLE false and are used only through
// C_Sign, so their bytes never reach the process. Module path, token label
// and PIN are configuration (FR-CRT-04).
//
// Calls run on a pool of sessions of the token (ADR-0092), so grant and
// certificate signatures run in parallel (NFR-PERF-03). Key management
// (generate, look up, destroy) is serialized by mu among itself, so a label
// check and the key creation that follows it stay atomic, but it does not
// block signing. A session that fails with a session or token fault is
// closed together with the idle ones and replaced, and the call is retried
// once on a fresh session, which logs in again when the login was lost.
type PKCS11KeyStore struct {
	mu     sync.Mutex // serializes key management and Close
	closed bool

	ctx        *pkcs11.Ctx // set once by the constructor
	owns       bool
	slot       uint
	pool       *sessionPool[pkcs11.SessionHandle]
	pinMu      sync.Mutex
	pin        string
	pinRefused error

	// signHook, when set by a test, runs while a session is lent for
	// C_Sign, between C_SignInit and C_Sign.
	signHook func()
}

// PKCS11Options tunes a token key store.
type PKCS11Options struct {
	// Sessions is the most PKCS#11 sessions the store holds open at once;
	// zero selects DefaultPKCS11Sessions. A network HSM whose partition
	// allows few sessions per client gets a smaller value.
	Sessions int
}

// NewPKCS11KeyStore opens the module, logs in to the token and returns the
// store with DefaultPKCS11Sessions sessions at most. cfg.KeyLabel (the
// envelope master key) is not used here.
//
// The PKCS#11 library state is per process. When the envelope provider
// already initialized the module, this store reuses that state and never
// finalizes it; close the envelope provider last.
func NewPKCS11KeyStore(cfg envelope.PKCS11Config) (*PKCS11KeyStore, error) {
	return NewPKCS11KeyStoreWithOptions(cfg, PKCS11Options{})
}

// NewPKCS11KeyStoreWithOptions is NewPKCS11KeyStore with options.
func NewPKCS11KeyStoreWithOptions(cfg envelope.PKCS11Config, opts PKCS11Options) (*PKCS11KeyStore, error) {
	if cfg.ModulePath == "" || cfg.TokenLabel == "" || cfg.PIN == "" {
		return nil, errors.New("pki: pkcs11 module_path, token_label and pin are required")
	}
	size := opts.Sessions
	if size <= 0 {
		size = DefaultPKCS11Sessions()
	}
	ctx := pkcs11.New(cfg.ModulePath)
	if ctx == nil {
		return nil, fmt.Errorf("pki: cannot load PKCS#11 module %s", cfg.ModulePath)
	}
	s := &PKCS11KeyStore{ctx: ctx, pin: cfg.PIN}
	s.pool = newSessionPool(size, s.openSession, func(h pkcs11.SessionHandle) { _ = ctx.CloseSession(h) })
	if err := ctx.Initialize(); err != nil {
		if !isCKR(err, ckrCryptokiInitialized) {
			ctx.Destroy()
			return nil, fmt.Errorf("pki: initialize PKCS#11: %w", err)
		}
	} else {
		s.owns = true
	}
	slot, err := findSlot(ctx, cfg.TokenLabel)
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	s.slot = slot
	// The first session logs in, so a wrong PIN fails the start.
	h, err := s.pool.get()
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	s.pool.put(h)
	return s, nil
}

// openSession opens a read-write session and logs in. The login state of
// PKCS#11 belongs to the application, not the session, so the login of
// another session of this process counts (CKR_USER_ALREADY_LOGGED_IN). After
// the token rejected the PIN no login is tried again, so retries never use
// up a hardware HSM's PIN retry counter.
func (s *PKCS11KeyStore) openSession() (pkcs11.SessionHandle, error) {
	s.pinMu.Lock()
	defer s.pinMu.Unlock()
	if s.pinRefused != nil {
		return 0, fmt.Errorf("pki: PKCS#11 login not retried, the token rejected the PIN: %w", s.pinRefused)
	}
	h, err := s.ctx.OpenSession(s.slot, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	if err != nil {
		return 0, fmt.Errorf("pki: open PKCS#11 session: %w", err)
	}
	if err := s.ctx.Login(h, pkcs11.CKU_USER, s.pin); err != nil && !isCKR(err, ckrUserAlreadyLoggedIn) {
		_ = s.ctx.CloseSession(h)
		if isCKR(err, pkcs11.CKR_PIN_INCORRECT) || isCKR(err, pkcs11.CKR_PIN_LOCKED) ||
			isCKR(err, pkcs11.CKR_PIN_EXPIRED) || isCKR(err, pkcs11.CKR_PIN_INVALID) || isCKR(err, pkcs11.CKR_PIN_LEN_RANGE) {
			s.pinRefused = err
		}
		return 0, fmt.Errorf("pki: PKCS#11 login: %w", err)
	}
	return h, nil
}

// sessionFaultCodes are results after which the session is useless: it was
// closed, the token was removed or reset, or the login was lost.
var sessionFaultCodes = []uint{
	pkcs11.CKR_SESSION_HANDLE_INVALID, pkcs11.CKR_SESSION_CLOSED, pkcs11.CKR_DEVICE_REMOVED,
	pkcs11.CKR_DEVICE_ERROR, pkcs11.CKR_TOKEN_NOT_PRESENT, pkcs11.CKR_USER_NOT_LOGGED_IN,
}

func sessionFault(err error) bool {
	for _, c := range sessionFaultCodes {
		if isCKR(err, c) {
			return true
		}
	}
	return false
}

// withSession runs fn on a pooled session. After a session fault the session
// and the idle ones are closed; with retry, fn runs once more on a fresh
// session. Calls that change the token do not retry: their effect after a
// fault is unknown.
func (s *PKCS11KeyStore) withSession(retry bool, fn func(pkcs11.SessionHandle) error) error {
	for attempt := 0; ; attempt++ {
		h, err := s.pool.get()
		if err != nil {
			return err
		}
		err = fn(h)
		if !sessionFault(err) {
			s.pool.put(h)
			return err
		}
		s.pool.discard(h)
		if !retry || attempt > 0 {
			return err
		}
	}
}

func isCKR(err error, code uint) bool {
	var e pkcs11.Error
	return errors.As(err, &e) && uint(e) == code
}

func findSlot(ctx *pkcs11.Ctx, label string) (uint, error) {
	slots, err := ctx.GetSlotList(true)
	if err != nil {
		return 0, fmt.Errorf("pki: list PKCS#11 slots: %w", err)
	}
	for _, s := range slots {
		info, err := ctx.GetTokenInfo(s)
		if err == nil && strings.TrimRight(info.Label, " \x00") == label {
			return s, nil
		}
	}
	return 0, fmt.Errorf("pki: no PKCS#11 token labeled %q", label)
}

// Hardware implements KeyStore.
func (s *PKCS11KeyStore) Hardware() bool { return true }

// Close closes the sessions, after waiting for calls that hold one, and
// finalizes the module if this store initialized it.
func (s *PKCS11KeyStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	s.pool.close()
	if s.owns {
		_ = s.ctx.Finalize()
		s.ctx.Destroy()
	}
	s.pinMu.Lock()
	s.pin = ""
	s.pinMu.Unlock()
	return nil
}

// Generate implements KeyStore. The private key is a token object that is
// private, sensitive and not extractable.
func (s *PKCS11KeyStore) Generate(_ context.Context, label string, alg KeyAlgorithm) (crypto.Signer, error) {
	var (
		mech    uint
		keyType uint
		params  []byte
	)
	switch alg {
	case AlgECDSAP256:
		mech, keyType, params = pkcs11.CKM_EC_KEY_PAIR_GEN, pkcs11.CKK_EC, oidP256Params
	case AlgEd25519:
		mech, keyType, params = ckmECEdwardsKeyPairGen, ckkECEdwards, oidEd25519Params
	default:
		return nil, fmt.Errorf("pki: unsupported key algorithm %v", alg)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errPoolClosed
	}
	var signer *pkcs11Signer
	err := s.withSession(false, func(h pkcs11.SessionHandle) error {
		if objs, err := s.find(h, pkcs11.CKO_PRIVATE_KEY, label); err != nil {
			return err
		} else if len(objs) > 0 {
			return fmt.Errorf("pki: key label %q already in use", label)
		}
		pubTmpl := []*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY),
			pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, keyType),
			pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
			pkcs11.NewAttribute(pkcs11.CKA_VERIFY, true),
			pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, params),
			pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
		}
		privTmpl := []*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY),
			pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, keyType),
			pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
			pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, true),
			pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, true),
			pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, false),
			pkcs11.NewAttribute(pkcs11.CKA_SIGN, true),
			pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
		}
		pubH, privH, err := s.ctx.GenerateKeyPair(h, []*pkcs11.Mechanism{pkcs11.NewMechanism(mech, nil)}, pubTmpl, privTmpl)
		if err != nil {
			return fmt.Errorf("pki: generate %v key in token: %w", alg, err)
		}
		pub, err := s.publicKey(h, pubH, alg)
		if err != nil {
			return err
		}
		signer = newPKCS11Signer(s, label, privH, pub, alg)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return signer, nil
}

// Signer implements KeyStore.
func (s *PKCS11KeyStore) Signer(_ context.Context, label string) (crypto.Signer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errPoolClosed
	}
	var signer *pkcs11Signer
	err := s.withSession(true, func(h pkcs11.SessionHandle) error {
		privs, err := s.find(h, pkcs11.CKO_PRIVATE_KEY, label)
		if err != nil {
			return err
		}
		pubs, err := s.find(h, pkcs11.CKO_PUBLIC_KEY, label)
		if err != nil {
			return err
		}
		if len(privs) == 0 || len(pubs) == 0 {
			return fmt.Errorf("%w: %q", ErrKeyNotFound, label)
		}
		if len(privs) > 1 || len(pubs) > 1 {
			return fmt.Errorf("pki: several keys labeled %q in token", label)
		}
		attrs, err := s.ctx.GetAttributeValue(h, privs[0], []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, nil)})
		if err != nil {
			return fmt.Errorf("pki: read key type: %w", err)
		}
		var alg KeyAlgorithm
		switch bytesToUint(attrs[0].Value) {
		case pkcs11.CKK_EC:
			alg = AlgECDSAP256
		case ckkECEdwards:
			alg = AlgEd25519
		default:
			return fmt.Errorf("pki: key %q has an unsupported type", label)
		}
		pub, err := s.publicKey(h, pubs[0], alg)
		if err != nil {
			return err
		}
		signer = newPKCS11Signer(s, label, privs[0], pub, alg)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return signer, nil
}

// Destroy implements KeyStore.
func (s *PKCS11KeyStore) Destroy(_ context.Context, label string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errPoolClosed
	}
	return s.withSession(false, func(h pkcs11.SessionHandle) error {
		for _, class := range []uint{pkcs11.CKO_PRIVATE_KEY, pkcs11.CKO_PUBLIC_KEY} {
			objs, err := s.find(h, class, label)
			if err != nil {
				return err
			}
			for _, o := range objs {
				if err := s.ctx.DestroyObject(h, o); err != nil {
					return fmt.Errorf("pki: destroy key %q: %w", label, err)
				}
			}
		}
		return nil
	})
}

// KeyAttributes reports CKA_SENSITIVE and CKA_EXTRACTABLE of the private key
// labeled label, so tests can prove the key cannot leave the token.
func (s *PKCS11KeyStore) KeyAttributes(label string) (sensitive, extractable bool, err error) {
	return s.attributes(pkcs11.CKO_PRIVATE_KEY, label)
}

// SecretKeyAttributes reports CKA_SENSITIVE and CKA_EXTRACTABLE of the
// secret (AES) key labeled label, such as the envelope master key in the
// same token.
func (s *PKCS11KeyStore) SecretKeyAttributes(label string) (sensitive, extractable bool, err error) {
	return s.attributes(pkcs11.CKO_SECRET_KEY, label)
}

func (s *PKCS11KeyStore) attributes(class uint, label string) (sensitive, extractable bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false, false, errPoolClosed
	}
	err = s.withSession(true, func(h pkcs11.SessionHandle) error {
		objs, err := s.find(h, class, label)
		if err != nil {
			return err
		}
		if len(objs) != 1 {
			return fmt.Errorf("%w: %q", ErrKeyNotFound, label)
		}
		attrs, err := s.ctx.GetAttributeValue(h, objs[0], []*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, nil),
			pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, nil),
		})
		if err != nil {
			return err
		}
		sensitive, extractable = bytesToUint(attrs[0].Value) != 0, bytesToUint(attrs[1].Value) != 0
		return nil
	})
	return sensitive, extractable, err
}

// find lists the objects of class labeled label. The search state belongs
// to the session h, which the caller holds alone.
func (s *PKCS11KeyStore) find(h pkcs11.SessionHandle, class uint, label string) ([]pkcs11.ObjectHandle, error) {
	tmpl := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, class),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
	}
	if err := s.ctx.FindObjectsInit(h, tmpl); err != nil {
		return nil, fmt.Errorf("pki: find key: %w", err)
	}
	objs, _, err := s.ctx.FindObjects(h, 4)
	_ = s.ctx.FindObjectsFinal(h)
	if err != nil {
		return nil, fmt.Errorf("pki: find key: %w", err)
	}
	return objs, nil
}

func (s *PKCS11KeyStore) publicKey(session pkcs11.SessionHandle, h pkcs11.ObjectHandle, alg KeyAlgorithm) (crypto.PublicKey, error) {
	attrs, err := s.ctx.GetAttributeValue(session, h, []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_EC_POINT, nil)})
	if err != nil {
		return nil, fmt.Errorf("pki: read public key: %w", err)
	}
	point := attrs[0].Value
	// CKA_EC_POINT is a DER OCTET STRING; some modules return the raw point.
	var inner []byte
	if rest, err := asn1.Unmarshal(point, &inner); err == nil && len(rest) == 0 {
		point = inner
	}
	switch alg {
	case AlgECDSAP256:
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
		if err != nil {
			return nil, fmt.Errorf("pki: parse P-256 public key: %w", err)
		}
		return pub, nil
	case AlgEd25519:
		if len(point) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("pki: Ed25519 public key has %d bytes", len(point))
		}
		return ed25519.PublicKey(append([]byte(nil), point...)), nil
	}
	return nil, fmt.Errorf("pki: unsupported key algorithm %v", alg)
}

func bytesToUint(b []byte) uint {
	// CK_ULONG and CK_BBOOL values are in host byte order (little endian on
	// amd64 and arm64).
	var v uint
	for i := len(b) - 1; i >= 0; i-- {
		v = v<<8 | uint(b[i])
	}
	return v
}

type pkcs11Signer struct {
	store *PKCS11KeyStore
	label string
	pub   crypto.PublicKey
	alg   KeyAlgorithm

	mu     sync.Mutex
	handle pkcs11.ObjectHandle // looked up again when the token rejects it
}

func newPKCS11Signer(s *PKCS11KeyStore, label string, h pkcs11.ObjectHandle, pub crypto.PublicKey, alg KeyAlgorithm) *pkcs11Signer {
	return &pkcs11Signer{store: s, label: label, handle: h, pub: pub, alg: alg}
}

func (p *pkcs11Signer) Public() crypto.PublicKey { return p.pub }

// Sign signs inside the token on a pooled session, so signatures run in
// parallel (NFR-PERF-03, ADR-0092). ECDSA takes a SHA-256 digest and returns
// an ASN.1 DER signature (as crypto/x509 expects); Ed25519 takes the message
// itself (opts.HashFunc() must be 0) and returns the 64-byte signature.
// After a session fault the signature is retried once on a fresh session;
// a key handle the token no longer knows (after a token reset) is looked up
// again by label.
func (p *pkcs11Signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	var mech uint
	switch p.alg {
	case AlgECDSAP256:
		if opts == nil || opts.HashFunc() != crypto.SHA256 || len(digest) != 32 {
			return nil, errors.New("pki: ECDSA P-256 keys sign SHA-256 digests only")
		}
		mech = pkcs11.CKM_ECDSA
	case AlgEd25519:
		if opts != nil && opts.HashFunc() != 0 {
			return nil, errors.New("pki: Ed25519 keys sign the message itself (pure Ed25519)")
		}
		mech = ckmEdDSA
	}
	s := p.store
	var sig []byte
	err := s.withSession(true, func(h pkcs11.SessionHandle) error {
		key := p.keyHandle()
		err := s.ctx.SignInit(h, []*pkcs11.Mechanism{pkcs11.NewMechanism(mech, nil)}, key)
		if isCKR(err, pkcs11.CKR_KEY_HANDLE_INVALID) || isCKR(err, pkcs11.CKR_OBJECT_HANDLE_INVALID) {
			if key, err = p.lookUp(h); err == nil {
				err = s.ctx.SignInit(h, []*pkcs11.Mechanism{pkcs11.NewMechanism(mech, nil)}, key)
			}
		}
		if err != nil {
			return fmt.Errorf("pki: PKCS#11 sign init: %w", err)
		}
		if s.signHook != nil {
			s.signHook()
		}
		if sig, err = s.ctx.Sign(h, digest); err != nil {
			return fmt.Errorf("pki: PKCS#11 sign: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if p.alg == AlgEd25519 {
		return sig, nil
	}
	if len(sig) != ecdsaP256SignatureBytes {
		return nil, fmt.Errorf("pki: PKCS#11 ECDSA signature has %d bytes", len(sig))
	}
	return asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])})
}

func (p *pkcs11Signer) keyHandle() pkcs11.ObjectHandle {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.handle
}

// lookUp finds the private key by label on session h and remembers its new
// handle.
func (p *pkcs11Signer) lookUp(h pkcs11.SessionHandle) (pkcs11.ObjectHandle, error) {
	objs, err := p.store.find(h, pkcs11.CKO_PRIVATE_KEY, p.label)
	if err != nil {
		return 0, err
	}
	if len(objs) != 1 {
		return 0, fmt.Errorf("%w: %q", ErrKeyNotFound, p.label)
	}
	p.mu.Lock()
	p.handle = objs[0]
	p.mu.Unlock()
	return objs[0], nil
}
