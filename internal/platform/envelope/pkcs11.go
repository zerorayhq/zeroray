//go:build pkcs11

package envelope

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/miekg/pkcs11"
)

// PKCS11Available reports whether this binary was built with PKCS#11 support.
const PKCS11Available = true

// PKCS11Provider wraps data keys with an AES-256 key that never leaves the
// token, using CKM_AES_GCM with a random 96-bit IV and the key label as
// additional authenticated data. One logged-in session is shared and
// serialized by a mutex; after a provider failure it is reopened and logged
// in again, with backoff while that fails.
type PKCS11Provider struct {
	mu      sync.Mutex
	ctx     *pkcs11.Ctx
	module  string
	session pkcs11.SessionHandle
	current string
	handles map[string]pkcs11.ObjectHandle

	// Session recovery (#145): after a provider failure the session is
	// reopened and logged in again, at most once per call and not before
	// nextReopen. The wait doubles from minReopenWait to maxReopenWait while
	// reopening fails or the retried call still fails, and resets once a
	// retried call works. loginRefused, set after the token rejected the
	// PIN, stops all further logins, so a PIN retry counter is never
	// exhausted by retries.
	tokenLabel   string
	pin          string
	now          func() time.Time
	nextReopen   time.Time
	reopenWait   time.Duration
	loginRefused error
	// reopenedInCall is set by reopenLocked and read by settleLocked.
	reopenedInCall bool
}

const (
	minReopenWait = time.Second
	maxReopenWait = time.Minute
)

// NewPKCS11Provider opens the module, logs in to the token and looks up the
// current master key. The key must already exist; use GenerateMasterKey at
// installation time.
func NewPKCS11Provider(cfg PKCS11Config) (ClosableKeyProvider, error) {
	return OpenPKCS11(cfg, false)
}

// OpenPKCS11 is NewPKCS11Provider returning the concrete type. With
// generateIfMissing the master key is created when absent, which installation
// tooling and tests use.
func OpenPKCS11(cfg PKCS11Config, generateIfMissing bool) (*PKCS11Provider, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	ctx, err := acquireModule(cfg.ModulePath)
	if err != nil {
		return nil, err
	}
	p := &PKCS11Provider{
		ctx: ctx, module: cfg.ModulePath, current: cfg.KeyLabel, handles: map[string]pkcs11.ObjectHandle{},
		tokenLabel: cfg.TokenLabel, pin: cfg.PIN, now: time.Now,
	}
	fail := func(err error) (*PKCS11Provider, error) {
		_ = p.Close()
		return nil, err
	}
	if p.session, err = p.openSession(); err != nil {
		return fail(err)
	}
	if _, err := p.handle(cfg.KeyLabel); err != nil {
		if !generateIfMissing {
			return fail(err)
		}
		if err := p.GenerateMasterKey(cfg.KeyLabel); err != nil {
			return fail(err)
		}
	}
	return p, nil
}

// openSession opens a read-write session on the configured token and logs
// in (a login of another session of this process counts).
func (p *PKCS11Provider) openSession() (pkcs11.SessionHandle, error) {
	slot, err := findSlot(p.ctx, p.tokenLabel)
	if err != nil {
		return 0, err
	}
	session, err := p.ctx.OpenSession(slot, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	if err != nil {
		return 0, fmt.Errorf("envelope: open PKCS#11 session: %w", err)
	}
	if err := p.ctx.Login(session, pkcs11.CKU_USER, p.pin); err != nil && !isCKR(err, pkcs11.CKR_USER_ALREADY_LOGGED_IN) {
		_ = p.ctx.CloseSession(session)
		return 0, fmt.Errorf("envelope: PKCS#11 login: %w", err)
	}
	return session, nil
}

// pinRejected reports a login error that another attempt with the same PIN
// cannot fix and that may count against the token's PIN retry limit.
func pinRejected(err error) bool {
	return isCKR(err, pkcs11.CKR_PIN_INCORRECT) || isCKR(err, pkcs11.CKR_PIN_LEN_RANGE) ||
		isCKR(err, pkcs11.CKR_PIN_LOCKED) || isCKR(err, pkcs11.CKR_PIN_EXPIRED) || isCKR(err, pkcs11.CKR_PIN_INVALID)
}

// reopenLocked replaces the session after a provider failure (token reset,
// lost login, closed session), so the provider recovers without a process
// restart (FR-CRT-04, section 5.14, #145). It returns false, and the caller
// keeps its error, after the token rejected the PIN, while the backoff has
// not passed, or when reopening fails. Cached key handles are dropped,
// because they do not survive a new login.
func (p *PKCS11Provider) reopenLocked() bool {
	if p.loginRefused != nil || p.now().Before(p.nextReopen) {
		return false
	}
	session, err := p.openSession()
	if err != nil {
		if pinRejected(err) {
			p.loginRefused = err
		}
		p.backOffLocked()
		return false
	}
	if p.session != 0 {
		_ = p.ctx.CloseSession(p.session)
	}
	p.session = session
	p.handles = map[string]pkcs11.ObjectHandle{}
	p.reopenedInCall = true
	return true
}

// settleLocked records how a call ended. A call that the token served
// (success or a value failure) resets the backoff. A provider failure
// after a reopen in this call (for example a destroyed key that a new
// session does not fix) backs off like a failed reopen, so calls do not
// reopen at full rate; a provider failure without a reopen leaves the
// backoff as it is.
func (p *PKCS11Provider) settleLocked(err error) {
	reopened := p.reopenedInCall
	p.reopenedInCall = false
	switch {
	case !errors.Is(err, ErrKeyProvider):
		p.reopenWait, p.nextReopen = 0, time.Time{}
	case reopened:
		p.backOffLocked()
	}
}

// noteLoginRefusedLocked adds to a provider failure that the session is
// no longer reopened because the token rejected the PIN; only a restart
// with a corrected PIN recovers.
func (p *PKCS11Provider) noteLoginRefusedLocked(err error) error {
	if p.loginRefused == nil || !errors.Is(err, ErrKeyProvider) {
		return err
	}
	return fmt.Errorf("%w; session not reopened, the token rejected the PIN (%v): fix the PIN and restart", err, p.loginRefused) //nolint:errorlint // only err is wrapped
}

func (p *PKCS11Provider) backOffLocked() {
	if p.reopenWait = 2 * p.reopenWait; p.reopenWait < minReopenWait {
		p.reopenWait = minReopenWait
	} else if p.reopenWait > maxReopenWait {
		p.reopenWait = maxReopenWait
	}
	p.nextReopen = p.now().Add(p.reopenWait)
}

func isCKR(err error, code uint) bool {
	var e pkcs11.Error
	return errors.As(err, &e) && uint(e) == code
}

func findSlot(ctx *pkcs11.Ctx, label string) (uint, error) {
	slots, err := ctx.GetSlotList(true)
	if err != nil {
		return 0, fmt.Errorf("envelope: list PKCS#11 slots: %w", err)
	}
	for _, s := range slots {
		info, err := ctx.GetTokenInfo(s)
		if err == nil && strings.TrimRight(info.Label, " \x00") == label {
			return s, nil
		}
	}
	return 0, fmt.Errorf("envelope: no PKCS#11 token labeled %q", label)
}

// handle finds the AES key labeled label; the caller holds no lock.
func (p *PKCS11Provider) handle(label string) (pkcs11.ObjectHandle, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.handleLocked(label)
}

func (p *PKCS11Provider) handleLocked(label string) (pkcs11.ObjectHandle, error) {
	if h, ok := p.handles[label]; ok {
		return h, nil
	}
	tmpl := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_SECRET_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_AES),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
	}
	if err := p.ctx.FindObjectsInit(p.session, tmpl); err != nil {
		return 0, fmt.Errorf("%w: find key: %w", ErrKeyProvider, err)
	}
	objs, _, err := p.ctx.FindObjects(p.session, 2)
	_ = p.ctx.FindObjectsFinal(p.session)
	if err != nil {
		return 0, fmt.Errorf("%w: find key: %w", ErrKeyProvider, err)
	}
	if len(objs) == 0 {
		// Private keys are invisible to a session that is no longer logged
		// in (for example after a token reset), so an empty result is only
		// an unknown key while the session still has user rights.
		info, err := p.ctx.GetSessionInfo(p.session)
		if err != nil {
			return 0, fmt.Errorf("%w: PKCS#11 session info: %w", ErrKeyProvider, err)
		}
		if info.State != pkcs11.CKS_RO_USER_FUNCTIONS && info.State != pkcs11.CKS_RW_USER_FUNCTIONS {
			return 0, fmt.Errorf("%w: PKCS#11 session is not logged in (state %d)", ErrKeyProvider, info.State)
		}
		return 0, fmt.Errorf("%w: no AES key labeled %q in the token", ErrUnknownKey, label)
	}
	if len(objs) != 1 {
		return 0, fmt.Errorf("envelope: found %d AES keys labeled %q in token, want 1", len(objs), label)
	}
	p.handles[label] = objs[0]
	return objs[0], nil
}

// GenerateMasterKey creates a persistent, sensitive, non-extractable AES-256
// key labeled label inside the token.
func (p *PKCS11Provider) GenerateMasterKey(label string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	tmpl := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_SECRET_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_AES),
		pkcs11.NewAttribute(pkcs11.CKA_VALUE_LEN, dataKeyLen),
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, true),
		pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, true),
		pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, false),
		pkcs11.NewAttribute(pkcs11.CKA_ENCRYPT, true),
		pkcs11.NewAttribute(pkcs11.CKA_DECRYPT, true),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
	}
	h, err := p.ctx.GenerateKey(p.session, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_AES_KEY_GEN, nil)}, tmpl)
	if err != nil {
		return fmt.Errorf("envelope: generate master key: %w", err)
	}
	p.handles[label] = h
	return nil
}

// KeyID implements KeyProvider.
func (p *PKCS11Provider) KeyID() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.current
}

// Rotate makes the existing token key labeled label the current master key.
func (p *PKCS11Provider) Rotate(label string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, err := p.handleLocked(label); err != nil {
		return err
	}
	p.current = label
	return nil
}

// Wrap implements KeyProvider. The current label is read and used under the
// provider lock, so the returned key ID is the key that wrapped the data key.
// After a provider failure the session is reopened once and the wrap
// retried (#145).
func (p *PKCS11Provider) Wrap(_ context.Context, dataKey []byte) (string, []byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	id, wrapped, err := p.wrapLocked(dataKey)
	if errors.Is(err, ErrKeyProvider) && p.reopenLocked() {
		id, wrapped, err = p.wrapLocked(dataKey)
	}
	p.settleLocked(err)
	return id, wrapped, p.noteLoginRefusedLocked(err)
}

func (p *PKCS11Provider) wrapLocked(dataKey []byte) (string, []byte, error) {
	id := p.current
	// A cached handle is checked first: a token that reuses handles must not
	// make Wrap encrypt under another key (#145).
	h, err := p.verifiedHandleLocked(id)
	if err != nil {
		return "", nil, currentKeyError(id, err)
	}
	iv := make([]byte, nonceLen)
	if _, err := rand.Read(iv); err != nil {
		return "", nil, err
	}
	params := pkcs11.NewGCMParams(iv, []byte(id), 128)
	defer params.Free()
	if err := p.ctx.EncryptInit(p.session, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_AES_GCM, params)}, h); err != nil {
		delete(p.handles, id) // a stale handle (token reset, new login) is looked up again
		return "", nil, fmt.Errorf("%w: PKCS#11 encrypt init: %w", ErrKeyProvider, err)
	}
	ct, err := p.ctx.Encrypt(p.session, dataKey)
	if err != nil {
		delete(p.handles, id)
		return "", nil, fmt.Errorf("%w: PKCS#11 encrypt: %w", ErrKeyProvider, err)
	}
	used := params.IV()
	if len(used) != nonceLen {
		used = iv
	}
	return id, append(append([]byte(nil), used...), ct...), nil
}

// Unwrap implements KeyProvider. After a provider failure the session is
// reopened once and the unwrap retried (#145).
func (p *PKCS11Provider) Unwrap(_ context.Context, keyID string, wrapped []byte) ([]byte, error) {
	if len(wrapped) < nonceLen+16 {
		return nil, ErrDecrypt
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	dk, err := p.unwrapLocked(keyID, wrapped)
	if errors.Is(err, ErrKeyProvider) && p.reopenLocked() {
		dk, err = p.unwrapLocked(keyID, wrapped)
	}
	p.settleLocked(err)
	return dk, p.noteLoginRefusedLocked(err)
}

func (p *PKCS11Provider) unwrapLocked(keyID string, wrapped []byte) ([]byte, error) {
	h, err := p.handleLocked(keyID)
	if err != nil {
		return nil, err
	}
	decrypt := func() ([]byte, error) {
		params := pkcs11.NewGCMParams(wrapped[:nonceLen], []byte(keyID), 128)
		defer params.Free()
		if err := p.ctx.DecryptInit(p.session, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_AES_GCM, params)}, h); err != nil {
			return nil, errDecryptInit{err}
		}
		return p.ctx.Decrypt(p.session, wrapped[nonceLen:])
	}
	dk, err := decrypt()
	if err == nil {
		return dk, nil
	}
	dk, err = classifyDecryptError(err, func() bool { return p.probeLocked(keyID, h) }, decrypt)
	if errors.Is(err, ErrKeyProvider) {
		delete(p.handles, keyID) // a stale or reused handle is looked up again
	}
	return dk, err
}

// errDecryptInit marks a C_DecryptInit failure, which is never a property of
// the ciphertext.
type errDecryptInit struct{ err error }

func (e errDecryptInit) Error() string { return "PKCS#11 decrypt init: " + e.err.Error() }
func (e errDecryptInit) Unwrap() error { return e.err }

// ckrAEADDecryptFailed is CKR_AEAD_DECRYPT_FAILED of PKCS#11 3.0, which the
// binding does not define.
const ckrAEADDecryptFailed = 0x00000035

// providerFaultCodes are C_Decrypt results that always mean the token,
// session or library failed, whatever the ciphertext.
var providerFaultCodes = []uint{
	pkcs11.CKR_HOST_MEMORY, pkcs11.CKR_DEVICE_ERROR, pkcs11.CKR_DEVICE_MEMORY, pkcs11.CKR_DEVICE_REMOVED,
	pkcs11.CKR_SESSION_HANDLE_INVALID, pkcs11.CKR_SESSION_CLOSED, pkcs11.CKR_SESSION_COUNT,
	pkcs11.CKR_TOKEN_NOT_PRESENT, pkcs11.CKR_TOKEN_NOT_RECOGNIZED, pkcs11.CKR_SLOT_ID_INVALID,
	pkcs11.CKR_USER_NOT_LOGGED_IN, pkcs11.CKR_PIN_EXPIRED, pkcs11.CKR_CRYPTOKI_NOT_INITIALIZED,
	pkcs11.CKR_KEY_HANDLE_INVALID, pkcs11.CKR_OBJECT_HANDLE_INVALID, pkcs11.CKR_OPERATION_NOT_INITIALIZED, pkcs11.CKR_OPERATION_ACTIVE,
	pkcs11.CKR_FUNCTION_CANCELED,
}

// classifyDecryptError decides what a failed C_DecryptInit or C_Decrypt
// means, so master key rotation neither counts healthy values as unreadable
// nor gets stuck on a bad one (contracts.SealedRewrapper, #133, #145):
//
//   - a C_DecryptInit failure or a code in providerFaultCodes is a provider
//     failure (ErrKeyProvider);
//   - CKR_ENCRYPTED_DATA_INVALID, CKR_ENCRYPTED_DATA_LEN_RANGE and
//     CKR_AEAD_DECRYPT_FAILED are value failures (ErrDecrypt);
//   - any other code is ambiguous (SoftHSM2 reports a GCM tag mismatch as
//     CKR_GENERAL_ERROR, a transient fault can look the same). probe runs a
//     known-answer encrypt and decrypt with the same key and checks the
//     key's identity: if that fails, the token is at fault. If it passes,
//     retry decrypts once more, so a one-time fault does not mark a healthy
//     value failed; only a second rejection is ErrDecrypt.
func classifyDecryptError(err error, probe func() bool, retry func() ([]byte, error)) ([]byte, error) {
	if providerFault(err) {
		return nil, fmt.Errorf("%w: %w", ErrKeyProvider, err)
	}
	if rejectedCiphertext(err) {
		return nil, ErrDecrypt
	}
	if !probe() {
		return nil, fmt.Errorf("%w: PKCS#11 decrypt failed and the key fails a known-answer test: %w", ErrKeyProvider, err)
	}
	dk, err := retry()
	switch {
	case err == nil:
		return dk, nil
	case providerFault(err):
		return nil, fmt.Errorf("%w: %w", ErrKeyProvider, err)
	default:
		return nil, ErrDecrypt
	}
}

func providerFault(err error) bool {
	var init errDecryptInit
	if errors.As(err, &init) {
		return true
	}
	for _, code := range providerFaultCodes {
		if isCKR(err, code) {
			return true
		}
	}
	return false
}

func rejectedCiphertext(err error) bool {
	return isCKR(err, pkcs11.CKR_ENCRYPTED_DATA_INVALID) || isCKR(err, pkcs11.CKR_ENCRYPTED_DATA_LEN_RANGE) || isCKR(err, ckrAEADDecryptFailed)
}

// verifiedHandleLocked returns the handle of the AES key labeled label,
// checking that a cached handle still names that key; a handle that no
// longer does is dropped and the key looked up again (#145).
func (p *PKCS11Provider) verifiedHandleLocked(label string) (pkcs11.ObjectHandle, error) {
	if h, ok := p.handles[label]; ok {
		if p.handleIsKeyLocked(h, label) {
			return h, nil
		}
		delete(p.handles, label)
	}
	return p.handleLocked(label)
}

// handleIsKeyLocked reports whether h is an AES secret key labeled label.
func (p *PKCS11Provider) handleIsKeyLocked(h pkcs11.ObjectHandle, label string) bool {
	attrs, err := p.ctx.GetAttributeValue(p.session, h, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, nil),
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, nil),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, nil),
	})
	if err != nil || len(attrs) != 3 {
		return false
	}
	return string(attrs[0].Value) == label &&
		bytes.Equal(attrs[1].Value, pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_SECRET_KEY).Value) &&
		bytes.Equal(attrs[2].Value, pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_AES).Value)
}

// probeLocked checks that h is still the key labeled keyID, then encrypts
// and decrypts a fixed block with it, as Wrap and Unwrap do, and reports
// whether the round trip returns the block. The
// caller holds the provider lock.
func (p *PKCS11Provider) probeLocked(keyID string, h pkcs11.ObjectHandle) bool {
	if !p.handleIsKeyLocked(h, keyID) {
		return false
	}
	block := make([]byte, dataKeyLen)
	iv := make([]byte, nonceLen)
	if _, err := rand.Read(iv); err != nil {
		return false
	}
	enc := pkcs11.NewGCMParams(iv, []byte(keyID), 128)
	defer enc.Free()
	if err := p.ctx.EncryptInit(p.session, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_AES_GCM, enc)}, h); err != nil {
		return false
	}
	ct, err := p.ctx.Encrypt(p.session, block)
	if err != nil {
		return false
	}
	used := enc.IV()
	if len(used) != nonceLen {
		used = iv
	}
	dec := pkcs11.NewGCMParams(used, []byte(keyID), 128)
	defer dec.Free()
	if err := p.ctx.DecryptInit(p.session, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_AES_GCM, dec)}, h); err != nil {
		return false
	}
	pt, err := p.ctx.Decrypt(p.session, ct)
	return err == nil && bytes.Equal(pt, block)
}

// Close logs out and releases the module.
func (p *PKCS11Provider) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ctx == nil {
		return nil
	}
	if p.session != 0 {
		_ = p.ctx.CloseSession(p.session)
	}
	releaseModule(p.module)
	p.ctx = nil
	p.pin = ""
	return nil
}

// String names the module and token; never the PIN. It reads only fields
// that do not change after OpenPKCS11 and takes no lock, so it is safe to
// format while the provider lock is held.
func (p *PKCS11Provider) String() string {
	return fmt.Sprintf("PKCS11Provider{module: %q, token: %q}", p.module, p.tokenLabel)
}

// GoString keeps %#v from printing the struct with its PIN.
func (p *PKCS11Provider) GoString() string { return p.String() }

// LogValue implements slog.LogValuer without the PIN.
func (p *PKCS11Provider) LogValue() slog.Value { return slog.StringValue(p.String()) }

// The PKCS#11 library state (initialization and login) is per process, not
// per session, so providers that share a module share one Ctx. The module is
// finalized when the last provider using it is closed.
var (
	modulesMu sync.Mutex
	modules   = map[string]*moduleRef{}
)

type moduleRef struct {
	ctx  *pkcs11.Ctx
	refs int
}

func acquireModule(path string) (*pkcs11.Ctx, error) {
	modulesMu.Lock()
	defer modulesMu.Unlock()
	if m, ok := modules[path]; ok {
		m.refs++
		return m.ctx, nil
	}
	ctx := pkcs11.New(path)
	if ctx == nil {
		return nil, fmt.Errorf("envelope: cannot load PKCS#11 module %s", path)
	}
	if err := ctx.Initialize(); err != nil && !isCKR(err, pkcs11.CKR_CRYPTOKI_ALREADY_INITIALIZED) {
		ctx.Destroy()
		return nil, fmt.Errorf("envelope: initialize PKCS#11: %w", err)
	}
	modules[path] = &moduleRef{ctx: ctx, refs: 1}
	return ctx, nil
}

func releaseModule(path string) {
	modulesMu.Lock()
	defer modulesMu.Unlock()
	m, ok := modules[path]
	if !ok {
		return
	}
	if m.refs--; m.refs > 0 {
		return
	}
	_ = m.ctx.Finalize()
	m.ctx.Destroy()
	delete(modules, path)
}
