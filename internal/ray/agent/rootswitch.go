package agent

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/raytrust"
)

// Early renewal after a root switch (FR-CRT-05, ADR-0047 decision 7,
// ADR-0094 decision 3, ADR-0095).
//
// A root switch is a signed root rotation that this ray applies for the
// first time as SWITCHED or RETIRED: from then on the control plane issues
// from its new root. If the ray's certificate chains to none of the roots
// switched to in one TrustUpdate, the state records the switch in
// root-switch.json with the time the early renewal is due (now plus
// SwitchDelay), persisted like the anchors, and wakes TrustChanged. A
// switch recorded while one is pending adds its roots but keeps the due
// time, so a stream of switches cannot postpone the renewal. The record
// survives a restart and is cleared with ClearRootSwitch.
//
// A renewal whose certificate does not chain to the anchors yet, because
// the control plane switched before the ray applied the switch, is kept in
// renewal-pending.json instead of being discarded: the control plane has
// superseded the previous certificate, so a retry with it would be refused.
// AdoptPendingRenewal stores it once a signed root rotation has added its
// root.

const (
	rootSwitchFile     = "root-switch.json"
	pendingRenewalFile = "renewal-pending.json"
)

// unknownSwitchRoot stands for the roots of an unreadable or damaged
// root-switch.json: the switch stays pending, so the ray still renews early
// once.
const unknownSwitchRoot = "unknown"

// ErrRenewalPending is returned by Renew when the control plane issued a
// certificate that does not chain to the trust anchors yet. The state keeps
// it (AdoptPendingRenewal); it wraps ErrUntrustedCertificate.
var ErrRenewalPending = errors.New("agent: renewed certificate kept until a signed root rotation adds its root")

// errNotChained marks a renewed certificate that does not chain to the
// anchors held.
var errNotChained = errors.New("agent: renewed certificate does not chain to the trust anchors")

// RootSwitch is a recorded root switch.
type RootSwitch struct {
	// Roots are the fingerprints of the roots switched to.
	Roots []string `json:"roots"`
	// SeenAt is when the ray first applied a switch of this record.
	SeenAt time.Time `json:"seen_at"`
	// DueAt is when the early renewal is due.
	DueAt time.Time `json:"due_at"`
	// Gen counts the switches merged into the record; ClearRootSwitch
	// clears only the generation it was given.
	Gen uint64 `json:"gen"`
}

// Has reports whether root is one of the roots switched to.
func (r RootSwitch) Has(root string) bool { return root != "" && slices.Contains(r.Roots, root) }

// RootSwitchPending returns the recorded root switch, if one is pending.
func (s *State) RootSwitchPending() (RootSwitch, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.switchRec == nil {
		return RootSwitch{}, false
	}
	r := *s.switchRec
	r.Roots = slices.Clone(r.Roots)
	return r, true
}

// TrustChanged is woken (a buffered channel of one) whenever the trust
// anchors change or a root switch is recorded.
func (s *State) TrustChanged() <-chan struct{} { return s.trustCh }

func (s *State) wakeTrust() {
	select {
	case s.trustCh <- struct{}{}:
	default:
	}
}

// ClearRootSwitch removes the record of a root switch if it is still at
// generation gen; a switch merged into it since stays pending. A record
// that cannot be removed from disk is cleared in memory and costs one more
// renewal after a restart.
func (s *State) ClearRootSwitch(gen uint64) {
	s.trustMu.Lock()
	defer s.trustMu.Unlock()
	s.mu.Lock()
	if s.switchRec == nil || s.switchRec.Gen != gen {
		s.mu.Unlock()
		return
	}
	s.switchRec = nil
	s.mu.Unlock()
	removeRegular(filepath.Join(s.Dir, rootSwitchFile))
}

// CertificateRoot returns the fingerprint of the trust anchor the ray's
// current certificate chains to, or "" when it chains to none.
func (s *State) CertificateRoot() string {
	s.mu.RLock()
	cert, anchors := s.cert, s.anchors
	s.mu.RUnlock()
	if cert == nil || anchors == nil {
		return ""
	}
	return chainRoot(cert.Certificate, anchors)
}

// Notes returns what Load found and set aside without failing, such as a
// damaged root-switch.json, for the caller to log.
func (s *State) Notes() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.notes)
}

// chainRoot returns the fingerprint of the anchor that the chain (DER, leaf
// first) verifies to for client authentication, or "".
func chainRoot(chain [][]byte, anchors *raytrust.Anchors) string {
	if len(chain) == 0 {
		return ""
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return ""
	}
	pool, err := anchors.Pool()
	if err != nil {
		return ""
	}
	// Inside the leaf's validity, so that a certificate that expired
	// meanwhile still names its root.
	chains, err := verifyChain(chain, pool, leaf.NotBefore.Add(time.Second))
	if err != nil || len(chains) == 0 || len(chains[0]) == 0 {
		return ""
	}
	return raytrust.Fingerprint(chains[0][len(chains[0])-1].Raw)
}

// switchedTo returns the roots that next switches to for the first time,
// compared with cur: roots applied as SWITCHED or RETIRED in next that cur
// had not applied in either phase. A repeated or re-signed message of a
// phase already applied is no switch. The order is not meaningful.
func switchedTo(cur, next *raytrust.Anchors) []string {
	switched := func(p tunnelv1.RootRotationPhase) bool {
		return p == tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_SWITCHED || p == tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_RETIRED
	}
	var roots []string
	for fp, ap := range next.Applied {
		if switched(ap.Phase) && (cur == nil || !switched(cur.Applied[fp].Phase)) {
			roots = append(roots, fp)
		}
	}
	slices.Sort(roots)
	return roots
}

// noteRootSwitch records a switch from cur to next if the ray's certificate
// chains to none of the roots switched to. Called with trustMu held, after
// next is persisted and set.
func (s *State) noteRootSwitch(cur, next *raytrust.Anchors, now time.Time) error {
	roots := switchedTo(cur, next)
	if len(roots) == 0 {
		return nil
	}
	s.mu.RLock()
	cert, prev := s.cert, s.switchRec
	s.mu.RUnlock()
	if cert != nil && slices.Contains(roots, chainRoot(cert.Certificate, next)) {
		return nil
	}
	var rec RootSwitch
	if prev != nil {
		// Merged: the due time stays, so repeated switches (ADR-0094
		// decision 3.10) cannot postpone the renewal.
		rec = *prev
		rec.Roots = slices.Clone(prev.Roots)
		for _, r := range roots {
			if !slices.Contains(rec.Roots, r) {
				rec.Roots = append(rec.Roots, r)
			}
		}
		rec.Gen++
	} else {
		var delay time.Duration
		if s.SwitchDelay != nil {
			delay = s.SwitchDelay()
		}
		rec = RootSwitch{Roots: roots, SeenAt: now.UTC(), DueAt: now.Add(delay).UTC(), Gen: s.switchGen + 1}
	}
	raw, err := json.Marshal(&rec)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(s.Dir, rootSwitchFile), raw); err != nil {
		return fmt.Errorf("agent: record root switch: %w", err)
	}
	s.mu.Lock()
	s.switchRec, s.switchGen = &rec, rec.Gen
	s.mu.Unlock()
	return nil
}

// loadRootSwitch reads root-switch.json. A missing file is no switch; an
// unreadable or damaged one is a switch to unknown roots that is due now,
// noted for the log, so it never blocks the start.
func (s *State) loadRootSwitch(now time.Time) (*RootSwitch, string) {
	path := filepath.Join(s.Dir, rootSwitchFile)
	raw, err := os.ReadFile(path) // #nosec G304 -- path inside the ray's own state directory.
	if errors.Is(err, os.ErrNotExist) {
		return nil, ""
	}
	rec := &RootSwitch{}
	if err == nil {
		err = json.Unmarshal(raw, rec)
	}
	if err == nil && len(rec.Roots) == 0 {
		err = errors.New("no root")
	}
	if err != nil {
		return &RootSwitch{Roots: []string{unknownSwitchRoot}, SeenAt: now.UTC(), DueAt: now.UTC(), Gen: 1},
			withNote(fmt.Sprintf("root-switch.json unreadable (%v); renewing early once", err), removeRegular(path))
	}
	return rec, ""
}

// pendingRenewal is the content of renewal-pending.json.
type pendingRenewal struct {
	CertificatePEM   string    `json:"certificate_pem"`
	KeyPEM           string    `json:"key_pem"`
	CredentialKeyPEM string    `json:"credential_key_pem"`
	CABundlePEM      string    `json:"ca_bundle_pem"`
	NotAfter         time.Time `json:"not_after"`
	RenewAfter       time.Time `json:"renew_after"`
}

// HasPendingRenewal reports whether a renewed certificate waits for its
// root (ErrRenewalPending).
func (s *State) HasPendingRenewal() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.pending != nil
}

// keepPending persists a renewal whose certificate does not chain to the
// anchors yet; a newer one replaces it.
func (s *State) keepPending(iss *Issued) error {
	keyDER, err := x509.MarshalPKCS8PrivateKey(iss.Key)
	if err != nil {
		return err
	}
	credDER, err := x509.MarshalPKCS8PrivateKey(iss.CredentialKey)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(&pendingRenewal{
		CertificatePEM:   string(iss.CertPEM),
		KeyPEM:           string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
		CredentialKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: credDER})),
		CABundlePEM:      string(iss.CAPEM),
		NotAfter:         iss.NotAfter, RenewAfter: iss.RenewAfter,
	})
	if err != nil {
		return err
	}
	path := filepath.Join(s.Dir, pendingRenewalFile)
	werr := writeFileAtomic(path, raw)
	if werr != nil {
		// An older pending renewal must not come back after a restart:
		// the control plane superseded it with this one.
		removeRegular(path)
	}
	// Kept in memory even when the file cannot be written, so this
	// process can still adopt it.
	s.mu.Lock()
	s.pending = iss
	s.mu.Unlock()
	if werr != nil {
		return fmt.Errorf("agent: keep pending renewal: %w", werr)
	}
	return nil
}

// dropPending forgets a pending renewal.
func (s *State) dropPending() {
	s.mu.Lock()
	s.pending = nil
	s.mu.Unlock()
	removeRegular(filepath.Join(s.Dir, pendingRenewalFile))
}

// loadPending reads renewal-pending.json; a damaged file is dropped and
// noted.
func (s *State) loadPending() (*Issued, string) {
	path := filepath.Join(s.Dir, pendingRenewalFile)
	raw, err := os.ReadFile(path) // #nosec G304 -- path inside the ray's own state directory.
	if errors.Is(err, os.ErrNotExist) {
		return nil, ""
	}
	iss, perr := func() (*Issued, error) {
		if err != nil {
			return nil, err
		}
		p := &pendingRenewal{}
		if err := json.Unmarshal(raw, p); err != nil {
			return nil, err
		}
		key, err := parseECKey([]byte(p.KeyPEM))
		if err != nil {
			return nil, err
		}
		cred, err := parseCredKey([]byte(p.CredentialKeyPEM))
		if err != nil {
			return nil, err
		}
		return &Issued{Key: key, CredentialKey: cred, CertPEM: []byte(p.CertificatePEM), CAPEM: []byte(p.CABundlePEM),
			NotAfter: p.NotAfter, RenewAfter: p.RenewAfter}, nil
	}()
	if perr != nil {
		return nil, withNote(fmt.Sprintf("renewal-pending.json unreadable (%v); dropped", perr), removeRegular(path))
	}
	return iss, ""
}

// ErrPendingNotPersisted marks an ErrRenewalPending whose renewal could
// not be written to renewal-pending.json: it is kept in memory only and is
// lost when the ray restarts.
var ErrPendingNotPersisted = errors.New("agent: pending renewal kept in memory only; it is lost on restart")

// ErrPendingDropped marks an AdoptPendingRenewal error for which the
// pending renewal was dropped.
var ErrPendingDropped = errors.New("agent: pending renewal dropped")

// PendingRenewalNotAfter returns the expiry of the pending renewal, if one
// is kept.
func (s *State) PendingRenewalNotAfter() (time.Time, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.pending == nil {
		return time.Time{}, false
	}
	return s.pending.NotAfter, true
}

// AdoptPendingRenewal stores the pending renewal once its certificate
// chains to the trust anchors at now and reports whether it did. It keeps
// the renewal while only its root is unknown. It drops it, with an error
// wrapping ErrPendingDropped, when it has expired or fails verification
// for any other reason; any other error leaves it pending.
func (s *State) AdoptPendingRenewal(now time.Time) (bool, error) {
	s.mu.RLock()
	iss, anchors := s.pending, s.anchors
	s.mu.RUnlock()
	if iss == nil {
		return false, nil
	}
	drop := func(err error) (bool, error) {
		s.dropPending()
		return false, fmt.Errorf("%w: %w", ErrPendingDropped, err)
	}
	chain, leaf, err := pemChain(iss.CertPEM)
	if err != nil {
		return drop(err)
	}
	if !now.Before(leaf.NotAfter) || !now.Before(iss.NotAfter) {
		return drop(errors.New("it expired before a signed root rotation added its root"))
	}
	if anchors == nil {
		return false, nil
	}
	pool, err := anchors.Pool()
	if err != nil {
		return false, err
	}
	if _, err := verifyChain(chain, pool, issueVerifyTime(leaf, now)); err != nil {
		var unknown x509.UnknownAuthorityError
		if errors.As(err, &unknown) {
			return false, nil
		}
		return drop(err)
	}
	if err := s.Store(nil, iss, now); err != nil {
		return false, err
	}
	return true, nil
}

// verifyChain verifies a client certificate chain (leaf first) against
// pool at the time at.
func verifyChain(chain [][]byte, pool *x509.CertPool, at time.Time) ([][]*x509.Certificate, error) {
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return nil, err
	}
	inter := x509.NewCertPool()
	for _, der := range chain[1:] {
		if c, err := x509.ParseCertificate(der); err == nil {
			inter.AddCert(c)
		}
	}
	return leaf.Verify(x509.VerifyOptions{Roots: pool, Intermediates: inter, CurrentTime: at,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
}

func withNote(note, extra string) string {
	if extra == "" {
		return note
	}
	return note + "; " + extra
}

// removeRegular removes path if it is a regular file; anything else is
// left in place.
// It reports a note for the log when something else is in the way.
func removeRegular(path string) string {
	fi, err := os.Lstat(path)
	if err != nil {
		return ""
	}
	if !fi.Mode().IsRegular() {
		return fmt.Sprintf("%s is not a regular file (%s); remove it by hand", path, fi.Mode().Type())
	}
	_ = os.Remove(path)
	return ""
}

func pemChain(certPEM []byte) ([][]byte, *x509.Certificate, error) {
	var chain [][]byte
	rest := certPEM
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type == "CERTIFICATE" {
			chain = append(chain, b.Bytes)
		}
	}
	if len(chain) == 0 {
		return nil, nil, errors.New("no certificate")
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return nil, nil, err
	}
	return chain, leaf, nil
}
