package agent

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/raytrust"
)

// Early renewal after a root switch (FR-CRT-05, ADR-0047 decision 7,
// ADR-0094 decision 3, ADR-0095).
//
// A root switch is a signed root rotation whose phase this ray applies for
// the first time as SWITCHED or RETIRED: from then on the control plane
// issues from its new root. If the ray's own certificate does not chain to
// that root, the state records the switch in root-switch.json, persisted
// like the anchors, and wakes RootSwitched. The ray then renews at once,
// with jitter (cmd/ray renewLoop), instead of at renew_after, so that a
// forced retirement of the previous root after an emergency rotation does
// not strand it. The record survives a restart and is cleared with
// ClearRootSwitch once a renewal succeeded.

const rootSwitchFile = "root-switch.json"

// unknownSwitchRoot stands for the root of a damaged root-switch.json: the
// switch stays pending, so the ray still renews early once.
const unknownSwitchRoot = "unknown"

// rootSwitchRecord is the content of root-switch.json.
type rootSwitchRecord struct {
	// Root is the fingerprint of the root switched to.
	Root string `json:"root"`
	// SeenAt is when the ray applied the switch.
	SeenAt time.Time `json:"seen_at"`
}

// RootSwitch returns the root a recorded switch moved to while the ray's
// certificate was from another root, and whether such a switch is pending.
func (s *State) RootSwitch() (root string, pending bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.switchRoot, s.switchRoot != ""
}

// RootSwitched is woken (a buffered channel of one) whenever a root switch
// is recorded.
func (s *State) RootSwitched() <-chan struct{} { return s.switchCh }

// ClearRootSwitch removes the record of a switch to root, if that is the
// pending one; a switch recorded since for another root stays. A record
// that cannot be removed from disk is cleared in memory and costs one more
// renewal after a restart.
func (s *State) ClearRootSwitch(root string) {
	s.trustMu.Lock()
	defer s.trustMu.Unlock()
	s.mu.Lock()
	if s.switchRoot != root {
		s.mu.Unlock()
		return
	}
	s.switchRoot = ""
	s.mu.Unlock()
	_ = os.Remove(filepath.Join(s.Dir, rootSwitchFile))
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
	inter := x509.NewCertPool()
	for _, der := range chain[1:] {
		if c, err := x509.ParseCertificate(der); err == nil {
			inter.AddCert(c)
		}
	}
	// Inside the leaf's validity, so that a certificate that expired
	// meanwhile still names its root.
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: pool, Intermediates: inter, CurrentTime: leaf.NotBefore.Add(time.Second),
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil || len(chains) == 0 || len(chains[0]) == 0 {
		return ""
	}
	return raytrust.Fingerprint(chains[0][len(chains[0])-1].Raw)
}

// switchedTo returns the root that next switches to for the first time,
// compared with cur: a root applied as SWITCHED or RETIRED in next that cur
// had not applied in either phase. With several, the one applied with the
// latest issued_at. A repeated or re-signed message of a phase already
// applied is no switch.
func switchedTo(cur, next *raytrust.Anchors) string {
	switched := func(p tunnelv1.RootRotationPhase) bool {
		return p == tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_SWITCHED || p == tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_RETIRED
	}
	root, latest := "", time.Time{}
	for fp, ap := range next.Applied {
		if !switched(ap.Phase) || (cur != nil && switched(cur.Applied[fp].Phase)) {
			continue
		}
		if root == "" || ap.IssuedAt.After(latest) {
			root, latest = fp, ap.IssuedAt
		}
	}
	return root
}

// noteRootSwitch records a switch from cur to next if it leaves the ray's
// certificate on another root. Called with trustMu held, after next is
// persisted and set.
func (s *State) noteRootSwitch(cur, next *raytrust.Anchors, now time.Time) error {
	root := switchedTo(cur, next)
	if root == "" {
		return nil
	}
	s.mu.RLock()
	cert := s.cert
	s.mu.RUnlock()
	if cert != nil && chainRoot(cert.Certificate, next) == root {
		return nil
	}
	raw, err := json.Marshal(&rootSwitchRecord{Root: root, SeenAt: now.UTC()})
	if err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(s.Dir, rootSwitchFile), raw); err != nil {
		return fmt.Errorf("agent: record root switch: %w", err)
	}
	s.mu.Lock()
	s.switchRoot = root
	s.mu.Unlock()
	select {
	case s.switchCh <- struct{}{}:
	default:
	}
	return nil
}

// loadRootSwitch reads root-switch.json; a missing file is no switch.
func (s *State) loadRootSwitch() (string, error) {
	raw, err := os.ReadFile(filepath.Join(s.Dir, rootSwitchFile)) // #nosec G304 -- path inside the ray's own state directory.
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("agent: root switch record: %w", err)
	}
	rec := &rootSwitchRecord{}
	if err := json.Unmarshal(raw, rec); err != nil || rec.Root == "" {
		// A damaged record only costs one early renewal.
		return unknownSwitchRoot, nil //nolint:nilerr // see above
	}
	return rec.Root, nil
}
