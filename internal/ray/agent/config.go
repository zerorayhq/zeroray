package agent

import (
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
)

// RayConfigType is the payload type of the signed ray
// configuration.
const RayConfigType = "zeroray.tunnel.v1.RayConfig"

// ErrStaleConfig is returned for a configuration with a lower revision than
// the one in use (replay protection, signed.proto).
var ErrStaleConfig = errors.New("agent: configuration revision lower than the one in use")

// ConfigStore holds the ray configuration accepted from the control
// plane: the target allow-list and the grant verification keys. It accepts
// only envelopes signed by the control plane signer, for the ray's own
// group, with a revision not lower than the current one, and keeps the
// current configuration when an update fails (section 5.5).
type ConfigStore struct {
	groupID string
	roots   func() *x509.CertPool
	path    string // where the accepted payload is persisted; empty disables

	applyMu sync.Mutex // serializes Apply from several tunnels: check, persist, set
	mu      sync.RWMutex
	cfg     *tunnelv1.RayConfig
	apps    map[string]*tunnelv1.RayApplication
	// newestIssued is the latest issued_at of any configuration accepted,
	// also across restarts (persisted next to the configuration). A higher
	// revision signed with an earlier issued_at, for example by a control
	// plane replica with a slow clock, must not reopen the degraded grace
	// (ADR-0042).
	newestIssued time.Time
}

// issuedAtSuffix names the file that persists the newest issued_at.
const issuedAtSuffix = ".issued-at"

// NewConfigStore returns a store for the group. roots returns the internal
// CA bundle from enrollment. If path names an existing file, the
// configuration accepted before a restart is loaded from it: stored
// configuration is not re-verified against the clock, so the ray keeps
// working on it while the control plane is unreachable (IF-5 section 3).
func NewConfigStore(groupID string, roots func() *x509.CertPool, path string) (*ConfigStore, error) {
	s := &ConfigStore{groupID: groupID, roots: roots, path: path}
	if path == "" {
		return s, nil
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- path inside the ray's own state directory.
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("agent: read stored configuration: %w", err)
	}
	cfg := &tunnelv1.RayConfig{}
	if err := proto.Unmarshal(raw, cfg); err != nil {
		return nil, fmt.Errorf("agent: stored configuration: %w", err)
	}
	if cfg.GetRayGroupId() != groupID {
		return nil, errors.New("agent: stored configuration belongs to another ray group")
	}
	s.set(cfg)
	s.newestIssued = issuedAt(cfg)
	if raw, err := os.ReadFile(path + issuedAtSuffix); err == nil { // #nosec G304 -- inside the state directory.
		if t, err := time.Parse(time.RFC3339Nano, string(raw)); err == nil && t.After(s.newestIssued) {
			s.newestIssued = t
		}
	}
	return s, nil
}

func issuedAt(cfg *tunnelv1.RayConfig) time.Time {
	if cfg.GetIssuedAt() == nil {
		return time.Time{}
	}
	return cfg.GetIssuedAt().AsTime()
}

// NewestIssuedAt returns the latest issued_at of any configuration this
// ray accepted, and false when none carried one. The degraded grace
// of an access grant is bound to it (IF-5 section 2.3, ADR-0042).
func (s *ConfigStore) NewestIssuedAt() (time.Time, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.newestIssued, !s.newestIssued.IsZero()
}

// Apply verifies and applies a ConfigUpdate. It returns ErrStaleConfig for
// an older revision and a verification error for anything else it refuses;
// in both cases the current configuration stays.
func (s *ConfigStore) Apply(u *tunnelv1.ConfigUpdate, now time.Time) (applied bool, err error) {
	payload, err := VerifySigned(u.GetConfig(), RayConfigType, s.roots())
	if err != nil {
		return false, err
	}
	cfg := &tunnelv1.RayConfig{}
	if err := proto.Unmarshal(payload, cfg); err != nil {
		return false, fmt.Errorf("agent: ray configuration: %w", err)
	}
	if cfg.GetRayGroupId() != s.groupID {
		return false, fmt.Errorf("agent: configuration for ray group %q, this ray is in %q", cfg.GetRayGroupId(), s.groupID)
	}
	// The signing key must be inside its validity window when the envelope
	// arrives (IF-5 section 3); it is one of the grant keys the
	// configuration carries.
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	cur := s.Current()
	if err := checkSigningKeyWindow(u.GetConfig().GetKeyId(), cfg.GetGrantKeys(), cur.GetGrantKeys(), now); err != nil {
		return false, err
	}
	if cur != nil && cfg.GetRevision() < cur.GetRevision() {
		return false, ErrStaleConfig
	}
	if cur != nil && cfg.GetRevision() == cur.GetRevision() {
		return false, nil
	}
	newest, _ := s.NewestIssuedAt()
	if t := issuedAt(cfg); t.After(newest) {
		newest = t
	}
	if s.path != "" {
		// The newest issued_at first: a crash between the two writes then
		// errs towards less grace, never more.
		if err := writeFileAtomic(s.path+issuedAtSuffix, []byte(newest.UTC().Format(time.RFC3339Nano))); err != nil {
			return false, err
		}
		if err := writeFileAtomic(s.path, payload); err != nil {
			return false, err
		}
	}
	s.set(cfg)
	s.mu.Lock()
	s.newestIssued = newest
	s.mu.Unlock()
	return true, nil
}

// checkSigningKeyWindow finds the signing key among the grant keys of the
// new and the current configuration and checks its validity window with
// the grant skew. A key in neither set is refused.
func checkSigningKeyWindow(kid string, newKeys, curKeys []*commonv1.GrantKey, now time.Time) error {
	for _, set := range [][]*commonv1.GrantKey{newKeys, curKeys} {
		for _, k := range set {
			if k.GetKeyId() != kid {
				continue
			}
			if now.Before(k.GetNotBefore().AsTime().Add(-GrantSkew)) || now.After(k.GetNotAfter().AsTime().Add(GrantSkew)) {
				return errors.New("agent: configuration signing key outside its validity window")
			}
			return nil
		}
	}
	return errors.New("agent: configuration signing key is not a published grant key")
}

func (s *ConfigStore) set(cfg *tunnelv1.RayConfig) {
	apps := make(map[string]*tunnelv1.RayApplication, len(cfg.GetApplications()))
	for _, a := range cfg.GetApplications() {
		apps[a.GetApplicationId()] = a
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg != nil && cfg.GetRevision() < s.cfg.GetRevision() {
		return
	}
	s.cfg, s.apps = cfg, apps
}

// Current returns the configuration in use, or nil before the first one.
func (s *ConfigStore) Current() *tunnelv1.RayConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg
}

// Revision returns the revision in use, 0 without configuration.
func (s *ConfigStore) Revision() uint64 { return s.Current().GetRevision() }

// Application returns the allow-list entry for an application.
func (s *ConfigStore) Application(id string) (*tunnelv1.RayApplication, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.apps[id]
	return a, ok
}

// ApplicationWithRevision returns the allow-list entry for an application
// together with the revision of the configuration it was taken from, read
// under one lock, so the revision always belongs to that entry even while a
// newer configuration is applied. A host key report names this revision
// (IF-3 SshHostKeyReport.config_revision, ADR-0050 decision 12).
func (s *ConfigStore) ApplicationWithRevision(id string) (*tunnelv1.RayApplication, uint64, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.apps[id]
	if !ok {
		return nil, 0, false
	}
	return a, s.cfg.GetRevision(), true
}

// Applications returns the allow-list.
func (s *ConfigStore) Applications() []*tunnelv1.RayApplication {
	return s.Current().GetApplications()
}

// GrantKeys returns the grant verification keys in use.
func (s *ConfigStore) GrantKeys() []*commonv1.GrantKey { return s.Current().GetGrantKeys() }

// UpstreamRoots returns the CA pool for HTTPS targets: the system roots plus
// the configured upstream CAs (FR-ACC-07, FR-CRT-03).
func (s *ConfigStore) UpstreamRoots() *x509.CertPool {
	return rootsWith(s.Current().GetUpstreamCaCertificates())
}

// UpstreamRootsFor returns the CA pool for one HTTPS application: the system
// roots plus the application's own ca_certificates when it has any, so one
// application's CA is never trusted for another, otherwise UpstreamRoots
// (FR-ACC-07, signed.proto).
func (s *ConfigStore) UpstreamRootsFor(app *tunnelv1.RayApplication) *x509.CertPool {
	if len(app.GetCaCertificates()) > 0 {
		return rootsWith(app.GetCaCertificates())
	}
	return s.UpstreamRoots()
}

func rootsWith(ders [][]byte) *x509.CertPool {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	for _, der := range ders {
		if c, err := x509.ParseCertificate(der); err == nil {
			pool.AddCert(c)
		}
	}
	return pool
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".tmp-"+filepath.Base(path)+"-*")
	if err != nil {
		return fmt.Errorf("agent: write %s: %w", path, err)
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("agent: write %s: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	// The rename is durable only once the directory entry is on disk.
	return syncDir(dir)
}

// syncDir fsyncs a directory, so that a rename into it survives a crash.
func syncDir(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- the ray's own state directory
	if err != nil {
		return fmt.Errorf("agent: sync %s: %w", dir, err)
	}
	if err := d.Sync(); err != nil {
		_ = d.Close()
		return fmt.Errorf("agent: sync %s: %w", dir, err)
	}
	return d.Close()
}
