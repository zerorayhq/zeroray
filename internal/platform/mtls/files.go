package mtls

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
)

// FileKeyPair serves a certificate and key from PEM files and reloads them
// when either file changes, so rotated certificates (7 days for cluster
// components, 30 days for rays, section 8.2) are picked up without a
// restart. Files are checked at most once per CheckInterval.
type FileKeyPair struct {
	certFile, keyFile string
	// CheckInterval bounds how often the files are stat'ed (default 10s).
	CheckInterval time.Duration

	mu        sync.Mutex
	cert      *tls.Certificate
	modTime   time.Time
	lastCheck time.Time
}

// NewFileKeyPair loads the key pair once and returns a reloading source.
func NewFileKeyPair(certFile, keyFile string) (*FileKeyPair, error) {
	kp := &FileKeyPair{certFile: certFile, keyFile: keyFile, CheckInterval: 10 * time.Second}
	if err := kp.reload(time.Now()); err != nil {
		return nil, err
	}
	return kp, nil
}

func (kp *FileKeyPair) latestModTime() (time.Time, error) {
	var latest time.Time
	for _, f := range []string{kp.certFile, kp.keyFile} {
		st, err := os.Stat(f)
		if err != nil {
			return time.Time{}, err
		}
		if st.ModTime().After(latest) {
			latest = st.ModTime()
		}
	}
	return latest, nil
}

func (kp *FileKeyPair) reload(now time.Time) error {
	mod, err := kp.latestModTime()
	if err != nil {
		return fmt.Errorf("mtls: stat key pair: %w", err)
	}
	cert, err := tls.LoadX509KeyPair(kp.certFile, kp.keyFile)
	if err != nil {
		return fmt.Errorf("mtls: load key pair: %w", err)
	}
	kp.cert, kp.modTime, kp.lastCheck = &cert, mod, now
	return nil
}

// Current returns the current certificate, reloading it if the files changed.
// A failed reload keeps the previous certificate.
func (kp *FileKeyPair) Current() *tls.Certificate {
	kp.mu.Lock()
	defer kp.mu.Unlock()
	now := time.Now()
	if now.Sub(kp.lastCheck) >= kp.CheckInterval {
		kp.lastCheck = now
		if mod, err := kp.latestModTime(); err == nil && !mod.Equal(kp.modTime) {
			_ = kp.reload(now) // Keep serving the old certificate on error.
		}
	}
	return kp.cert
}

// GetCertificate implements tls.Config.GetCertificate.
func (kp *FileKeyPair) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return kp.Current(), nil
}

// GetClientCertificate implements tls.Config.GetClientCertificate.
func (kp *FileKeyPair) GetClientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return kp.Current(), nil
}

// LoadCertPool reads a PEM bundle of CA certificates.
func LoadCertPool(file string) (*x509.CertPool, error) {
	raw, err := os.ReadFile(file) // #nosec G304 -- the path is operator-supplied configuration.
	if err != nil {
		return nil, fmt.Errorf("mtls: read CA bundle: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return nil, errors.New("mtls: CA bundle contains no certificates")
	}
	return pool, nil
}
