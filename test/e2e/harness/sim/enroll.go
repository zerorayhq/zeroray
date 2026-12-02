package sim

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/test/e2e/harness"
)

const (
	certLifetime     = 30 * 24 * time.Hour
	credentialLabel  = "zeroray/ray-credential-key/v1" //nolint:gosec // domain-separation label, not a credential
	credentialKeyLen = 65
)

// enroll issues a ray certificate for a one-time token, as the
// control plane does behind the data plane's IF-4 relay (flow C step 3,
// FR-CON-02).
func (s *System) enroll(_ context.Context, r *edgev1.EnrollRequest) (*edgev1.EnrollResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tok := s.tokens[r.GetToken()]
	// Unknown, used and expired tokens get the same answer (IF-4).
	if tok == nil || *tok.State != adminapi.EnrollmentTokenStateActive || time.Now().After(*tok.ExpiresAt) {
		return nil, status.Error(codes.Unauthenticated, "invalid enrollment token")
	}
	block, _ := pem.Decode([]byte(r.GetCsrPem()))
	if block == nil {
		return nil, status.Error(codes.InvalidArgument, "CSR is not PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		return nil, status.Error(codes.InvalidArgument, "CSR is invalid")
	}
	key, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, status.Error(codes.FailedPrecondition, "CSR key is not ECDSA P-256")
	}
	if !validProof(key, r.GetCredentialPublicKey(), r.GetCredentialKeyProof(), block.Bytes) {
		return nil, status.Error(codes.InvalidArgument, "credential key proof is invalid")
	}
	id := mustV7()
	cert := s.pki.IssueRay(s.t, key, id.String(), certLifetime)
	now := time.Now().UTC()
	notAfter := cert.NotAfter.UTC()
	renewAfter := cert.NotBefore.Add(cert.NotAfter.Sub(cert.NotBefore) * 2 / 3).UTC()
	tok.State, tok.UsedAt, tok.UsedBy = ptr(adminapi.EnrollmentTokenStateUsed), &now, &id
	name, version := r.GetHostname(), r.GetVersion()
	s.rays[id] = &adminapi.Ray{Id: &id, Name: name, Hostname: &name, RayGroupId: tok.RayGroupId,
		EnrolledAt: &now, CreatedAt: &now, UpdatedAt: &now, State: ptr(adminapi.RayStateOffline), Etag: newETag(), Version: &version,
		Certificate: &struct {
			NotAfter   time.Time  `json:"not_after"`
			RenewAfter *time.Time `json:"renew_after,omitempty"`
			Serial     string     `json:"serial"`
		}{NotAfter: notAfter, RenewAfter: &renewAfter, Serial: fmt.Sprintf("%x", cert.SerialNumber)}}
	s.configChanged() // the data plane admits the ray from the next revision on
	return &edgev1.EnrollResponse{
		RayId: id.String(), RayGroupId: tok.RayGroupId.String(),
		CertificatePem:  string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})),
		CaBundlePem:     string(s.pki.CAPEM()),
		TunnelEndpoints: []string{s.tunnelEndpoint()},
		NotAfter:        timestamp(notAfter), RenewAfter: timestamp(renewAfter),
	}, nil
}

// validProof checks the IF-4 credential key proof: an ECDSA signature by
// the CSR key over the label, a zero byte, the credential public key and
// the SHA-256 of the CSR.
func validProof(csrKey *ecdsa.PublicKey, credKey, proof, csrDER []byte) bool {
	if len(credKey) != credentialKeyLen || credKey[0] != 4 {
		return false
	}
	sum := sha256.Sum256(csrDER)
	msg := append(append(append([]byte(credentialLabel), 0), credKey...), sum[:]...)
	digest := sha256.Sum256(msg)
	return ecdsa.VerifyASN1(csrKey, digest[:], proof)
}

var (
	buildOnce sync.Once
	buildPath string
	buildErr  error
)

// rayBinary builds cmd/ray once per test process.
func rayBinary() (string, error) {
	buildOnce.Do(func() {
		out, err := exec.Command("go", "env", "GOMOD").Output()
		if err != nil {
			buildErr = fmt.Errorf("locate module: %w", err)
			return
		}
		root := filepath.Dir(strings.TrimSpace(string(out)))
		// One cached binary per user, replaced atomically, so repeated runs
		// and parallel test packages do not pile up copies in /tmp.
		cache, err := os.UserCacheDir()
		if err != nil {
			cache = os.TempDir()
		}
		dir := filepath.Join(cache, "zeroray-e2e")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			buildErr = err
			return
		}
		tmp, err := os.CreateTemp(dir, "ray-*")
		if err != nil {
			buildErr = err
			return
		}
		_ = tmp.Close()
		defer func() { _ = os.Remove(tmp.Name()) }()
		cmd := exec.Command("go", "build", "-o", tmp.Name(), "./cmd/ray") //nolint:gosec // fixed command, output path from CreateTemp
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if b, err := cmd.CombinedOutput(); err != nil {
			buildErr = fmt.Errorf("build ray: %w: %s", err, b)
			return
		}
		buildPath = filepath.Join(dir, "ray")
		buildErr = os.Rename(tmp.Name(), buildPath)
	})
	return buildPath, buildErr
}

// StartRay implements harness.System: it runs the real ray
// binary with the enrollment token. The ray enrolls through the
// edge's IF-4 relay, opens its tunnels to the edge and serves streams
// (flow C steps 2 to 5).
func (s *System) StartRay(_ context.Context, token, name string) (func(), error) {
	bin, err := rayBinary()
	if err != nil {
		return nil, err
	}
	state := filepath.Join(s.t.TempDir(), "state")
	cmd := exec.Command(bin) //nolint:gosec // the binary was just built from this module
	cmd.Env = append(os.Environ(),
		"ZERORAY_ENROLLMENT_DATAPLANE_URL="+s.EnrollURL(),
		"ZERORAY_ENROLLMENT_TOKEN="+token,
		"ZERORAY_STATE_DIR="+state,
		"ZERORAY_RAY_SERVER_CA_FILE="+s.caFile,
		"ZERORAY_RAY_HOSTNAME="+name,
		"ZERORAY_RAY_DRAIN_TIMEOUT=2s",
		"ZERORAY_OBSERVABILITY_LISTEN_ADDR=127.0.0.1:0",
		"ZERORAY_LOG_LEVEL=debug",
	)
	out := &redactingWriter{w: s.logWriter(), secret: token}
	cmd.Stdout, cmd.Stderr = out, out
	// The ray dies with the test binary, even when a timeout or a
	// kill skips the cleanups.
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	done := make(chan struct{})
	var exitErr error
	go func() { exitErr = cmd.Wait(); close(done) }()
	// A ray that exits at once (bad configuration, refused
	// enrollment) is reported here rather than as a timeout later.
	select {
	case <-done:
		return nil, fmt.Errorf("ray exited at start: %w", exitErr)
	case <-time.After(300 * time.Millisecond):
	}
	var once sync.Once
	stop := func() {
		once.Do(func() {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				_ = cmd.Process.Kill()
				<-done
			}
		})
	}
	s.t.Cleanup(stop)
	return stop, nil
}

// redactingWriter keeps the enrollment token out of the logs, should a
// component ever print it.
type redactingWriter struct {
	mu     sync.Mutex
	w      interface{ Write([]byte) (int, error) }
	secret string
}

func (r *redactingWriter) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, err := r.w.Write([]byte(harness.Redact(string(p), r.secret))); err != nil {
		return 0, err
	}
	return len(p), nil
}
