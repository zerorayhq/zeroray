package edge

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"sync"
	"time"

	enrollapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/enroll"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
)

const handshakeTimeout = 10 * time.Second

// JoinConfig is the one-time join of a replica without a certificate
// (sections 5.13, 6.10, ADR-0003 decision 3, IF-4 joinDataPlane).
type JoinConfig struct {
	// Token is the one-time join token of kind dataplane.
	Token string
	// CAFingerprint is the SHA-256 of the DER internal CA certificate that
	// the control plane's join connection must chain to; the token alone is
	// not a trust anchor for the control plane.
	CAFingerprint []byte
}

// LinkListener serves the 8443 listener: it accepts edge links from the
// control plane only (mutual TLS, control plane identity pinned by role,
// ALPN zeroray-edge/1) and hands them to Links; before the replica holds
// a certificate it accepts the join connection instead (section 5.4,
// ADR-0003 decisions 2 and 3, NFR-SEC-05).
type LinkListener struct {
	Identity *Identity
	Links    *Links
	Join     JoinConfig
	// Version is the binary version sent with the join request.
	Version string
	Logger  *slog.Logger

	joinOnce sync.Once
	joinCert tls.Certificate
	joinErr  error
	joinMu   sync.Mutex // one join at a time

	rootSwitch rootSwitch
}

// Serve accepts connections until ln is closed or ctx ends.
func (s *LinkListener) Serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, GetConfigForClient: s.configForClient}
	var backoff acceptBackoff
	for {
		conn, err := ln.Accept()
		if err != nil && ctx.Err() == nil && backoff.retry(ctx, err, s.Logger, "edge") {
			continue
		}
		backoff.ok()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go s.handle(ctx, tls.Server(conn, cfg))
	}
}

func (s *LinkListener) configForClient(*tls.ClientHelloInfo) (*tls.Config, error) {
	if s.Identity.Joined() {
		cfg, err := mtls.MutualServerConfig(func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return s.Identity.Certificate(), nil
		}, s.Identity.CAPool(), mtls.AllowRoles(mtls.RoleControlPlane))
		if err != nil {
			return nil, err
		}
		cfg.NextProtos = []string{ALPNEdge}
		return cfg, nil
	}
	if s.Join.Token == "" {
		return nil, errors.New("edge: replica has no certificate and no join token")
	}
	s.joinOnce.Do(func() { s.joinCert, s.joinErr = selfSignedCertificate(s.Identity.Replica, 24*time.Hour) })
	if s.joinErr != nil {
		return nil, s.joinErr
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{s.joinCert},
		NextProtos:       []string{ALPNJoin},
		ClientAuth:       tls.RequireAnyClientCert,
		VerifyConnection: s.verifyJoinPeer,
	}, nil
}

// verifyJoinPeer pins the control plane on the join connection: its chain
// must contain the CA certificate with the configured fingerprint, the leaf
// must chain to it for client authentication and carry a control plane
// identity.
func (s *LinkListener) verifyJoinPeer(cs tls.ConnectionState) error {
	chain := make([]*x509.Certificate, 0, len(cs.PeerCertificates))
	pool := x509.NewCertPool()
	pinned := false
	for _, c := range cs.PeerCertificates {
		chain = append(chain, c)
		sum := sha256.Sum256(c.Raw)
		if c.IsCA && subtle.ConstantTimeCompare(sum[:], s.Join.CAFingerprint) == 1 {
			pool.AddCert(c)
			pinned = true
		}
	}
	if !pinned {
		return errors.New("edge: join peer chain does not contain the pinned CA certificate")
	}
	id, err := mtls.VerifyPeer(chain, pool, x509.ExtKeyUsageClientAuth)
	if err != nil {
		return err
	}
	if id.Role != mtls.RoleControlPlane {
		return fmt.Errorf("edge: join peer %s is not a control plane", id)
	}
	return nil
}

func (s *LinkListener) handle(ctx context.Context, conn *tls.Conn) {
	hctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	err := conn.HandshakeContext(hctx)
	cancel()
	if err != nil {
		s.Logger.Warn("edge listener: handshake failed", "remote", conn.RemoteAddr().String(), "error", err)
		_ = conn.Close()
		return
	}
	st := conn.ConnectionState()
	switch st.NegotiatedProtocol {
	case ALPNEdge:
		id, err := mtls.IDFromCert(st.PeerCertificates[0])
		if err != nil {
			_ = conn.Close()
			return
		}
		if err := s.Links.Add(conn, id); err != nil {
			s.Logger.Error("edge link setup failed", "error", err)
		}
	case ALPNJoin:
		defer func() { _ = conn.Close() }()
		if err := s.join(ctx, conn); err != nil {
			s.Logger.Error("data plane join failed", "error", err)
			return
		}
		s.Logger.Info("data plane joined", "identity", s.Identity.ID().String())
	default:
		s.Logger.Warn("edge listener: no application protocol negotiated", "remote", conn.RemoteAddr().String())
		_ = conn.Close()
	}
}

// join sends POST /join/v1/join over the connection the control plane
// opened and stores the issued certificate (IF-4 joinDataPlane).
func (s *LinkListener) join(ctx context.Context, conn *tls.Conn) error {
	s.joinMu.Lock()
	defer s.joinMu.Unlock()
	if s.Identity.Joined() {
		return errors.New("already joined")
	}
	key, csr, err := s.Identity.NewKeyAndCSR()
	if err != nil {
		return err
	}
	body, err := json.Marshal(enrollapi.JoinRequest{Token: s.Join.Token, CsrPem: csr, Replica: s.Identity.Replica, Version: s.Version})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://controlplane/join/v1/join", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, application/problem+json")
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	if err := req.Write(conn); err != nil {
		return err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("join refused with status %d: %s", resp.StatusCode, truncate(raw, 200))
	}
	var jr enrollapi.JoinResponse
	if err := json.Unmarshal(raw, &jr); err != nil {
		return fmt.Errorf("join response: %w", err)
	}
	if jr.SpiffeId != s.Identity.ID().String() {
		return fmt.Errorf("join response names %q, want %s", jr.SpiffeId, s.Identity.ID())
	}
	if string(jr.ControlplaneIdPrefix) != "spiffe://"+mtls.TrustDomain+"/"+string(mtls.RoleControlPlane)+"/" {
		return fmt.Errorf("join response control plane prefix %q is not supported", jr.ControlplaneIdPrefix)
	}
	ca, err := parseCertsPEM([]byte(jr.CaBundlePem))
	if err != nil {
		return err
	}
	pinned := false
	for _, c := range ca {
		sum := sha256.Sum256(c.Raw)
		pinned = pinned || subtle.ConstantTimeCompare(sum[:], s.Join.CAFingerprint) == 1
	}
	if !pinned {
		return errors.New("join response CA bundle does not contain the pinned CA")
	}
	return s.Identity.Store(jr.CertificatePem, key, jr.CaBundlePem)
}

// TrustBundleChanged hands the trust bundle of every applied configuration
// revision to the renewal loop, which renews the edge link certificate
// early once its root is no longer the current signing root (FR-CRT-05).
// Register it with the configuration store's OnChange; it never blocks.
func (s *LinkListener) TrustBundleChanged(tb *edgev1.TrustBundle) { s.rootSwitch.setBundle(tb) }

// RenewLoop renews the replica certificate at two thirds of its lifetime
// with EnrollmentService.RenewDataplaneCertificate (IF-2 README,
// section 8.2), and earlier when the configuration's trust bundle shows
// that the certificate's root no longer signs: after a random delay of up
// to five minutes, at most once per current root and at most every 15
// minutes (FR-CRT-05, ADR-0047 amendment of 2027-01-01). Failures are
// retried every minute.
func (s *LinkListener) RenewLoop(ctx context.Context, client edgev1.EnrollmentServiceClient) {
	wake := s.rootSwitch.wakeCh()
	for {
		now := time.Now()
		at, _, reeval := s.renewDue(now)
		wait := time.Minute
		if !at.IsZero() {
			wait = max(at.Sub(now), 0)
		}
		if !reeval.IsZero() {
			wait = min(wait, max(reeval.Sub(now), 0))
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-wake:
			t.Stop()
			continue
		case <-t.C:
		}
		now = time.Now()
		at, early, _ := s.renewDue(now)
		if at.IsZero() || now.Before(at) {
			continue
		}
		if early {
			s.Logger.Info("data plane certificate root no longer signs; renewing early")
		}
		if err := s.renew(ctx, client); err != nil {
			s.Logger.Warn("data plane certificate renewal failed", "error", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Minute):
			}
			continue
		}
		if was, off := s.rootSwitch.renewed(s.leaf(), early, time.Now()); was && off {
			s.Logger.Warn("renewed data plane certificate does not chain to the current signing root")
		}
	}
}

// renewDue returns when the next renewal is due, the regular one at two
// thirds of the lifetime or an earlier one after a root switch, and
// whether it is the early one; it is zero before the join. reeval is when
// the root switch plan must be evaluated again without a new revision.
func (s *LinkListener) renewDue(now time.Time) (at time.Time, early bool, reeval time.Time) {
	at = s.Identity.RenewAt()
	if at.IsZero() {
		return at, false, time.Time{}
	}
	due, reeval := s.rootSwitch.plan(s.leaf(), now)
	if !due.IsZero() && due.Before(at) {
		return due, true, reeval
	}
	return at, false, reeval
}

func (s *LinkListener) leaf() *x509.Certificate {
	if c := s.Identity.Certificate(); c != nil {
		return c.Leaf
	}
	return nil
}

func (s *LinkListener) renew(ctx context.Context, client edgev1.EnrollmentServiceClient) error {
	key, csr, err := s.Identity.NewKeyAndCSR()
	if err != nil {
		return err
	}
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, err := client.RenewDataplaneCertificate(rctx, &edgev1.RenewDataplaneCertificateRequest{CsrPem: csr, Version: s.Version})
	if err != nil {
		return err
	}
	if err := s.Identity.Store(resp.GetCertificatePem(), key, resp.GetCaBundlePem()); err != nil {
		return err
	}
	s.Logger.Info("data plane certificate renewed", "not_after", resp.GetNotAfter().AsTime())
	return nil
}

// selfSignedCertificate returns a throwaway ECDSA P-256 certificate for
// name, used for the join connection and the development server
// certificate (FR-CRT-01 self-signed source).
func selfSignedCertificate(name string, life time.Duration, dnsNames ...string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(life),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

func truncate(b []byte, n int) string {
	if len(b) > n {
		return string(b[:n]) + "..."
	}
	return string(b)
}
