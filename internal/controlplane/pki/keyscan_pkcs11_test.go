//go:build pkcs11

package pki

import (
	"bufio"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"flag"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
)

// tokenEnv is a PKI service on a SoftHSM2 token: CA and signer keys in the
// key store, server certificate keys sealed by a master key in the same
// token. It destroys its token objects at cleanup.
func tokenEnv(t *testing.T, cfg envelope.PKCS11Config) (*env, *PKCS11KeyStore, string) {
	t.Helper()
	ks, err := NewPKCS11KeyStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ks.Close() })
	cfg.KeyLabel = randomLabel("master")
	envl, kp, err := OpenMasterKey(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = kp.Close() })
	e := newEnv(t, func(c *Config, d *Deps) {
		c.AllowSoftwareKeys = false
		d.Keys = ks
		d.Envelope = envl
	})
	t.Cleanup(func() {
		labels, err := e.db.Query(context.Background(), `SELECT key_label FROM ca_state`)
		if err != nil {
			return
		}
		for labels.Next() {
			var l string
			_ = labels.Scan(&l)
			_ = ks.Destroy(context.Background(), l)
		}
		labels.Close()
	})
	return e, ks, kp.KeyID()
}

// exercise runs the operations that use every token key: enrollment and
// renewal (CA), data plane join, control plane certificates, grant and
// message signing (signer), a signer rotation, and sealing and opening of a
// server certificate key (master key).
func exercise(t *testing.T, e *env) {
	t.Helper()
	enrollRay(t, e)
	_, secret := mustToken(t, e, TokenKindDataPlane, nil, time.Hour)
	joined, err := e.s.Join(e.ctx, joinRequest(secret, "dataplane-0", newRayKeys(t)), "198.51.100.7")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.EnrollmentServer().RenewDataplaneCertificate(peerContext(e.ctx, parsePEMCert(t, joined.CertificatePem)),
		&edgev1.RenewDataplaneCertificateRequest{CsrPem: newRayKeys(t).csrPEM}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.ControlPlaneCertificate(e.ctx, "controlplane-0"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Sign(e.ctx, "x.Y", []byte("p")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.s.SignGrant(e.ctx, []byte(`{"jti":"j"}`)); err != nil {
		t.Fatal(err)
	}
	e.clock.Add(DefaultSignerRotation + time.Second)
	if _, err := e.s.RotateSignerIfDue(e.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.AdminHandlers().CreateCertificate(e.ctx, adminCreateSelfSigned()); err != nil {
		t.Fatal(err)
	}
	if snap, err := e.s.ServerCertificates(e.ctx); err != nil || len(snap) != 1 {
		t.Fatalf("snapshot %v %v", snap, err)
	}
}

// tokenPublicKeys returns the public keys of every CA and signer key the
// service created, from their certificates in ca_state.
func tokenPublicKeys(t *testing.T, e *env) []crypto.PublicKey {
	t.Helper()
	rows, err := e.db.Query(e.ctx, `SELECT certificate FROM ca_state`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var pubs []crypto.PublicKey
	for rows.Next() {
		var der []byte
		if err := rows.Scan(&der); err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		pubs = append(pubs, c.PublicKey)
	}
	return pubs
}

// softhsmTokenDir reads directories.tokendir from SOFTHSM2_CONF.
func softhsmTokenDir() string {
	f, err := os.Open(os.Getenv("SOFTHSM2_CONF"))
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if ok && strings.TrimSpace(k) == "directories.tokendir" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// TestNoPrivateKeyOutsideToken covers FR-CRT-04 and NFR-SEC-04 (WS11
// acceptance criterion): after a run that uses the CA, signer and master
// keys, none of the CA or signer private keys appears in the database, in
// the secrets and files of the run (environment, token directory) or in a
// dump of the control plane process memory, and the master key is a
// sensitive, non-extractable token object. The scanner's positive control is
// TestKeyScannerFindsSoftwareKeys and the database control below.
//
// The PKCS#11 module runs in this process, so register values of the
// token's own computation can be saved by the kernel in a signal frame on a
// Go signal stack. Those are a residual risk accepted in ADR-0071: they are
// logged, not failures. Any other copy fails (signalFrames,
// TestKeyScannerSignalFrames, issue #152).
func TestNoPrivateKeyOutsideToken(t *testing.T) {
	e, ks, master := tokenEnv(t, pkcs11Config(t))
	exercise(t, e)
	pubs := tokenPublicKeys(t, e)
	if len(pubs) < 3 { // CA, two signers
		t.Fatalf("expected CA and two signer keys, got %d", len(pubs))
	}
	k := newKeyScanner(pubs...)

	found, err := k.scanDatabase(e.ctx, e.db)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) > 0 {
		t.Errorf("private key material in the database: %v", found)
	}

	env := []byte(strings.Join(os.Environ(), "\n"))
	if f := k.scan(env); len(f) > 0 {
		t.Errorf("private key material in the environment: %v", f)
	}
	if dir := softhsmTokenDir(); dir != "" {
		files := 0
		_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			b, rerr := os.ReadFile(p) // #nosec G304 -- test token directory
			if rerr != nil {
				return nil
			}
			files++
			if f := k.scan(b); len(f) > 0 {
				t.Errorf("plaintext private key in token file %s: %v", p, f)
			}
			return nil
		})
		if files == 0 {
			t.Errorf("no token files scanned in %s", dir)
		}
	}

	mem, err := k.scanProcessMemory()
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal(err)
		}
		t.Skipf("process memory not readable: %v", err)
	}
	if mem.scanned < 1<<20 {
		t.Fatalf("only %d bytes of process memory scanned", mem.scanned)
	}
	if len(mem.found) > 0 {
		t.Errorf("private key material in process memory: %v", mem.found)
	}
	// Register residue of the in-process software token, saved in a signal
	// frame (signalFrames, ADR-0071). Logged, not a failure.
	if len(mem.inSignalFrames) > 0 {
		t.Logf("token key in registers saved by a signal frame of %d bytes (residual risk of ADR-0071): %v", mem.frameSize, mem.inSignalFrames)
	}
	t.Logf("scanned %d MiB of process memory (signal frame size %d), the database and the token files for %d keys", mem.scanned>>20, mem.frameSize, len(pubs))

	// The master key cannot be scanned for by value; it must be a
	// sensitive, non-extractable token key.
	if sensitive, extractable, err := ks.SecretKeyAttributes(master); err != nil || !sensitive || extractable {
		t.Fatalf("master key %s: sensitive=%v extractable=%v err=%v", master, sensitive, extractable, err)
	}
}

// TestSecondTokenByConfiguration covers FR-CRT-04: the token is selected by
// configuration only. A second SoftHSM2 token is initialized next to the
// first, the PKI runs on it unchanged, its keys exist only in that token,
// and the first token holds none of them.
//
// Both tokens live in a private SoftHSM2 configuration and token directory
// (t.TempDir), and the check runs in a child test process that loads the
// module with that configuration. Initializing and deleting tokens in the
// shared token directory raced with the other packages of make test-pkcs11.
func TestSecondTokenByConfiguration(t *testing.T) {
	if os.Getenv(secondTokenChildEnv) == "" {
		runSecondTokenChild(t)
		return
	}
	first := pkcs11Config(t)
	second := first
	second.TokenLabel = os.Getenv("ZERORAY_TEST_PKCS11_SECOND_TOKEN_LABEL")
	second.PIN = os.Getenv("ZERORAY_TEST_PKCS11_SECOND_PIN")

	e, ks2, _ := tokenEnv(t, second)
	exercise(t, e)
	ks1 := openTokenStore(t)
	rows, err := e.db.Query(e.ctx, `SELECT key_label FROM ca_state WHERE destroyed_at IS NULL`)
	if err != nil {
		t.Fatal(err)
	}
	var labels []string
	for rows.Next() {
		var l string
		if err := rows.Scan(&l); err != nil {
			t.Fatal(err)
		}
		labels = append(labels, l)
	}
	rows.Close()
	if len(labels) < 2 {
		t.Fatalf("labels %v", labels)
	}
	for _, l := range labels {
		if sensitive, extractable, err := ks2.KeyAttributes(l); err != nil || !sensitive || extractable {
			t.Fatalf("key %s in the second token: sensitive=%v extractable=%v err=%v", l, sensitive, extractable, err)
		}
		if _, _, err := ks1.KeyAttributes(l); err == nil {
			t.Fatalf("key %s of the second token found in the first token", l)
		}
	}
}

// secondTokenChildEnv marks the child process of
// TestSecondTokenByConfiguration.
const secondTokenChildEnv = "ZERORAY_TEST_PKCS11_SECOND_TOKEN_CHILD"

// runSecondTokenChild initializes two tokens in a private SoftHSM2 token
// directory and runs TestSecondTokenByConfiguration against them in a child
// process of this test binary.
func runSecondTokenChild(t *testing.T) {
	t.Helper()
	base := pkcs11Config(t)
	util, err := exec.LookPath("softhsm2-util")
	if err != nil {
		t.Skip("softhsm2-util not available")
	}
	dir := t.TempDir()
	tokens := filepath.Join(dir, "tokens")
	if err := os.Mkdir(tokens, 0o700); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(dir, "softhsm2.conf")
	if err := os.WriteFile(conf, []byte("directories.tokendir = "+tokens+"\nobjectstore.backend = file\nlog.level = ERROR\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	firstLabel, firstPIN := randomLabel("zeroray-first"), hex.EncodeToString([]byte(randomLabel("pin")))
	secondLabel, secondPIN := randomLabel("zeroray-second"), hex.EncodeToString([]byte(randomLabel("pin")))
	for _, tok := range [][2]string{{firstLabel, firstPIN}, {secondLabel, secondPIN}} {
		cmd := exec.Command(util, "--init-token", "--free", "--label", tok[0], "--pin", tok[1], "--so-pin", tok[1]) // #nosec G204 -- test tool
		cmd.Env = append(os.Environ(), "SOFTHSM2_CONF="+conf)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("init token %s: %v: %s", tok[0], err, out)
		}
	}
	args := []string{"-test.run=^TestSecondTokenByConfiguration$", "-test.count=1", "-test.v"}
	if testing.Short() {
		args = append(args, "-test.short")
	}
	if f := flag.Lookup("test.timeout"); f != nil {
		args = append(args, "-test.timeout="+f.Value.String())
	}
	child := exec.Command(os.Args[0], args...) // #nosec G204 -- this test binary
	child.Env = append(os.Environ(),
		secondTokenChildEnv+"=1",
		"SOFTHSM2_CONF="+conf,
		"ZERORAY_TEST_PKCS11_MODULE="+base.ModulePath,
		"ZERORAY_TEST_PKCS11_TOKEN_LABEL="+firstLabel,
		"ZERORAY_TEST_PKCS11_PIN="+firstPIN,
		"ZERORAY_TEST_PKCS11_SECOND_TOKEN_LABEL="+secondLabel,
		"ZERORAY_TEST_PKCS11_SECOND_PIN="+secondPIN,
	)
	out, err := child.CombinedOutput()
	if err != nil {
		t.Fatalf("second token child: %v\n%s", err, out)
	}
	switch {
	case strings.Contains(string(out), "--- PASS: TestSecondTokenByConfiguration"):
	case strings.Contains(string(out), "--- SKIP: TestSecondTokenByConfiguration"):
		// A skip in the child (for example no Docker for PostgreSQL outside
		// CI) is a skip here. In CI the child inherits CI and fails instead.
		t.Skipf("second token child skipped:\n%s", out)
	default:
		t.Fatalf("second token child did not run the test:\n%s", out)
	}
}

// TestKeyScannerFindsLiveSoftwareKeys is the memory positive control of the
// key material scan (FR-CRT-04): a CA (P-256) and a signer (Ed25519) key
// created and used through the software key store, never serialized, are
// found in this process's memory. It is the regression a fallback to
// software keys would cause.
func TestKeyScannerFindsLiveSoftwareKeys(t *testing.T) {
	ks := NewMemoryKeyStore()
	ctx := context.Background()
	var pubs []crypto.PublicKey
	for _, alg := range []KeyAlgorithm{AlgECDSAP256, AlgEd25519} {
		s, err := ks.Generate(ctx, "control-"+alg.String(), alg)
		if err != nil {
			t.Fatal(err)
		}
		opts := crypto.SignerOpts(crypto.SHA256)
		if alg == AlgEd25519 {
			opts = crypto.Hash(0)
		}
		if _, err := s.Sign(rand.Reader, make([]byte, 32), opts); err != nil {
			t.Fatal(err)
		}
		pubs = append(pubs, s.Public())
	}
	mem, err := newKeyScanner(pubs...).scanProcessMemory()
	found, scanned := mem.found, mem.scanned
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal(err)
		}
		t.Skipf("process memory not readable: %v", err)
	}
	for _, want := range []string{"P-256 key 0", "Ed25519 key 0"} {
		hit := false
		for _, f := range found {
			hit = hit || strings.Contains(f, want)
		}
		if !hit {
			t.Errorf("live %s not found in %d MiB of process memory", want, scanned>>20)
		}
	}
	t.Logf("%d findings in %d MiB", len(found), scanned>>20)
	runtime.KeepAlive(ks)
}
