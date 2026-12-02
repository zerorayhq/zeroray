package main

import (
	"bytes"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/zerorayhq/zeroray/internal/platform/mtls/mtlstest"
)

// TestPrivateRoots proves that the private ACME root file is read for the
// ray trust bundles and that an unusable file stops the start
// (FR-CRT-03, FR-ACC-07).
func TestPrivateRoots(t *testing.T) {
	if roots, err := (UpstreamTrust{}).privateRoots(); err != nil || roots != nil {
		t.Fatalf("unset: %v %v", roots, err)
	}
	dir := t.TempDir()
	root := mtlstest.NewCA(t, "private ACME root")
	good := filepath.Join(dir, "root.pem")
	if err := os.WriteFile(good, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Cert.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	roots, err := UpstreamTrust{PrivateCAFile: good}.privateRoots()
	if err != nil || len(roots) != 1 || !bytes.Equal(roots[0], root.Cert.Raw) {
		t.Fatalf("root file: %d certificates, %v", len(roots), err)
	}
	empty := filepath.Join(dir, "empty.pem")
	if err := os.WriteFile(empty, []byte("not a certificate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{empty, filepath.Join(dir, "missing.pem")} {
		if _, err := (UpstreamTrust{PrivateCAFile: f}).privateRoots(); err == nil {
			t.Errorf("%s accepted", filepath.Base(f))
		}
	}
}
