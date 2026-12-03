package remote

import (
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
)

// writeFile creates dir and one file in it, standing in for a file the
// user uploaded through the RDP drive.
func writeFile(t *testing.T, dir string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "upload.txt")
	if err := os.WriteFile(p, []byte("TEST-ONLY upload"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func exists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// The drive of an RDP session and the files transferred through it are
// removed when the session ends; the drive root stays (FR-ACC-05,
// ADR-0064).
func TestRunRemovesDriveAtSessionEnd_FR_ACC_05(t *testing.T) {
	f := newFixture(t)
	root := filepath.Join(t.TempDir(), "state", "drive")
	f.gw.o.DriveRoot = root
	rp := &tunnelv1.RemoteConnectionParameters{GrantJti: tJTI}
	rdp := Target{Protocol: commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_RDP, Host: "win.internal.example", Port: 3389}
	v, _ := buildParameters(rdp, rp, nil, false, true, root)
	upload := writeFile(t, v["drive-path"])
	// A loose root makes runUntilHandshake wait until Run has tightened it,
	// that is until the session has passed its drive set-up.
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	runUntilHandshake(t, f, v)
	if exists(upload) || exists(v["drive-path"]) {
		t.Fatal("session drive left on the state volume after the session ended")
	}
	if !exists(root) {
		t.Fatal("drive root removed")
	}
}

// Two sessions with the same grant share a drive: it is removed only when
// the last one ends (FR-ACC-05, ADR-0064).
func TestDriveSharedBySessionsOfOneGrant_FR_ACC_05(t *testing.T) {
	root := t.TempDir()
	g := New(Options{DriveRoot: root})
	dp := filepath.Join(root, tJTI)
	upload := writeFile(t, dp)
	log := slog.New(slog.DiscardHandler)
	release1 := g.acquireDrive(dp, log)
	release2 := g.acquireDrive(dp, log)
	release1()
	if !exists(upload) {
		t.Fatal("drive removed while another session of the grant still runs")
	}
	release2()
	if exists(dp) {
		t.Fatal("drive not removed after the last session ended")
	}
}

// A drive path that is not a direct child of the drive root is never
// removed (FR-ACC-05, section 8.4).
func TestDriveOutsideRootNotRemoved_FR_ACC_05(t *testing.T) {
	g := New(Options{DriveRoot: filepath.Join(t.TempDir(), "drive")})
	other := filepath.Join(t.TempDir(), tJTI)
	upload := writeFile(t, other)
	g.acquireDrive(other, slog.New(slog.DiscardHandler))()
	if !exists(upload) {
		t.Fatal("directory outside the drive root removed")
	}
}

// The start sweep removes every drive left by an earlier run, including a
// symbolic link without following it, and keeps the root (FR-ACC-05,
// ADR-0064).
func TestSweepDrives_FR_ACC_05(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "drive")
	writeFile(t, filepath.Join(root, tJTI))
	outside := writeFile(t, filepath.Join(dir, "outside"))
	if err := os.Symlink(filepath.Dir(outside), filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	g := New(Options{DriveRoot: root})
	if err := g.SweepDrives(); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 {
		t.Fatalf("drive root after sweep: %v %v", entries, err)
	}
	if !exists(outside) {
		t.Fatal("sweep followed a symbolic link out of the drive root")
	}
	// A missing root is fine; a root that is a symbolic link is refused.
	if err := New(Options{DriveRoot: filepath.Join(dir, "missing")}).SweepDrives(); err != nil {
		t.Fatalf("missing root: %v", err)
	}
	link := filepath.Join(dir, "rootlink")
	if err := os.Symlink(filepath.Dir(outside), link); err != nil {
		t.Fatal(err)
	}
	if err := New(Options{DriveRoot: link}).SweepDrives(); err == nil || !exists(outside) {
		t.Fatalf("symbolic link root swept: %v", err)
	}
}
