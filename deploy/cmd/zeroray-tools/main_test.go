package main

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// The tests name section 8.4 (supply chain: distroless base) and threat
// model finding F2: these subcommands replace the shell tools that the
// distroless control plane image no longer has (ADR-0086).

func runCmd(t *testing.T, stdin []byte, args ...string) (string, string, int) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(context.Background(), args, bytes.NewReader(stdin), &out, &errb)
	return out.String(), errb.String(), code
}

func writeTree(t *testing.T, dir string) {
	t.Helper()
	for name, body := range map[string]string{
		"a.object":         "token object",
		"sub/b.txt":        "nested",
		"import/realm.txt": "excluded",
		"sub/deep/c":       strings.Repeat("x", 70000),
	} {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("sub/b.txt", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
}

func TestArchiveExtractRoundTrip_SupplyChain(t *testing.T) {
	for _, gz := range []bool{false, true} {
		t.Run(fmt.Sprintf("gzip=%v", gz), func(t *testing.T) {
			src, dst := t.TempDir(), t.TempDir()
			writeTree(t, src)
			args := []string{"archive", "-exclude", "./import", src}
			if gz {
				args = []string{"archive", "-z", "-exclude", "./import", src}
			}
			archive, stderr, code := runCmd(t, nil, args...)
			if code != 0 {
				t.Fatalf("archive: %d %s", code, stderr)
			}
			// Old contents of the target are replaced, the target itself stays.
			if err := os.WriteFile(filepath.Join(dst, "stale"), []byte("old"), 0o600); err != nil {
				t.Fatal(err)
			}
			args = []string{"extract", dst}
			if gz {
				args = []string{"extract", "-z", dst}
			}
			if _, stderr, code := runCmd(t, []byte(archive), args...); code != 0 {
				t.Fatalf("extract: %d %s", code, stderr)
			}
			var got []string
			_ = filepath.Walk(dst, func(p string, fi os.FileInfo, _ error) error {
				rel, _ := filepath.Rel(dst, p)
				got = append(got, filepath.ToSlash(rel))
				return nil
			})
			want := []string{".", "a.object", "link", "sub", "sub/b.txt", "sub/deep", "sub/deep/c"}
			if !slices.Equal(got, want) {
				t.Errorf("restored tree = %v, want %v", got, want)
			}
			if b, _ := os.ReadFile(filepath.Join(dst, "sub/deep/c")); len(b) != 70000 {
				t.Errorf("large file has %d bytes", len(b))
			}
			if l, _ := os.Readlink(filepath.Join(dst, "link")); l != "sub/b.txt" {
				t.Errorf("symlink = %q", l)
			}
			if fi, _ := os.Stat(filepath.Join(dst, "a.object")); fi == nil || fi.Mode().Perm() != 0o600 {
				t.Errorf("mode of a.object not kept: %v", fi)
			}
		})
	}
}

// TestArchiveMemberNames_SupplyChain checks that the member names are those
// of "tar -C DIR -c .", which backup.sh's checks and restore.sh expect.
func TestArchiveMemberNames_SupplyChain(t *testing.T) {
	src := t.TempDir()
	writeTree(t, src)
	archive, _, code := runCmd(t, nil, "archive", src)
	if code != 0 {
		t.Fatal("archive failed")
	}
	tr := tar.NewReader(strings.NewReader(archive))
	var names []string
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		names = append(names, h.Name)
	}
	if names[0] != "./" || !slices.Contains(names, "./a.object") || !slices.Contains(names, "./sub/") {
		t.Errorf("member names = %v", names)
	}
	if tarBin, err := exec.LookPath("tar"); err == nil {
		cmd := exec.Command(tarBin, "-tf", "-")
		cmd.Stdin = strings.NewReader(archive)
		if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "./sub/deep/c") {
			t.Errorf("tar -t: %v %s", err, out)
		}
	}
}

func tarOf(t *testing.T, hdrs ...*tar.Header) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, h := range hdrs {
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Size > 0 {
			_, _ = tw.Write(bytes.Repeat([]byte("x"), int(h.Size)))
		}
	}
	_ = tw.Close()
	return b.Bytes()
}

func TestExtractRefusesEscapes_SupplyChain(t *testing.T) {
	outside := t.TempDir()
	for name, archive := range map[string][]byte{
		"dotdot":   tarOf(t, &tar.Header{Name: "../evil", Typeflag: tar.TypeReg, Mode: 0o600, Size: 1}),
		"absolute": tarOf(t, &tar.Header{Name: filepath.Join(outside, "evil"), Typeflag: tar.TypeReg, Mode: 0o600, Size: 1}),
		"through symlink": tarOf(t,
			&tar.Header{Name: "./out", Typeflag: tar.TypeSymlink, Linkname: outside},
			&tar.Header{Name: "./out/evil", Typeflag: tar.TypeReg, Mode: 0o600, Size: 1}),
		"hard link": tarOf(t, &tar.Header{Name: "./h", Typeflag: tar.TypeLink, Linkname: "../../etc/passwd"}),
	} {
		t.Run(name, func(t *testing.T) {
			dst := t.TempDir()
			if _, _, code := runCmd(t, archive, "extract", dst); code == 0 {
				t.Error("extract succeeded, want a refusal")
			}
			if _, err := os.Stat(filepath.Join(outside, "evil")); err == nil {
				t.Error("a file was written outside the target directory")
			}
		})
	}
}

func TestExtractReadOnlyDirectory_SupplyChain(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	dst := t.TempDir()
	archive := tarOf(t,
		&tar.Header{Name: "./", Typeflag: tar.TypeDir, Mode: 0o755},
		&tar.Header{Name: "./ro/", Typeflag: tar.TypeDir, Mode: 0o500},
		&tar.Header{Name: "./ro/f", Typeflag: tar.TypeReg, Mode: 0o400, Size: 3})
	if _, stderr, code := runCmd(t, archive, "extract", dst); code != 0 {
		t.Fatalf("extract: %s", stderr)
	}
	fi, err := os.Stat(filepath.Join(dst, "ro"))
	if err != nil || fi.Mode().Perm() != 0o500 {
		t.Errorf("ro: %v %v", fi, err)
	}
	_ = os.Chmod(filepath.Join(dst, "ro"), 0o700) // let t.TempDir clean up
}

func TestWaitTCP_SupplyChain(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	if out, stderr, code := runCmd(t, nil, "wait-tcp", "-timeout", "5s", ln.Addr().String()); code != 0 || !strings.Contains(out, "reachable") {
		t.Errorf("wait-tcp on a listener: %d %s %s", code, out, stderr)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	start := time.Now()
	if _, _, code := runCmd(t, nil, "wait-tcp", "-timeout", "1s", "-interval", "100ms", addr); code != 1 {
		t.Errorf("wait-tcp on a closed port: status %d, want 1", code)
	}
	if time.Since(start) > 10*time.Second {
		t.Error("wait-tcp did not honour its timeout")
	}
}

func TestTCPProbe_SupplyChain(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	open := ln.Addr().String()
	defer func() { _ = ln.Close() }()
	closedLn, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := closedLn.Addr().String()
	_ = closedLn.Close()
	out, _, code := runCmd(t, nil, "tcp-probe", "-timeout", "2s", open, closed, "no-such-host.invalid:1")
	want := "REACHABLE " + open + "\nblocked " + closed + "\nDNS FAILED no-such-host.invalid\n"
	if code != 0 || out != want {
		t.Errorf("tcp-probe = %d %q, want 0 %q", code, out, want)
	}
	if _, _, code := runCmd(t, nil, "tcp-probe", "-require-blocked", closed); code != 0 {
		t.Errorf("-require-blocked with every target blocked: status %d", code)
	}
	if _, _, code := runCmd(t, nil, "tcp-probe", "-require-blocked", open); code != 1 {
		t.Errorf("-require-blocked with a reachable target: status %d, want 1", code)
	}
}

func TestHTTPGet_SupplyChain(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"issuer":"x"}`)
	}))
	defer srv.Close()
	out, stderr, code := runCmd(t, nil, "http-get", srv.URL+"/.well-known/openid-configuration")
	if code != 0 {
		t.Fatalf("http-get: %s", stderr)
	}
	first, body, _ := strings.Cut(out, "\r\n\r\n")
	if !strings.Contains(first, " 200") || body != `{"issuer":"x"}` {
		t.Errorf("output = %q", out)
	}
	if _, _, code := runCmd(t, nil, "http-get", "https://example.invalid/"); code == 0 {
		t.Error("https URL accepted, want only http://")
	}
}

func TestCatSleepUsage_SupplyChain(t *testing.T) {
	f := filepath.Join(t.TempDir(), "f")
	_ = os.WriteFile(f, []byte("content"), 0o600)
	if out, _, code := runCmd(t, nil, "cat", f); code != 0 || out != "content" {
		t.Errorf("cat = %q %d", out, code)
	}
	if _, _, code := runCmd(t, nil, "sleep", "0"); code != 0 {
		t.Error("sleep 0 failed")
	}
	for _, args := range [][]string{{}, {"sh"}, {"sleep"}, {"sleep", "-1"}, {"extract"}, {"archive"}, {"wait-tcp"}} {
		if _, _, code := runCmd(t, nil, args...); code != 2 {
			t.Errorf("%v: status %d, want 2", args, code)
		}
	}
}

// TestTokenInitIdempotent_SupplyChain builds the PKCS#11 variant and runs
// token-init twice against a throwaway SoftHSM2 token directory: the first
// run creates the token, the second finds it (the chart's init container
// runs on every pod start). It skips without SoftHSM2 or a C compiler.
func TestTokenInitIdempotent_SupplyChain(t *testing.T) {
	module := os.Getenv("SOFTHSM2_MODULE")
	for _, m := range []string{"/usr/lib/softhsm/libsofthsm2.so", "/usr/lib/" + runtime.GOARCH + "-linux-gnu/softhsm/libsofthsm2.so", "/opt/homebrew/lib/softhsm/libsofthsm2.so"} {
		if module != "" {
			break
		}
		if _, err := os.Stat(m); err == nil {
			module = m
		}
	}
	if module == "" {
		t.Skip("SoftHSM2 not installed")
	}
	if _, err := exec.LookPath("gcc"); err != nil {
		t.Skip("no C compiler for the PKCS#11 build")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "zeroray-tools")
	build := exec.Command("go", "build", "-tags", "pkcs11", "-o", bin, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=1")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	tokens := filepath.Join(dir, "tokens")
	_ = os.Mkdir(tokens, 0o700)
	conf := filepath.Join(dir, "softhsm2.conf")
	_ = os.WriteFile(conf, []byte("directories.tokendir = "+tokens+"\nobjectstore.backend = file\nlog.level = ERROR\n"), 0o600)
	pin, so := filepath.Join(dir, "pin"), filepath.Join(dir, "so-pin")
	_ = os.WriteFile(pin, []byte("test-user-pin\n"), 0o600)
	_ = os.WriteFile(so, []byte("test-so-pin"), 0o600)
	for i, want := range []string{"token zeroray initialized", "token zeroray already initialized"} {
		cmd := exec.Command(bin, "token-init", "-module", module, "-label", "zeroray", "-pin-file", pin, "-so-pin-file", so)
		cmd.Env = append(os.Environ(), "SOFTHSM2_CONF="+conf)
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), want) {
			t.Fatalf("run %d: %v %s, want %q", i+1, err, out, want)
		}
	}
	entries, _ := os.ReadDir(tokens)
	if len(entries) != 1 {
		t.Errorf("%d token directories, want exactly 1", len(entries))
	}
	// The PIN on standard input, used for both PINs (deploy/ci/k3d-ha.sh).
	cmd := exec.Command(bin, "token-init", "-module", module, "-label", "second", "-pin-file", "-", "-so-pin-file", "-")
	cmd.Env = append(os.Environ(), "SOFTHSM2_CONF="+conf)
	cmd.Stdin = strings.NewReader("stdin-pin\n")
	if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "token second initialized") {
		t.Fatalf("PIN on stdin: %v %s", err, out)
	}
	if util, err := exec.LookPath("softhsm2-util"); err == nil {
		cmd := exec.Command(util, "--show-slots")
		cmd.Env = append(os.Environ(), "SOFTHSM2_CONF="+conf)
		out, _ := cmd.CombinedOutput()
		if !strings.Contains(string(out), "User PIN init.:   yes") && !strings.Contains(string(out), "CKF_USER_PIN_INITIALIZED") {
			t.Errorf("user PIN not initialized:\n%s", out)
		}
	}
}
