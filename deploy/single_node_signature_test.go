package deploy_test

// Tests of the release signature check of the single-node quick install
// (issue #257, ADR-0079; NFR-OPS-01): get.sh verifies the Sigstore bundle of
// the release's SHA256SUMS with cosign before it unpacks or runs anything,
// checks the bundle archive against the verified list, and install.sh checks
// the same again when the release files are next to the unpacked bundle.
// cosign, curl, id and uname are stubs: no network, no Sigstore and nothing
// on the host is touched.

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

const (
	sigTestVersion = "0.9.0"
	sigTestName    = "zeroray-0.9.0-linux-amd64"
)

// cosignStub logs its arguments and answers "version" with STUB_COSIGN_VERSION
// (default v3.1.6); verify-blob succeeds when STUB_COSIGN=ok and fails
// otherwise, like cosign does for a wrong identity or a broken bundle.
const cosignStub = `#!/bin/sh
if [ "$1" = version ]; then echo "GitVersion:    ${STUB_COSIGN_VERSION:-v3.1.6}"; exit 0; fi
echo "cosign $*" >> "$STUB_LOG"
if [ "${STUB_COSIGN:-ok}" = ok ]; then echo "Verified OK" >&2; exit 0; fi
echo "Error: no matching CertificateIdentity found" >&2
exit 1
`

// curlStub serves the release assets from $STUB_RELEASE and the cosign
// download from $STUB_COSIGN_DOWNLOAD (default: the cosign stub); anything
// else is a 404 (exit 22).
const curlStub = `#!/bin/sh
out=""; url=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out=$2; shift ;;
    https://*) url=$1 ;;
  esac
  shift
done
echo "curl $url" >> "$STUB_LOG"
case "$url" in
  https://github.com/zerorayhq/zeroray/releases/download/v0.9.0/*|https://github.com/zerorayhq/zeroray/releases/download/v0.1.0/*) src=$STUB_RELEASE/${url##*/} ;;
  https://github.com/sigstore/cosign/releases/download/*) src=${STUB_COSIGN_DOWNLOAD:-$TEST_DIR/cosign-stub} ;;
  *) exit 22 ;;
esac
[ -f "$src" ] || exit 22
if [ -n "$out" ]; then cp "$src" "$out"; else cat "$src"; fi
`

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func writeFile(t *testing.T, path string, body string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
}

// fakeRelease writes a release directory: a bundle archive whose install.sh
// only reports how it was started, its .sha256, SHA256SUMS listing them and
// a placeholder Sigstore bundle. It returns the directory.
func fakeRelease(t *testing.T, dir string) string {
	t.Helper()
	rel := filepath.Join(dir, "release")
	src := filepath.Join(dir, "src", sigTestName)
	writeFile(t, filepath.Join(src, "install.sh"),
		"#!/bin/sh\necho \"INSTALL RAN cosign=[$COSIGN] skip=[$ZERORAY_SKIP_SIGNATURE] pwd=$(pwd)\"\n", 0o755)
	writeFile(t, filepath.Join(src, "VERSION"), sigTestVersion+"\n", 0o644)
	installSum, _ := os.ReadFile(filepath.Join(src, "install.sh"))
	versionSum, _ := os.ReadFile(filepath.Join(src, "VERSION"))
	writeFile(t, filepath.Join(src, "SHA256SUMS"),
		sha256Hex(installSum)+"  install.sh\n"+sha256Hex(versionSum)+"  VERSION\n", 0o644)
	if err := os.MkdirAll(rel, 0o755); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(rel, sigTestName+".tar.gz")
	if out, err := exec.Command("tar", "-czf", archive, "-C", filepath.Dir(src), sigTestName).CombinedOutput(); err != nil {
		t.Fatalf("tar: %v\n%s", err, out)
	}
	b, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(rel, sigTestName+".tar.gz.sha256"), sha256Hex(b)+"  "+sigTestName+".tar.gz\n", 0o644)
	writeFile(t, filepath.Join(rel, "SHA256SUMS"),
		strings.Repeat("0", 64)+"  supply-chain.tar.gz\n"+sha256Hex(b)+"  "+sigTestName+".tar.gz\n", 0o644)
	writeFile(t, filepath.Join(rel, "SHA256SUMS.sigstore.json"), "{\"mediaType\":\"application/vnd.dev.sigstore.bundle.v0.3+json\"}\n", 0o644)
	return rel
}

type getRun struct {
	out, calls, workdir string
	err                 error
}

func (r getRun) has(t *testing.T, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(r.out+r.calls, w) {
			t.Errorf("output and calls lack %q", w)
		}
	}
}

func (r getRun) lacks(t *testing.T, unwanted ...string) {
	t.Helper()
	for _, u := range unwanted {
		if strings.Contains(r.out+r.calls, u) {
			t.Errorf("output or calls contain %q", u)
		}
	}
}

// failedBeforeUnpack: the script failed, and neither unpacked the bundle nor
// ran its installer.
func (r getRun) failedBeforeUnpack(t *testing.T, why string) {
	t.Helper()
	if r.err == nil {
		t.Fatalf("get.sh succeeded, want a failure: %s", why)
	}
	r.has(t, "zeroray-get: FAIL: ", why)
	r.lacks(t, "INSTALL RAN")
	if _, err := os.Stat(filepath.Join(r.workdir, sigTestName)); err == nil {
		t.Errorf("the bundle was unpacked although the check failed")
	}
}

func needBash(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the installer runs on Linux")
	}
	for _, tool := range []string{"bash", "tar", "sha256sum"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not found")
		}
	}
}

// runGet runs get.sh (or, with a snippet, sources it and runs the snippet)
// with the stubs first on PATH. cosignOnPath puts the cosign stub on PATH;
// without it only COSIGN or the download can provide cosign.
func runGet(t *testing.T, cosignOnPath bool, mutate func(rel string), snippet string, env ...string) getRun {
	t.Helper()
	return runGetScript(t, filepath.Join(repoRoot(t), "deploy/single-node/get.sh"), cosignOnPath, mutate, snippet, env...)
}

// runGetScript is runGet with another copy of get.sh, such as the stamped
// release asset.
func runGetScript(t *testing.T, script string, cosignOnPath bool, mutate func(rel string), snippet string, env ...string) getRun {
	t.Helper()
	needBash(t)
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	stubs := map[string]string{
		"curl":  curlStub,
		"id":    "#!/bin/sh\necho 0\n",
		"uname": "#!/bin/sh\necho x86_64\n",
	}
	if cosignOnPath {
		stubs["cosign"] = cosignStub
	}
	for name, body := range stubs {
		writeFile(t, filepath.Join(bin, name), body, 0o755)
	}
	writeFile(t, filepath.Join(dir, "cosign-stub"), cosignStub, 0o755)
	rel := fakeRelease(t, dir)
	if mutate != nil {
		mutate(rel)
	}
	workdir := filepath.Join(dir, "opt")
	if err := os.MkdirAll(filepath.Join(dir, "tmp"), 0o755); err != nil {
		t.Fatal(err)
	}
	var cmd *exec.Cmd
	if snippet == "" {
		cmd = exec.Command("bash", script)
	} else {
		cmd = exec.Command("bash", "-c", "source \"$SCRIPT\"\n"+snippet)
	}
	stubLog := filepath.Join(dir, "calls.log")
	cmd.Env = append([]string{
		"PATH=" + bin + ":/usr/bin:/bin",
		"HOME=" + dir,
		"SCRIPT=" + script,
		"TEST_DIR=" + dir,
		"TMPDIR=" + filepath.Join(dir, "tmp"),
		"DOMAIN=zeroray.example.com",
		"VERSION=v" + sigTestVersion,
		"WORKDIR=" + workdir,
		"STUB_RELEASE=" + rel,
		"STUB_LOG=" + stubLog,
	}, env...)
	out, err := cmd.CombinedOutput()
	t.Logf("%v\n%s", err, out)
	calls, _ := os.ReadFile(stubLog)
	t.Logf("calls:\n%s", calls)
	return getRun{out: string(out), calls: string(calls), workdir: workdir, err: err}
}

// TestSingleNodeGetVerifiesSignature_NFR_OPS_01: the signature check comes
// first, with the release workflow's identity for the requested tag, and a
// failure, a missing Sigstore bundle or a bundle archive that the signed list
// does not cover stops the script before anything is unpacked or run.
func TestSingleNodeGetVerifiesSignature_NFR_OPS_01(t *testing.T) {
	identity := `--certificate-identity-regexp ^https://github\.com/zerorayhq/zeroray/\.github/workflows/release\.yml@refs/tags/v0\.9\.0$`
	t.Run("valid signature: verified, then unpacked and installed", func(t *testing.T) {
		r := runGet(t, true, nil, "")
		if r.err != nil {
			t.Fatalf("get.sh failed: %v", r.err)
		}
		r.has(t,
			"cosign verify-blob "+identity+" --certificate-oidc-issuer https://token.actions.githubusercontent.com --bundle SHA256SUMS.sigstore.json SHA256SUMS",
			"matches the signed SHA256SUMS",
			"INSTALL RAN cosign=["+filepath.Join(filepath.Dir(r.workdir), "bin", "cosign")+"] skip=[]",
		)
		r.lacks(t, "WARNING", "curl https://api.github.com", "sigstore/cosign/releases")
		// The signature is checked before the archive is even downloaded.
		iv, ia := strings.Index(r.calls, "cosign verify-blob"), strings.Index(r.calls, "curl https://github.com/zerorayhq/zeroray/releases/download/v0.9.0/"+sigTestName+".tar.gz")
		if iv < 0 || ia < 0 || iv > ia {
			t.Errorf("the archive was downloaded before the signature check")
		}
	})
	t.Run("offline trusted root is passed to cosign", func(t *testing.T) {
		r := runGet(t, true, nil, "", "COSIGN_TRUSTED_ROOT=/srv/trusted_root.json")
		if r.err != nil {
			t.Fatalf("get.sh failed: %v", r.err)
		}
		r.has(t, "--bundle SHA256SUMS.sigstore.json --trusted-root /srv/trusted_root.json SHA256SUMS")
	})
	t.Run("signature fails", func(t *testing.T) {
		r := runGet(t, true, nil, "", "STUB_COSIGN=fail")
		r.failedBeforeUnpack(t, "has no valid signature of ZeroRay's release workflow")
		r.has(t, "no matching CertificateIdentity found", "COSIGN_TRUSTED_ROOT")
	})
	t.Run("missing signature file", func(t *testing.T) {
		r := runGet(t, true, func(rel string) { _ = os.Remove(filepath.Join(rel, "SHA256SUMS.sigstore.json")) }, "")
		r.failedBeforeUnpack(t, "cannot download SHA256SUMS.sigstore.json of release v0.9.0")
		r.lacks(t, "cosign verify-blob")
	})
	t.Run("archive not covered by the signed SHA256SUMS", func(t *testing.T) {
		r := runGet(t, true, func(rel string) {
			writeFile(t, filepath.Join(rel, "SHA256SUMS"), strings.Repeat("1", 64)+"  supply-chain.tar.gz\n", 0o644)
		}, "")
		r.failedBeforeUnpack(t, "the signed SHA256SUMS of v0.9.0 does not list "+sigTestName+".tar.gz exactly once")
	})
	t.Run("archive altered after signing", func(t *testing.T) {
		r := runGet(t, true, func(rel string) {
			writeFile(t, filepath.Join(rel, sigTestName+".tar.gz"), "not the signed archive", 0o644)
		}, "")
		r.failedBeforeUnpack(t, "does not match the sha256 in the signed SHA256SUMS")
	})
	t.Run("stale files of an earlier run do not count", func(t *testing.T) {
		r := runGet(t, true, func(rel string) { _ = os.Remove(filepath.Join(rel, "SHA256SUMS.sigstore.json")) },
			`mkdir -p "$WORKDIR"; echo '{}' > "$WORKDIR/SHA256SUMS.sigstore.json"; main`)
		r.failedBeforeUnpack(t, "cannot download SHA256SUMS.sigstore.json")
	})
	t.Run("an earlier unpacked directory is replaced, not merged", func(t *testing.T) {
		r := runGet(t, true, nil, `mkdir -p "$WORKDIR/`+sigTestName+`"; echo planted > "$WORKDIR/`+sigTestName+`/stale"; main`)
		if r.err != nil {
			t.Fatalf("get.sh failed: %v", r.err)
		}
		r.has(t, "INSTALL RAN")
		if _, err := os.Stat(filepath.Join(r.workdir, sigTestName, "stale")); err == nil {
			t.Errorf("a file of an earlier run survived the unpacking")
		}
	})
	t.Run("release signed from main with another SHA256SUMS", func(t *testing.T) {
		// ADR-0079, amendment of 2026-12-23 (issue #353): the run on main is
		// accepted for v0.1.0, so its SHA256SUMS is pinned; a list signed
		// later from main and uploaded in place of the original is refused.
		r := runGet(t, true, nil, "", "VERSION=v0.1.0")
		r.failedBeforeUnpack(t, "SHA256SUMS of v0.1.0 is not the one this release published")
		r.has(t, "cosign verify-blob")
	})
	t.Run("version that is not a release tag", func(t *testing.T) {
		r := runGet(t, true, nil, "", "VERSION=main")
		r.failedBeforeUnpack(t, "VERSION main is not a release tag")
	})
}

// TestSingleNodeGetCosignDownload_NFR_OPS_01: without a cosign of the pinned
// version, get.sh downloads the released binary into a temporary directory,
// uses it only if it has the pinned sha256, and deletes it at the end.
func TestSingleNodeGetCosignDownload_NFR_OPS_01(t *testing.T) {
	tmpEmpty := func(t *testing.T, r getRun) {
		t.Helper()
		left, _ := os.ReadDir(filepath.Join(filepath.Dir(r.workdir), "tmp"))
		if len(left) != 0 {
			t.Errorf("the temporary directory with cosign was not removed: %v", left)
		}
	}
	t.Run("pinned sha256 matches: used from the temporary directory, then removed", func(t *testing.T) {
		// The real pin cannot match a stub, so the test pins the stub.
		r := runGet(t, false, nil, `COSIGN_SHA256_amd64=$(sha256sum "$TEST_DIR/cosign-stub" | cut -d' ' -f1); main`)
		if r.err != nil {
			t.Fatalf("get.sh failed: %v", r.err)
		}
		r.has(t, "curl https://github.com/sigstore/cosign/releases/download/v3.1.6/cosign-linux-amd64",
			"cosign verify-blob", "INSTALL RAN cosign=["+filepath.Join(filepath.Dir(r.workdir), "tmp"))
		tmpEmpty(t, r)
	})
	t.Run("another cosign version on PATH is not used", func(t *testing.T) {
		r := runGet(t, true, nil, `COSIGN_SHA256_amd64=$(sha256sum "$TEST_DIR/cosign-stub" | cut -d' ' -f1); main`,
			"STUB_COSIGN_VERSION=v2.4.1")
		if r.err != nil {
			t.Fatalf("get.sh failed: %v", r.err)
		}
		r.has(t, "downloading cosign v3.1.6", "INSTALL RAN cosign=["+filepath.Join(filepath.Dir(r.workdir), "tmp"))
	})
	t.Run("download with another sha256 is refused", func(t *testing.T) {
		r := runGet(t, false, nil, "")
		r.failedBeforeUnpack(t, "the downloaded cosign v3.1.6 does not have the pinned sha256 318a99ad")
		r.lacks(t, "cosign verify-blob")
		tmpEmpty(t, r)
	})
	t.Run("no download", func(t *testing.T) {
		r := runGet(t, false, nil, "", "STUB_COSIGN_DOWNLOAD=/nonexistent")
		r.failedBeforeUnpack(t, "cannot download cosign v3.1.6")
	})
}

// TestSingleNodeGetSkipSignature_NFR_OPS_01: the explicit opt-out for
// installs without access to the signature skips cosign, still checks the
// archive against the (unsigned) SHA256SUMS and warns loudly, also through
// the installer.
func TestSingleNodeGetSkipSignature_NFR_OPS_01(t *testing.T) {
	t.Run("opt-out warns and installs", func(t *testing.T) {
		r := runGet(t, false, func(rel string) { _ = os.Remove(filepath.Join(rel, "SHA256SUMS.sigstore.json")) }, "",
			"ZERORAY_SKIP_SIGNATURE=1")
		if r.err != nil {
			t.Fatalf("get.sh failed: %v", r.err)
		}
		r.has(t, "WARNING: ZERORAY_SKIP_SIGNATURE=1: the signature of SHA256SUMS is NOT checked",
			"verify.sh --sums", "matches the unsigned SHA256SUMS", "INSTALL RAN cosign=[] skip=[1]")
		r.lacks(t, "cosign verify-blob", "sigstore.json", "sigstore/cosign/releases")
		if n := strings.Count(r.out, "is NOT checked"); n < 2 {
			t.Errorf("the warning is printed %d times, want before the download and before the install", n)
		}
	})
	t.Run("opt-out still checks the archive", func(t *testing.T) {
		r := runGet(t, false, func(rel string) {
			writeFile(t, filepath.Join(rel, sigTestName+".tar.gz"), "altered", 0o644)
		}, "", "ZERORAY_SKIP_SIGNATURE=1")
		r.failedBeforeUnpack(t, "does not match the sha256 in the unsigned SHA256SUMS")
	})
	t.Run("other values are refused", func(t *testing.T) {
		r := runGet(t, true, nil, "", "ZERORAY_SKIP_SIGNATURE=yes")
		r.failedBeforeUnpack(t, `ZERORAY_SKIP_SIGNATURE must be 1, 0 or empty, not "yes"`)
		r.lacks(t, "curl ")
	})
	t.Run("0 is off", func(t *testing.T) {
		r := runGet(t, true, nil, "", "ZERORAY_SKIP_SIGNATURE=0")
		if r.err != nil {
			t.Fatalf("get.sh failed: %v", r.err)
		}
		r.has(t, "cosign verify-blob")
		r.lacks(t, "WARNING")
	})
}

// TestSingleNodeGetReleaseAsset_NFR_OPS_01 (issue #286): stamp-get.sh writes
// the get.sh that a release attaches, with GET_RELEASE set to that release.
// Without VERSION it installs that release, not the latest one; VERSION
// still picks another. The repository copy stays unstamped.
func TestSingleNodeGetReleaseAsset_NFR_OPS_01(t *testing.T) {
	needBash(t)
	root := repoRoot(t)
	stamped := filepath.Join(t.TempDir(), "get.sh")
	if out, err := exec.Command(filepath.Join(root, "deploy/single-node/stamp-get.sh"), sigTestVersion, stamped).CombinedOutput(); err != nil {
		t.Fatalf("stamp-get.sh: %v\n%s", err, out)
	}
	b, err := os.ReadFile(stamped)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "\nGET_RELEASE=v"+sigTestVersion+"\n") {
		t.Fatalf("the stamped get.sh does not set GET_RELEASE=v%s", sigTestVersion)
	}
	src, err := os.ReadFile(filepath.Join(root, "deploy/single-node/get.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(src), "\nGET_RELEASE=\n") != 1 {
		t.Error("deploy/single-node/get.sh must hold the unstamped line GET_RELEASE= exactly once")
	}
	if fi, err := os.Stat(stamped); err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("the stamped get.sh is not mode 0755: %v %v", fi, err)
	}
	for _, bad := range []string{"latest", "v1.0", "1.0.0/x", ""} {
		if err := exec.Command(filepath.Join(root, "deploy/single-node/stamp-get.sh"), bad, filepath.Join(t.TempDir(), "x")).Run(); err == nil {
			t.Errorf("stamp-get.sh accepted version %q", bad)
		}
	}

	t.Run("without VERSION the asset installs its own release", func(t *testing.T) {
		r := runGetScript(t, stamped, true, nil, "", "VERSION=")
		if r.err != nil {
			t.Fatalf("get.sh failed: %v", r.err)
		}
		r.has(t, "installing v"+sigTestVersion+", the release this get.sh belongs to",
			"curl https://github.com/zerorayhq/zeroray/releases/download/v"+sigTestVersion+"/SHA256SUMS",
			"matches the signed SHA256SUMS")
		r.lacks(t, "curl https://api.github.com")
	})
	t.Run("VERSION overrides the stamped release", func(t *testing.T) {
		r := runGetScript(t, stamped, true, nil, "", "VERSION=v0.8.0")
		if r.err == nil {
			t.Fatal("get.sh succeeded for a release the fake does not serve")
		}
		r.has(t, "curl https://github.com/zerorayhq/zeroray/releases/download/v0.8.0/SHA256SUMS")
		r.lacks(t, "the release this get.sh belongs to")
	})
	t.Run("the repository copy looks up the latest release", func(t *testing.T) {
		r := runGet(t, true, nil, "", "VERSION=")
		r.has(t, "curl https://api.github.com/repos/zerorayhq/zeroray/releases/latest")
		r.lacks(t, "the release this get.sh belongs to")
	})
}

// sigInstall unpacks the fake release's archive next to its files, as get.sh
// does, and runs verify_release_signature of the sourced install.sh from the
// unpacked bundle (a copy of install.sh there, so HERE is the bundle).
func sigInstall(t *testing.T, mutate func(rel, bundle string), env ...string) getRun {
	t.Helper()
	needBash(t)
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	writeFile(t, filepath.Join(bin, "cosign"), cosignStub, 0o755)
	writeFile(t, filepath.Join(dir, "cosign-stub"), cosignStub, 0o755)
	rel := fakeRelease(t, dir)
	if out, err := exec.Command("tar", "-xzf", filepath.Join(rel, sigTestName+".tar.gz"), "-C", rel).CombinedOutput(); err != nil {
		t.Fatalf("tar: %v\n%s", err, out)
	}
	bundle := filepath.Join(rel, sigTestName)
	installer, err := os.ReadFile(filepath.Join(repoRoot(t), "deploy/single-node/install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(bundle, "install.sh"), string(installer), 0o755)
	if mutate != nil {
		mutate(rel, bundle)
	}
	stubLog := filepath.Join(dir, "calls.log")
	// PRE: shell assignments made after sourcing, as the settings block of
	// install.sh would otherwise reset them.
	cmd := exec.Command("bash", "-c", `source "$SCRIPT"
eval "${PRE:-}"
verify_release_signature && echo "VERIFY PASSED"`)
	cmd.Env = append([]string{
		"PATH=" + bin + ":/usr/bin:/bin",
		"HOME=" + dir,
		"SCRIPT=" + filepath.Join(bundle, "install.sh"),
		"TEST_DIR=" + dir,
		"STUB_LOG=" + stubLog,
	}, env...)
	out, err := cmd.CombinedOutput()
	t.Logf("%v\n%s", err, out)
	calls, _ := os.ReadFile(stubLog)
	return getRun{out: string(out), calls: string(calls), err: err}
}

// TestSingleNodeInstallVerifiesSignature_NFR_OPS_01: install.sh repeats the
// check when the release files are next to the unpacked bundle, and ties the
// unpacked files to the signed archive through the archive's SHA256SUMS.
func TestSingleNodeInstallVerifiesSignature_NFR_OPS_01(t *testing.T) {
	passed := func(t *testing.T, r getRun) {
		t.Helper()
		if r.err != nil || !strings.Contains(r.out, "VERIFY PASSED") {
			t.Fatalf("verify_release_signature failed: %v", r.err)
		}
	}
	refused := func(t *testing.T, r getRun, why string) {
		t.Helper()
		if r.err == nil || strings.Contains(r.out, "VERIFY PASSED") {
			t.Fatalf("verify_release_signature passed, want a failure: %s", why)
		}
		r.has(t, "zeroray-install: FAIL: ", why)
	}
	t.Run("valid signature", func(t *testing.T) {
		r := sigInstall(t, nil)
		passed(t, r)
		r.has(t, `cosign verify-blob --certificate-identity-regexp ^https://github\.com/zerorayhq/zeroray/\.github/workflows/release\.yml@refs/tags/v0\.9\.0$ --certificate-oidc-issuer https://token.actions.githubusercontent.com --bundle `,
			"release signature of the bundle verified")
	})
	t.Run("signature fails", func(t *testing.T) {
		refused(t, sigInstall(t, nil, "STUB_COSIGN=fail"), "has no valid signature of ZeroRay's release workflow")
	})
	t.Run("COSIGN and the trusted root are passed on", func(t *testing.T) {
		// COSIGN wins over a cosign of another version on PATH.
		r := sigInstall(t, nil, "STUB_COSIGN_VERSION=v2.4.1", "COSIGN_TRUSTED_ROOT=/srv/trusted_root.json",
			`PRE=COSIGN=$TEST_DIR/cosign-stub`)
		passed(t, r)
		r.has(t, "--trusted-root /srv/trusted_root.json ")
	})
	t.Run("COSIGN that is not executable", func(t *testing.T) {
		refused(t, sigInstall(t, nil, "COSIGN=/nonexistent/cosign"), "COSIGN=/nonexistent/cosign is not an executable file")
	})
	t.Run("no cosign of the pinned version", func(t *testing.T) {
		refused(t, sigInstall(t, nil, "STUB_COSIGN_VERSION=v2.4.1"), "cosign v3.1.6 is needed to check the release signature")
	})
	t.Run("missing signature file: a note, no failure", func(t *testing.T) {
		r := sigInstall(t, func(rel, _ string) { _ = os.Remove(filepath.Join(rel, "SHA256SUMS.sigstore.json")) })
		passed(t, r)
		r.has(t, "NOTE: no SHA256SUMS.sigstore.json in", "is not checked here")
		r.lacks(t, "cosign verify-blob")
	})
	t.Run("signature file without the archive", func(t *testing.T) {
		refused(t, sigInstall(t, func(rel, _ string) { _ = os.Remove(filepath.Join(rel, sigTestName+".tar.gz")) }),
			"the bundle archive")
	})
	t.Run("unpacked files that are not the signed archive's", func(t *testing.T) {
		r := sigInstall(t, func(_, bundle string) {
			writeFile(t, filepath.Join(bundle, "SHA256SUMS"), strings.Repeat("2", 64)+"  install.sh\n", 0o644)
		})
		refused(t, r, "differs from the one in the signed archive")
	})
	t.Run("archive altered after signing", func(t *testing.T) {
		r := sigInstall(t, func(rel, _ string) {
			writeFile(t, filepath.Join(rel, sigTestName+".tar.gz"), "altered", 0o644)
		})
		refused(t, r, "does not match the sha256 in the signed SHA256SUMS")
	})
	t.Run("opt-out warns", func(t *testing.T) {
		r := sigInstall(t, nil, "ZERORAY_SKIP_SIGNATURE=1")
		passed(t, r)
		r.has(t, "WARNING: ZERORAY_SKIP_SIGNATURE=1: the release signature of this bundle is NOT checked")
		r.lacks(t, "cosign verify-blob")
	})
}

var shellAssign = regexp.MustCompile(`(?m)^(COSIGN_VERSION|COSIGN_SHA256_amd64|COSIGN_SHA256_arm64|OIDC_ISSUER)=(\S+)$`)

// TestSingleNodeSignaturePins_NFR_OPS_01: get.sh, install.sh and the
// supply-chain scripts pin the same cosign, get.sh and install.sh build the
// same identity, and every identity they accept is one the release policy
// (sign_plan.py) accepts. The documented one-liners fetch get.sh from a tag
// and install that tag.
func TestSingleNodeSignaturePins_NFR_OPS_01(t *testing.T) {
	root := repoRoot(t)
	read := func(p string) string {
		b, err := os.ReadFile(filepath.Join(root, p))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	pins := func(p string) map[string]string {
		m := map[string]string{}
		for _, g := range shellAssign.FindAllStringSubmatch(read(p), -1) {
			m[g[1]] = g[2]
		}
		return m
	}
	get, inst := pins("deploy/single-node/get.sh"), pins("deploy/single-node/install.sh")
	if len(get) != 4 {
		t.Fatalf("get.sh pins %v, want the cosign version, both sha256 values and the issuer", get)
	}
	for k, v := range get {
		if inst[k] != v {
			t.Errorf("install.sh has %s=%q, get.sh %q", k, inst[k], v)
		}
	}
	if !strings.Contains(read("deploy/supply-chain/tools.sh"), "\nCOSIGN_VERSION="+get["COSIGN_VERSION"]+"\n") {
		t.Errorf("deploy/supply-chain/tools.sh does not pin cosign %s", get["COSIGN_VERSION"])
	}

	needBash(t)
	policyFor := func(args ...string) string {
		out, err := exec.Command("python3", append([]string{filepath.Join(root, "deploy/supply-chain/sign_plan.py"), "policy", "--field", "identity-regexp"}, args...)...).Output()
		if err != nil {
			t.Skipf("python3 sign_plan.py: %v", err)
		}
		return strings.TrimSpace(string(out))
	}
	release := regexp.MustCompile(policyFor())
	const id = "https://github.com/zerorayhq/zeroray/.github/workflows/release.yml@refs/"
	// ADR-0079 amendment of 2026-12-23 (issue #353): new releases verify only
	// with their tag identity; the run on main is accepted for exactly the
	// releases that were signed from main, and only when that release is
	// the one being verified.
	legacy := map[string]bool{"v0.1.0-rc.3": true, "v0.1.0-rc.4": true, "v0.1.0": true}
	for _, version := range []string{"0.9.0-rc.1", "v0.9.0", "v0.1.0", "0.1.0-rc.3", "v0.1.0-rc.4", "v0.1.0-rc.5", "v0.1.1", "v1.0.0"} {
		tag := "v" + strings.TrimPrefix(version, "v")
		want := policyFor("--release", version)
		for _, script := range []string{"get.sh", "install.sh"} {
			out, err := exec.Command("bash", "-c", `source "$1" >/dev/null 2>&1; release_identity_regexp "$2"`, "-",
				filepath.Join(root, "deploy/single-node", script), version).Output()
			if err != nil {
				t.Fatalf("%s: %v", script, err)
			}
			if string(out) != want {
				t.Errorf("%s builds %q for %s, sign_plan.py policy --release %q", script, out, version, want)
			}
			re, err := regexp.Compile(string(out))
			if err != nil {
				t.Fatalf("%s builds %q: %v", script, out, err)
			}
			if !re.MatchString(id+"tags/"+tag) || !release.MatchString(id+"tags/"+tag) {
				t.Errorf("%s: the tag identity of %s must be accepted by %q and by the release policy", script, tag, out)
			}
			if got := re.MatchString(id + "heads/main"); got != legacy[tag] {
				t.Errorf("%s: %s accepts the run on main: %v, want %v (only the releases signed from main)", script, tag, got, legacy[tag])
			}
			for _, bad := range []string{id + "tags/" + tag + "0", id + "tags/" + strings.ReplaceAll(tag, ".", "x"), id + "heads/feature",
				id + "heads/main2", id + "tags/v0.9.9",
				"https://github.com/zerorayhq/zeroray/.github/workflows/ci.yml@refs/tags/" + tag,
				"https://github.com/someone/zeroray/.github/workflows/release.yml@refs/tags/" + tag} {
				if re.MatchString(bad) {
					t.Errorf("%s: %q accepts %q", script, out, bad)
				}
			}
		}
	}
	if release.MatchString(id + "heads/main") {
		t.Errorf("the release policy without --release accepts the run on main")
	}
	// The pinned SHA256SUMS digests of those releases agree too.
	for _, version := range []string{"v0.1.0", "v0.1.0-rc.3", "0.1.0-rc.4", "v0.9.0", "v1.0.0"} {
		pin, err := exec.Command("python3", filepath.Join(root, "deploy/supply-chain/sign_plan.py"), "policy",
			"--field", "legacy-sums-sha256", "--release", version).Output()
		if err != nil {
			t.Fatalf("sign_plan.py legacy-sums-sha256 %s: %v", version, err)
		}
		want := strings.TrimSpace(string(pin))
		for _, script := range []string{"get.sh", "install.sh"} {
			out, err := exec.Command("bash", "-c", `source "$1" >/dev/null 2>&1; legacy_sums_sha256 "$2"`, "-",
				filepath.Join(root, "deploy/single-node", script), version).Output()
			if err != nil {
				t.Fatalf("%s: %v", script, err)
			}
			if got := strings.TrimSpace(string(out)); got != want {
				t.Errorf("%s pins %q for %s, sign_plan.py %q", script, got, version, want)
			}
			if legacy[`v`+strings.TrimPrefix(version, "v")] != (want != "") {
				t.Errorf("%s: pin for %s is %q", script, version, want)
			}
		}
	}

	// The documented one-liners fetch get.sh from main (the current script with
	// the signature check) or from a release tag, and always name the release
	// to install (bumped after each release, ci/README.md), or fetch the
	// stamped release asset, which installs its own release (issue #286).
	oneLiner := regexp.MustCompile(`raw\.githubusercontent\.com/zerorayhq/zeroray/([^/]+)/deploy/single-node/get\.sh[^\n]*(?:\n[^\n]*)?`)
	explicit := regexp.MustCompile(`\bVERSION=(v[0-9]+\.[0-9]+\.[0-9]+)\b`)
	tag := regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)
	found := 0
	for _, doc := range []string{"README.md", "deploy/single-node/README.md", "deploy/single-node/get.sh", "website/index.html", "docs/operations/install.md"} {
		for _, m := range oneLiner.FindAllStringSubmatch(read(doc), -1) {
			found++
			ref := m[1]
			if ref != "main" && !tag.MatchString(ref) {
				t.Errorf("%s fetches get.sh from %q, neither main nor a release tag", doc, ref)
			}
			v := explicit.FindStringSubmatch(m[0])
			if v == nil {
				t.Errorf("%s: the one-liner does not name the release with VERSION=vX.Y.Z:\n%s", doc, m[0])
				continue
			}
			if ref != "main" && v[1] != ref {
				t.Errorf("%s: the one-liner fetches get.sh from %s but installs VERSION=%s", doc, ref, v[1])
			}
		}
	}
	asset := regexp.MustCompile(`github\.com/zerorayhq/zeroray/releases/(latest/download|download/(v[0-9]+\.[0-9]+\.[0-9]+))/get\.sh[^\n]*(?:\n[^\n]*)?`)
	for _, doc := range []string{"README.md", "deploy/single-node/README.md", "deploy/single-node/get.sh", "website/index.html", "docs/operations/install.md"} {
		for _, m := range asset.FindAllStringSubmatch(read(doc), -1) {
			found++
			// The asset installs its own release; a different VERSION in the
			// same command would contradict the URL.
			if v := explicit.FindStringSubmatch(m[0]); v != nil && (m[2] == "" || v[1] != m[2]) {
				t.Errorf("%s: the one-liner fetches the get.sh of %s but installs VERSION=%s:\n%s", doc, m[1], v[1], m[0])
			}
		}
	}
	if found < 4 {
		t.Errorf("found %d documented one-liners, want at least README.md, the guide, get.sh and the website", found)
	}
}
