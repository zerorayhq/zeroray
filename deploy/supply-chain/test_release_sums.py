"""Tests for release_sums.py and the release workflow's checksum step: one
SHA256SUMS over every GitHub release asset, signed keylessly (issue #226,
FR-CRT-03 supply chain, ADR-0079 amendment of 2026-12-05).

    python3 -m unittest discover -s deploy/supply-chain -p 'test_*.py'
"""

import io
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

import release_sums

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
VERSION = "0.1.0-rc.3"

# The assets of the v0.1.0-rc.3 GitHub release, whose SHA256SUMS listed only
# the four binaries (issue #226).
RC3_ASSETS = """image-scan-report.md
image-scan.tar.gz
SHA256SUMS
supply-chain.tar.gz
zeroray-0.1.0-rc.3-linux-amd64.tar.gz
zeroray-0.1.0-rc.3-linux-amd64.tar.gz.sha256
zeroray-0.1.0-rc.3-linux-arm64.tar.gz
zeroray-0.1.0-rc.3-linux-arm64.tar.gz.sha256
zeroray-0.1.0-rc.3.tgz
zeroray-dataplane-linux-amd64
zeroray-dataplane-linux-arm64
zeroray-ray-linux-amd64
zeroray-ray-linux-arm64""".split()


class ReleaseSumsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = os.path.join(self.tmp.name, "release")
        os.makedirs(self.dir)
        for name in release_sums.expected_assets(VERSION):
            with open(os.path.join(self.dir, name), "w") as fh:
                fh.write(f"content of {name}\n")

    def tearDown(self):
        self.tmp.cleanup()

    def listed(self):
        with open(os.path.join(self.dir, "SHA256SUMS")) as fh:
            return release_sums.parse(fh.read(), "SHA256SUMS")

    def sign(self):
        with open(os.path.join(self.dir, "SHA256SUMS.sigstore.json"), "w") as fh:
            fh.write("{}\n")

    def test_assets_are_every_rc3_asset_but_the_sums_plus_get_sh_and_operator_chart_FR_CRT_03_FR_ADM_08(self):
        # get.sh is attached from v1.0.0 on (issue #286); the operator chart
        # package since it is published on its own (issue #327, ADR-0085
        # decision 10).
        want = sorted([n for n in RC3_ASSETS if n != "SHA256SUMS"]
                      + ["get.sh", f"zeroray-operator-{VERSION}.tgz"])
        self.assertEqual(release_sums.expected_assets(VERSION), want)

    def test_bad_version_refused(self):
        for v in ("v0.1.0", "0.1", "", "0.1.0/x", "0.1.0 "):
            with self.assertRaises(release_sums.SumsError, msg=v):
                release_sums.expected_assets(v)

    def test_write_lists_every_asset_with_its_hash_FR_CRT_03(self):
        text = release_sums.write(self.dir, VERSION)
        listed = self.listed()
        self.assertEqual(sorted(listed), release_sums.expected_assets(VERSION))
        for name, h in listed.items():
            self.assertEqual(h, release_sums.sha256_file(os.path.join(self.dir, name)), name)
        self.assertNotIn("SHA256SUMS", listed)
        # Exactly sha256sum's format, sorted by name.
        lines = text.splitlines()
        self.assertEqual(lines, sorted(lines, key=lambda l: l.split("  ", 1)[1]))
        for l in lines:
            self.assertRegex(l, r"^[0-9a-f]{64}  [^ ]+$")

    def test_sha256sum_accepts_the_file(self):
        if not shutil.which("sha256sum"):
            self.skipTest("sha256sum not installed")
        release_sums.write(self.dir, VERSION)
        res = subprocess.run(["sha256sum", "-c", "--strict", "SHA256SUMS"], cwd=self.dir,
                             capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(res.stdout.count(": OK"), len(release_sums.expected_assets(VERSION)))

    def test_write_refuses_stray_file(self):
        for stray in ("push.log", "chart-ref.txt", "SHA256SUMS", "zeroray-0.1.0-rc.2.tgz"):
            path = os.path.join(self.dir, stray)
            with open(path, "w") as fh:
                fh.write("x\n")
            with self.assertRaisesRegex(release_sums.SumsError, f"not a release asset: {re.escape(stray)}"):
                release_sums.write(self.dir, VERSION)
            os.remove(path)
        self.assertFalse(os.path.exists(os.path.join(self.dir, "SHA256SUMS")))

    def test_write_refuses_missing_asset(self):
        for name in ("supply-chain.tar.gz", "zeroray-0.1.0-rc.3-linux-arm64.tar.gz", "zeroray-0.1.0-rc.3.tgz",
                     "zeroray-operator-0.1.0-rc.3.tgz", "image-scan-report.md"):
            path = os.path.join(self.dir, name)
            os.rename(path, path + ".away")
            try:
                with self.assertRaisesRegex(release_sums.SumsError, f"missing: {re.escape(name)}"):
                    release_sums.write(self.dir, VERSION)
            finally:
                os.rename(path + ".away", path)

    def test_write_refuses_directory(self):
        os.makedirs(os.path.join(self.dir, "supply-chain"))
        with self.assertRaisesRegex(release_sums.SumsError, "not a regular file"):
            release_sums.write(self.dir, VERSION)

    def test_check_passes_after_write_and_sign(self):
        release_sums.write(self.dir, VERSION)
        self.sign()
        self.assertEqual(release_sums.check(self.dir, VERSION), release_sums.expected_assets(VERSION))

    def test_check_refuses_unsigned_or_stray_upload(self):
        release_sums.write(self.dir, VERSION)
        with self.assertRaisesRegex(release_sums.SumsError, "missing: SHA256SUMS.sigstore.json"):
            release_sums.check(self.dir, VERSION)
        self.sign()
        with open(os.path.join(self.dir, "notes.md"), "w") as fh:
            fh.write("x\n")
        with self.assertRaisesRegex(release_sums.SumsError, "not a release asset: notes.md"):
            release_sums.check(self.dir, VERSION)

    def test_check_refuses_stray_or_missing_name_in_sums(self):
        release_sums.write(self.dir, VERSION)
        self.sign()
        path = os.path.join(self.dir, "SHA256SUMS")
        with open(path) as fh:
            original = fh.read()
        with open(path, "a") as fh:
            fh.write("0" * 64 + "  zeroray-controlplane-linux-amd64\n")
        with self.assertRaisesRegex(release_sums.SumsError, "not a release asset: zeroray-controlplane-linux-amd64"):
            release_sums.check(self.dir, VERSION)
        with open(path, "w") as fh:
            fh.write("".join(l for l in original.splitlines(True) if "image-scan.tar.gz" not in l))
        with self.assertRaisesRegex(release_sums.SumsError, "missing: image-scan.tar.gz"):
            release_sums.check(self.dir, VERSION)

    def test_check_refuses_changed_asset(self):
        release_sums.write(self.dir, VERSION)
        self.sign()
        with open(os.path.join(self.dir, "zeroray-ray-linux-arm64"), "a") as fh:
            fh.write("tampered\n")
        with self.assertRaisesRegex(release_sums.SumsError, "zeroray-ray-linux-arm64: sha256 .* differs"):
            release_sums.check(self.dir, VERSION)

    def test_parse_refuses_malformed_and_duplicate_lines(self):
        h = "a" * 64
        for text in ("", f"{h} x\n", f"{h}  ../x\n", f"{h}  dir/x\n", f"{h}  .\n", f"{h[:-1]}  x\n",
                     f"{h.upper()}  x\n", f"{h}  x y\n"):
            with self.assertRaises(release_sums.SumsError, msg=text):
                release_sums.parse(text, "S")
        with self.assertRaisesRegex(release_sums.SumsError, "listed twice"):
            release_sums.parse(f"{h}  x\n{h}  x\n", "S")
        self.assertEqual(release_sums.parse(f"{h} *x\n", "S"), {"x": h})

    def test_cli(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = release_sums.main(["assets", "--version", VERSION])
        self.assertEqual(rc, 0)
        self.assertEqual(out.getvalue().split(), release_sums.expected_assets(VERSION))
        os.remove(os.path.join(self.dir, "supply-chain.tar.gz"))
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = release_sums.main(["write", "--dir", self.dir, "--version", VERSION])
        self.assertEqual(rc, 1)
        self.assertIn("release sums: FAIL: ", err.getvalue())
        self.assertIn("missing: supply-chain.tar.gz", err.getvalue())


class ReleaseWorkflowTest(unittest.TestCase):
    """The release job publishes exactly what SHA256SUMS lists, and signs it (issue #226)."""

    @classmethod
    def setUpClass(cls):
        with open(os.path.join(REPO, ".github/workflows/release.yml"), encoding="utf-8") as fh:
            cls.wf = fh.read()

    def test_loops_match_the_asset_list(self):
        self.assertIn("for arch in " + " ".join(release_sums.ARCHES) + "; do\n            for b in "
                      + " ".join(release_sums.BINARIES) + "; do", self.wf)
        self.assertIn('-o "bin/dist/zeroray-$b-linux-$arch"', self.wf)
        self.assertIn('helm package deploy/helm/zeroray --version "$RELEASE_VERSION"', self.wf)
        # The operator chart takes its version from set-operator-chart-version.sh.
        self.assertIn("helm package deploy/helm/zeroray-operator -d bin/chart", self.wf)
        self.assertLess(self.wf.find("set-operator-chart-version.sh"),
                        self.wf.find("helm package deploy/helm/zeroray-operator"))
        self.assertIn("tar -czf bin/dist/supply-chain.tar.gz supply-chain", self.wf)
        self.assertIn("cp bin/image-scan/report.md bin/dist/image-scan-report.md", self.wf)
        self.assertIn("tar -czf bin/dist/image-scan.tar.gz", self.wf)
        self.assertIn('deploy/single-node/stamp-get.sh "$RELEASE_VERSION" bin/dist/get.sh', self.wf)
        bundles = re.search(r"for arch in ([a-z0-9 ]+); do\n\s+REGISTRY=", self.wf)
        self.assertIsNotNone(bundles)
        self.assertEqual(tuple(bundles.group(1).split()), release_sums.ARCHES)

    def test_sums_are_written_last_signed_verified_and_uploaded_alone_FR_CRT_03(self):
        wf = self.wf
        steps = ["tar -czf bin/dist/supply-chain.tar.gz",
                 'mv bin/dist/* "bin/chart/zeroray-$RELEASE_VERSION.tgz" '
                 '"bin/chart/zeroray-operator-$RELEASE_VERSION.tgz" bin/release/',
                 "release_sums.py write --dir bin/release",
                 "deploy/supply-chain/sign.sh --blob bin/release/SHA256SUMS",
                 'COSIGN_CERTIFICATE_IDENTITY="$GITHUB_SERVER_URL/$GITHUB_WORKFLOW_REF"',
                 "deploy/supply-chain/verify.sh --sums bin/release/SHA256SUMS",
                 "release_sums.py check --dir bin/release",
                 "gh release create"]
        pos = [wf.find(s) for s in steps]
        for s, p in zip(steps, pos):
            self.assertGreater(p, 0, s)
        self.assertEqual(pos, sorted(pos), "steps out of order")
        upload = wf[wf.find("gh release create"):]
        self.assertRegex(upload, r"\$flags \\\n\s+bin/release/\*\n")
        self.assertNotIn("bin/dist/*", upload)
        # No other step writes a SHA256SUMS (the old one covered the binaries only).
        self.assertNotRegex(wf, r"sha256sum [^\n]*> *SHA256SUMS")
        # Nothing is added to bin/dist after the move.
        self.assertNotIn("bin/dist", wf[pos[1] + len(steps[1]):])


if __name__ == "__main__":
    unittest.main()
