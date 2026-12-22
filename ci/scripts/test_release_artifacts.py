"""Tests for release_artifacts.py, the "Artifacts" section of the release notes
(ci/README.md "Releases", ADR-0079; specification section 8.4 "signed images").
"""

import io
import os
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import release_artifacts  # noqa: E402

REPO_ROOT = str(pathlib.Path(__file__).resolve().parents[2])

PREFIX = "ghcr.io/zerorayhq/zeroray"
IMAGES = ["controlplane", "dataplane", "ray", "acme-ca"]
IDENTITY = "https://github.com/zerorayhq/zeroray/.github/workflows/release.yml@refs/tags/v0.1.0"


def d(c):
    return "sha256:" + c * 64


SIGNED = [f"{PREFIX}/{n}@{d(c)}" for n, c in zip(IMAGES, "1234")] + [f"{PREFIX}/charts/zeroray@{d('c')}",
                                                                  f"{PREFIX}/charts/zeroray-operator@{d('e')}"]


class ReleaseArtifactsTest(unittest.TestCase):
    def section(self, **kw):
        args = dict(prefix=PREFIX, version="0.1.0", images=IMAGES, status="signed", signed=SIGNED,
                    identity=IDENTITY, scan_summary="passed: 0 critical")
        args.update(kw)
        return release_artifacts.section(**args)

    def test_signed_status_line_and_verify_command_supply_chain(self):
        text = self.section()
        self.assertNotIn("unsigned", text)
        self.assertIn("(signed: every image, the charts, and each SBOM and `images.txt` with a `.sigstore.json` "
                      "bundle)", text)
        self.assertIn("cosign verify-blob --bundle <file>.sigstore.json <file>", text)
        self.assertIn("a failed release run can leave other signed digests", text)
        self.assertNotIn("attestation", text)
        for n, c in zip(IMAGES, "1234"):
            self.assertIn(f"- `{PREFIX}/{n}:0.1.0` (linux/amd64, linux/arm64), index digest `{d(c)}`", text)
        self.assertIn(f"- Helm chart `oci://{PREFIX}/charts/zeroray` version 0.1.0, digest `{d('c')}`", text)
        self.assertIn(f"- Helm chart `oci://{PREFIX}/charts/zeroray-operator` version 0.1.0 (the Kubernetes "
                      f"operator on its own, also included in the zeroray chart), digest `{d('e')}`", text)
        self.assertIn(f"cosign verify {PREFIX}/controlplane@{d('1')} \\\n"
                      f"  --certificate-identity '{IDENTITY}' \\\n"
                      "  --certificate-oidc-issuer https://token.actions.githubusercontent.com\n", text)
        self.assertIn("blob/v0.1.0/docs/operations/install.md#verify-the-release-signatures", text)
        self.assertIn("passed: 0 critical", text)

    def test_signed_sha256sums_and_check_command_FR_CRT_03(self):
        # Issue #226: one signed SHA256SUMS over every release asset.
        text = self.section()
        self.assertIn("- `SHA256SUMS`: the sha256 of every release asset except its own Sigstore bundle", text)
        self.assertIn("cosign verify-blob --bundle SHA256SUMS.sigstore.json SHA256SUMS \\\n"
                      f"  --certificate-identity '{IDENTITY}' \\\n"
                      "  --certificate-oidc-issuer https://token.actions.githubusercontent.com\n"
                      "sha256sum -c --ignore-missing SHA256SUMS\n", text)

    def test_not_signed_is_refused(self):
        for status in ("unsigned", "skipped", "missing", ""):
            with self.assertRaisesRegex(release_artifacts.ArtifactsError, "not 'signed'"):
                self.section(status=status)

    def test_image_or_chart_missing_from_signed_is_refused(self):
        with self.assertRaisesRegex(release_artifacts.ArtifactsError, "not signed: .*/acme-ca"):
            self.section(signed=[s for s in SIGNED if "/acme-ca@" not in s])
        with self.assertRaisesRegex(release_artifacts.ArtifactsError, "not signed: .*/charts/zeroray$"):
            self.section(signed=SIGNED[:-2] + SIGNED[-1:])

    def test_operator_chart_missing_from_signed_is_refused_FR_ADM_08(self):
        # Issue #327: the operator chart is published and signed on its own.
        with self.assertRaisesRegex(release_artifacts.ArtifactsError, "not signed: .*/charts/zeroray-operator"):
            self.section(signed=SIGNED[:-1])

    def test_charts_match_sign_plan(self):
        sys.path.insert(0, os.path.join(REPO_ROOT, "deploy", "supply-chain"))
        try:
            import sign_plan
        finally:
            sys.path.pop(0)
        self.assertEqual(release_artifacts.CHARTS, sign_plan.CHARTS)

    def test_cli_reads_supply_chain_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            sc = os.path.join(tmp, "supply-chain")
            os.makedirs(sc)
            for name, content in (("status.txt", "signed\n"), ("signed.txt", "\n".join(SIGNED) + "\n"),
                                  ("identity.txt", IDENTITY + "\n")):
                with open(os.path.join(sc, name), "w") as f:
                    f.write(content)
            summary = os.path.join(tmp, "summary.txt")
            with open(summary, "w") as f:
                f.write("passed\n")
            argv = ["--prefix", PREFIX, "--version", "0.1.0", "--images", " ".join(IMAGES),
                    "--supply-chain", sc, "--scan-summary", summary]
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                self.assertEqual(release_artifacts.main(argv), 0, err.getvalue())
            self.assertTrue(out.getvalue().startswith("## Artifacts\n"))
            os.remove(os.path.join(sc, "status.txt"))
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                self.assertEqual(release_artifacts.main(argv), 1)
            self.assertEqual(out.getvalue(), "")
            self.assertIn("'missing'", err.getvalue())


if __name__ == "__main__":
    unittest.main()
