"""Tests for supply-chain.sh, the supply-chain step of the release workflow
(specification section 8.4, ADR-0048 decision 8, ADR-0079).

WS12's shell scripts are replaced by stubs that record their calls; the real
sign_plan.py decides which digests are signed. The test checks which steps run
in which case, that exactly the scanned digests are signed, that no outcome is
"unsigned", and that the registry password never reaches the output or the
artifacts.
"""

import hashlib
import os
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "supply-chain.sh")
REPO = os.path.dirname(os.path.dirname(HERE))
SIGN_PLAN = os.path.join(REPO, "deploy", "supply-chain", "sign_plan.py")

PREFIX = "registry.example:5050/g/p"
CHART = PREFIX + "/charts/zeroray@sha256:" + "c" * 64
OPERATOR_CHART = PREFIX + "/charts/zeroray-operator@sha256:" + "d" * 64
CHARTS = [CHART, OPERATOR_CHART]
IDENTITY = "https://github.com/zerorayhq/zeroray/.github/workflows/release.yml@refs/tags/v1.2.3"

# sbom.sh stub: writes images.txt for the digest references it is given, with
# the platform digest sha256("<name> <platform>"); SBOM_SHIFT=<name> makes
# that image's amd64 digest differ, as if its tag had moved. FAIL_STUB=<script>
# makes that stub fail.
SH_STUB = r"""#!/usr/bin/env bash
self=$(basename "$0")
echo "$self $*" >> "$CALLS"
[[ "${FAIL_STUB:-}" == "$self" ]] && exit 1
if [[ "$self" == sbom.sh ]]; then
  grep -q '"auths"' "$DOCKER_CONFIG/config.json" || exit 9
  out=$1; shift
  : > "$out/images.txt"
  for ref in "$@"; do
    name=${ref%@*}; name=${name##*/}
    for p in linux/amd64 linux/arm64; do
      d=sha256:$(printf '%s' "$name $p" | sha256sum | cut -d' ' -f1)
      if [[ "${SBOM_SHIFT:-}" == "$name" && $p == linux/amd64 ]]; then d=sha256:$(printf 'f%.0s' {1..64}); fi
      f=${name}_${p//\//-}.spdx.json
      echo "{}" > "$out/$f"
      echo "$ref $p $d $f sha256:$(sha256sum "$out/$f" | cut -d' ' -f1)" >> "$out/images.txt"
    done
  done
fi
if [[ "$self" == verify.sh ]]; then
  echo "identity $COSIGN_CERTIFICATE_IDENTITY" >> "$CALLS"
fi
exit 0
"""

PY_STUB = """import os, sys
with open(os.environ["CALLS"], "a") as f:
    f.write("notices.py " + " ".join(sys.argv[1:]) + "\\n")
"""

PASSWORD = "registry-password-not-in-output"


def digest(text):
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


def index(name):
    return digest("index " + name)


class SupplyChainTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.calls = os.path.join(self.root, "calls.txt")
        sc = os.path.join(self.root, "deploy", "supply-chain")
        os.makedirs(sc)
        for name in ("sbom.sh", "sign.sh", "verify.sh"):
            with open(os.path.join(sc, name), "w") as f:
                f.write(SH_STUB)
        with open(os.path.join(sc, "notices.py"), "w") as f:
            f.write(PY_STUB)
        shutil.copy(SIGN_PLAN, sc)
        self.makefile("controlplane dataplane ray acme-ca")
        self.scan(["controlplane", "dataplane", "ray", "acme-ca"])

    def tearDown(self):
        self.tmp.cleanup()

    def makefile(self, images):
        with open(os.path.join(self.root, "Makefile"), "w") as f:
            f.write(f"print-images:\n\t@echo {images}\n")

    def scan(self, names):
        """Writes the vulnerability scan's images.txt for names."""
        lines = []
        for name in names:
            for p in ("linux/amd64", "linux/arm64"):
                base = f"{name}_{p.replace('/', '-')}"
                lines.append(f"{PREFIX}/{name}@{index(name)} {p} {digest(name + ' ' + p)} {base}.trivy.json")
        with open(os.path.join(self.root, "scan-images.txt"), "w") as f:
            f.write("\n".join(lines) + "\n")

    def run_step(self, charts=CHARTS, scanned="scan-images.txt", **extra):
        env = {
            "PATH": os.environ["PATH"],
            "CALLS": self.calls,
            "CI_REGISTRY": "registry.example:5050",
            "CI_REGISTRY_IMAGE": PREFIX,
            "CI_REGISTRY_USER": "ci-user",
            "CI_REGISTRY_PASSWORD": PASSWORD,
            "GITHUB_SERVER_URL": "https://github.com",
            "GITHUB_WORKFLOW_REF": "zerorayhq/zeroray/.github/workflows/release.yml@refs/tags/v1.2.3",
            "ACTIONS_ID_TOKEN_REQUEST_URL": "https://token.example/",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "oidc-request-token",
        }
        env.update(extra)
        env = {k: v for k, v in env.items() if v is not None}
        res = subprocess.run(["bash", SCRIPT, "out", scanned] + list(charts), cwd=self.root, env=env,
                             capture_output=True, text=True)
        self.assertNotIn(PASSWORD, res.stdout + res.stderr)
        for dirpath, _, files in os.walk(os.path.join(self.root, "out")):
            for name in files:
                with open(os.path.join(dirpath, name)) as f:
                    self.assertNotIn(PASSWORD, f.read())
        self.assertNotIn("unsigned", res.stdout + res.stderr)
        return res

    def calls_made(self):
        if not os.path.exists(self.calls):
            return []
        with open(self.calls) as f:
            return [line.split()[0] for line in f]

    def call_args(self, name):
        with open(self.calls) as f:
            return [line.split()[1:] for line in f if line.split()[0] == name]

    def out(self, name):
        with open(os.path.join(self.root, "out", name)) as f:
            return f.read()

    def assert_nothing_signed(self, res):
        self.assertNotEqual(res.returncode, 0, res.stdout)
        self.assertNotIn("sign.sh", self.calls_made())
        self.assertFalse(os.path.exists(os.path.join(self.root, "out", "status.txt")))

    def test_signs_scanned_digests_keyless_and_verifies_FR_CON_01_FR_CRT_03(self):
        # Section 8.4 "signed images", WS12 "images are signed and carry an
        # SBOM": every release image (the ray image, FR-CON-01; the ACME CA,
        # FR-CRT-03) and the chart are signed by the digest the scan recorded
        # and verified against the run's own workflow identity (ADR-0079).
        # The operator chart is signed on its own (FR-ADM-08, issue #327).
        res = self.run_step(charts=[OPERATOR_CHART, CHART])
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self.out("status.txt").strip(), "signed")
        self.assertEqual(self.calls_made(), ["sbom.sh", "notices.py", "sign.sh", "verify.sh", "identity"])
        refs = [f"{PREFIX}/{n}@{index(n)}" for n in ("controlplane", "dataplane", "ray", "acme-ca")]
        self.assertEqual(self.out("refs.txt").split(), refs)
        self.assertEqual(self.out("charts.txt").split(), CHARTS)
        self.assertEqual(self.out("signed.txt").split(), refs + CHARTS)
        self.assertEqual(self.call_args("sbom.sh"), [["out"] + refs])
        self.assertEqual(self.call_args("sign.sh"), [["out"] + CHARTS])
        self.assertEqual(self.call_args("verify.sh"), [["--sboms", "out"] + refs + ["--"] + CHARTS])
        self.assertEqual(self.call_args("identity"), [[IDENTITY]])
        self.assertEqual(self.out("identity.txt").strip(), IDENTITY)
        self.assertIn("signed (keyless", res.stdout)

    def test_image_missing_from_scan_fails_FR_CRT_03(self):
        self.scan(["controlplane", "dataplane", "ray"])
        res = self.run_step()
        self.assert_nothing_signed(res)
        self.assertIn("not scanned", res.stderr)
        self.assertEqual(self.calls_made(), [])

    def test_extra_scanned_image_fails(self):
        self.makefile("controlplane dataplane ray")
        res = self.run_step()
        self.assert_nothing_signed(res)
        self.assertIn("not a release image", res.stderr)

    def test_sbom_digest_differs_from_scan_fails(self):
        res = self.run_step(SBOM_SHIFT="ray")
        self.assert_nothing_signed(res)
        self.assertIn("differ from the scanned ones", res.stderr)
        self.assertEqual(self.calls_made(), ["sbom.sh"])

    def test_chart_by_tag_fails(self):
        res = self.run_step(charts=[PREFIX + "/charts/zeroray:1.2.3", OPERATOR_CHART])
        self.assert_nothing_signed(res)
        self.assertIn("not <repo>@sha256", res.stderr)

    def test_operator_chart_missing_or_unexpected_chart_fails_FR_ADM_08(self):
        # Issue #327: a release that pushed only the zeroray chart, or a chart
        # that is not a release chart, signs nothing.
        cases = (([CHART], "release chart not given"),
                 ([], "usage:"),
                 (CHARTS + [PREFIX + "/charts/other@sha256:" + "e" * 64], "not a release chart"),
                 ([CHART, "registry.example/x/charts/zeroray-operator@sha256:" + "d" * 64], "release chart not given"))
        for charts, msg in cases:
            res = self.run_step(charts=charts)
            self.assert_nothing_signed(res)
            self.assertIn(msg, res.stderr, charts)
            self.assertNotIn("sbom.sh", self.calls_made(), charts)

    def test_missing_scan_file_fails(self):
        res = self.run_step(scanned="nope.txt")
        self.assert_nothing_signed(res)
        self.assertIn("missing or empty", res.stderr)

    def test_no_oidc_token_fails_instead_of_unsigned(self):
        for drop in ("ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "GITHUB_WORKFLOW_REF"):
            res = self.run_step(**{drop: None})
            self.assert_nothing_signed(res)
            self.assertEqual(self.calls_made(), [], drop)

    def test_signing_or_verification_failure_fails_the_step(self):
        for script in ("sign.sh", "verify.sh"):
            res = self.run_step(FAIL_STUB=script)
            self.assertNotEqual(res.returncode, 0, script)
            self.assertFalse(os.path.exists(os.path.join(self.root, "out", "status.txt")), script)
            self.assertFalse(os.path.exists(os.path.join(self.root, "out", "signed.txt")), script)

    def test_without_supply_chain_scripts_fails(self):
        os.remove(os.path.join(self.root, "deploy", "supply-chain", "sbom.sh"))
        res = self.run_step()
        self.assert_nothing_signed(res)


if __name__ == "__main__":
    unittest.main()
