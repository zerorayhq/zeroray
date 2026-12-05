"""Tests for image-scan.sh, the image vulnerability scan step of the release
and nightly workflows (ADR-0078; specification section 8.4 supply chain).

WS12's vuln-scan.sh is replaced by a stub that records its arguments, so the
test checks which images are scanned and that the policy's exit code reaches
the workflow.
"""

import os
import re
import subprocess
import tempfile
import unittest

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "image-scan.sh")
REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

STUB = """#!/usr/bin/env bash
echo "$*" >> "$CALLS"
exit "${STUB_RC:-0}"
"""


class ImageScanTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.calls = os.path.join(self.root, "calls.txt")
        sc = os.path.join(self.root, "deploy", "supply-chain")
        os.makedirs(sc)
        with open(os.path.join(sc, "vuln-scan.sh"), "w") as f:
            f.write(STUB)
        self.makefile("controlplane dataplane ray")

    def makefile(self, images):
        with open(os.path.join(self.root, "Makefile"), "w") as f:
            f.write(f"print-images:\n\t@echo {images}\n")

    def tearDown(self):
        self.tmp.cleanup()

    def run_step(self, *args, **extra):
        env = {"PATH": os.environ["PATH"], "CALLS": self.calls}
        env.update(extra)
        return subprocess.run(["bash", SCRIPT, *args], cwd=self.root, env=env, capture_output=True, text=True)

    def calls_made(self):
        if not os.path.exists(self.calls):
            return []
        with open(self.calls) as f:
            return [line.split() for line in f]

    def test_scans_the_three_components_supply_chain(self):
        res = self.run_step("out", "ghcr.io/o/p", "0.1.0")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self.calls_made(), [["out", "ghcr.io/o/p/controlplane:0.1.0", "ghcr.io/o/p/dataplane:0.1.0",
                                              "ghcr.io/o/p/ray:0.1.0"]])
        self.assertTrue(os.path.isdir(os.path.join(self.root, "out")))

    def test_scans_the_images_the_makefile_names_supply_chain(self):
        self.makefile("controlplane dataplane ray acme-ca")
        self.assertEqual(self.run_step("out", "localhost:5000/zeroray", "nightly").returncode, 0)
        self.assertEqual(self.calls_made()[0][-1], "localhost:5000/zeroray/acme-ca:nightly")

    def test_empty_image_list_fails_supply_chain(self):
        self.makefile("")
        self.assertEqual(self.run_step("out", "ghcr.io/o/p", "0.1.0").returncode, 1)
        self.assertEqual(self.calls_made(), [])

    def test_print_images_matches_what_images_multiarch_pushes_supply_chain(self):
        """make print-images (the scan's list) names exactly the images images-multiarch tags with the
        image prefix (the release's push), so the two cannot drift apart."""
        listed = subprocess.run(["make", "--no-print-directory", "-s", "print-images"], cwd=REPO, check=True,
                                capture_output=True, text=True).stdout.split()
        dry = subprocess.run(["make", "--no-print-directory", "-n", "images-multiarch", "SKIP_WEB_BUILD=1",
                              "IMAGE_PREFIX=prefix.test/z", "VERSION=v9.9.9"], cwd=REPO, check=True,
                             capture_output=True, text=True).stdout
        pushed = re.findall(r"-t prefix\.test/z/([a-z0-9-]+):v9\.9\.9", dry)
        self.assertTrue(pushed)
        self.assertEqual(sorted(listed), sorted(set(pushed)))
        self.assertIn("ray", listed)

    def test_policy_failure_fails_the_step_supply_chain(self):
        res = self.run_step("out", "ghcr.io/o/p", "0.1.0", STUB_RC="1")
        self.assertEqual(res.returncode, 1)

    def test_usage_errors_supply_chain(self):
        self.assertEqual(self.run_step("out", "ghcr.io/o/p").returncode, 2)
        self.assertEqual(self.run_step("out", "", "0.1.0").returncode, 2)
        self.assertEqual(self.calls_made(), [])


if __name__ == "__main__":
    unittest.main()
