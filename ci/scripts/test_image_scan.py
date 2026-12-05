"""Tests for image-scan.sh, the image vulnerability scan step of the release
and nightly workflows (ADR-0078; specification section 8.4 supply chain).

WS12's vuln-scan.sh is replaced by a stub that records its arguments, so the
test checks which images are scanned and that the policy's exit code reaches
the workflow.
"""

import os
import subprocess
import tempfile
import unittest

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "image-scan.sh")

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

    def test_scans_the_acme_ca_when_it_is_built_supply_chain(self):
        os.makedirs(os.path.join(self.root, "deploy", "acme-ca"))
        with open(os.path.join(self.root, "deploy", "acme-ca", "Dockerfile"), "w") as f:
            f.write("FROM scratch\n")
        self.assertEqual(self.run_step("out", "localhost:5000/zeroray", "nightly").returncode, 0)
        self.assertEqual(self.calls_made()[0][-1], "localhost:5000/zeroray/acme-ca:nightly")

    def test_policy_failure_fails_the_step_supply_chain(self):
        res = self.run_step("out", "ghcr.io/o/p", "0.1.0", STUB_RC="1")
        self.assertEqual(res.returncode, 1)

    def test_usage_errors_supply_chain(self):
        self.assertEqual(self.run_step("out", "ghcr.io/o/p").returncode, 2)
        self.assertEqual(self.run_step("out", "", "0.1.0").returncode, 2)
        self.assertEqual(self.calls_made(), [])


if __name__ == "__main__":
    unittest.main()
