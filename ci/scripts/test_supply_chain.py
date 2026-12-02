"""Tests for supply-chain.sh, the supply-chain CI step (specification section 8.4, ADR-0048 decision 8).

WS12's scripts are replaced by stubs that record their calls, so the test
checks which steps run in which case and that the registry password never
reaches the output or the artifacts.
"""

import os
import subprocess
import tempfile
import unittest

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "supply-chain.sh")

STUB = """#!/usr/bin/env bash
echo "$(basename "$0") $*" >> "$CALLS"
if [[ "$(basename "$0")" == sbom.sh ]]; then
  grep -q '"auths"' "$DOCKER_CONFIG/config.json" || exit 9
  echo "x" > "$1/images.txt"
fi
"""

PASSWORD = "registry-password-not-in-output"


class SupplyChainTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.calls = os.path.join(self.root, "calls.txt")

    def tearDown(self):
        self.tmp.cleanup()

    def stubs(self, public_key=False, acme_ca=False):
        sc = os.path.join(self.root, "deploy", "supply-chain")
        os.makedirs(sc)
        if acme_ca:
            os.makedirs(os.path.join(self.root, "deploy", "acme-ca"))
            with open(os.path.join(self.root, "deploy", "acme-ca", "Dockerfile"), "w") as f:
                f.write("FROM scratch\n")
        for name in ("sbom.sh", "sign.sh", "verify.sh", "notices.py"):
            with open(os.path.join(sc, name), "w") as f:
                f.write(STUB)
        if public_key:
            with open(os.path.join(sc, "cosign.pub"), "w") as f:
                f.write("public\n")

    def run_step(self, **extra):
        env = {
            "PATH": os.environ["PATH"],
            "CALLS": self.calls,
            "CI_REGISTRY": "registry.example:5050",
            "CI_REGISTRY_IMAGE": "registry.example:5050/g/p",
            "CI_REGISTRY_USER": "ci-user",
            "CI_REGISTRY_PASSWORD": PASSWORD,
        }
        env.update(extra)
        # notices.py runs through python3; the stub is bash, so python3 is
        # pointed at bash for the test.
        bindir = os.path.join(self.root, "bin")
        os.makedirs(bindir, exist_ok=True)
        if not os.path.exists(os.path.join(bindir, "python3")):
            os.symlink("/bin/bash", os.path.join(bindir, "python3"))
        env["PATH"] = bindir + os.pathsep + env["PATH"]
        res = subprocess.run(["bash", SCRIPT, "out", "1.2.3"], cwd=self.root, env=env,
                             capture_output=True, text=True)
        self.assertNotIn(PASSWORD, res.stdout + res.stderr)
        for dirpath, _, files in os.walk(os.path.join(self.root, "out")):
            for name in files:
                with open(os.path.join(dirpath, name)) as f:
                    self.assertNotIn(PASSWORD, f.read())
        return res

    def calls_made(self):
        if not os.path.exists(self.calls):
            return []
        with open(self.calls) as f:
            return [line.split()[0] for line in f]

    def status(self):
        with open(os.path.join(self.root, "out", "status.txt")) as f:
            return f.read().strip()

    def test_skips_without_supply_chain_scripts(self):
        res = self.run_step()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self.status(), "skipped")
        self.assertEqual(self.calls_made(), [])
        self.assertIn("skipped", res.stdout)

    def test_unsigned_without_key(self):
        self.stubs()
        res = self.run_step()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self.status(), "unsigned")
        self.assertEqual(self.calls_made(), ["sbom.sh", "notices.py"])
        self.assertIn("NOT signed", res.stdout)
        with open(os.path.join(self.root, "out", "refs.txt")) as f:
            self.assertEqual(f.read().split(), [
                "registry.example:5050/g/p/controlplane:1.2.3",
                "registry.example:5050/g/p/dataplane:1.2.3",
                "registry.example:5050/g/p/ray:1.2.3",
            ])

    def test_includes_acme_ca_image_FR_CRT_03(self):
        # FR-CRT-03: the chart's private ACME CA (ADR-0056, #162) gets an SBOM, the
        # notice and a signature like the component images.
        self.stubs(acme_ca=True)
        res = self.run_step()
        self.assertEqual(res.returncode, 0, res.stderr)
        with open(os.path.join(self.root, "out", "refs.txt")) as f:
            self.assertEqual(f.read().split(), [
                "registry.example:5050/g/p/controlplane:1.2.3",
                "registry.example:5050/g/p/dataplane:1.2.3",
                "registry.example:5050/g/p/ray:1.2.3",
                "registry.example:5050/g/p/acme-ca:1.2.3",
            ])
        with open(self.calls) as f:
            sbom = [line for line in f if line.startswith("sbom.sh")][0]
        self.assertIn("registry.example:5050/g/p/acme-ca:1.2.3", sbom)

    def test_unsigned_without_password(self):
        self.stubs()
        res = self.run_step(COSIGN_PRIVATE_KEY="/path/key")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self.status(), "unsigned")

    def test_public_key_without_signing_key_fails(self):
        self.stubs(public_key=True)
        for extra in ({}, {"COSIGN_PRIVATE_KEY": "/path/key"}, {"COSIGN_PASSWORD": "pw"}):
            res = self.run_step(**extra)
            self.assertNotEqual(res.returncode, 0, extra)
            self.assertIn("must be signed", res.stderr)
        self.assertNotIn("sign.sh", self.calls_made())

    def test_key_without_public_key_fails(self):
        self.stubs()
        res = self.run_step(COSIGN_PRIVATE_KEY="/path/key", COSIGN_PASSWORD="pw")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("cosign.pub is not committed", res.stderr)
        self.assertNotIn("sign.sh", self.calls_made())

    def test_signs_and_verifies(self):
        self.stubs(public_key=True)
        res = self.run_step(COSIGN_PRIVATE_KEY="/path/key", COSIGN_PASSWORD="pw")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self.status(), "signed")
        self.assertEqual(self.calls_made(), ["sbom.sh", "notices.py", "sign.sh", "verify.sh"])


if __name__ == "__main__":
    unittest.main()
