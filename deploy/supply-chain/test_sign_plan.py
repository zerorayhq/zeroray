"""Tests for sign_plan.py, sign.sh and verify.sh: keyless signing of the
release images and chart (ADR-0079; specification section 8.4 "signed
images", WS12 acceptance criterion "images are signed and carry an SBOM").

cosign and crane are replaced by stubs in TOOLS_DIR that record their
arguments, so the tests check what is signed, attested and verified, with
which policy, and that nothing uses a key.

    python3 -m unittest discover -s deploy/supply-chain -p 'test_*.py'
"""

import hashlib
import io
import os
import re
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

import sign_plan

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
PREFIX = "ghcr.io/zerorayhq/zeroray"


def digest(text):
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


def line(name, platform, index_seed="", pd_seed=""):
    return (f"{PREFIX}/{name}@{digest('index ' + name + index_seed)} {platform} "
            f"{digest(name + platform + pd_seed)} {name}_{platform.replace('/', '-')}.json")


def images_txt(names, platforms=("linux/amd64", "linux/arm64")):
    return "\n".join(line(n, p) for n in names for p in platforms) + "\n"


NAMES = ["controlplane", "dataplane", "ray", "acme-ca"]
PLATFORMS = ["linux/amd64", "linux/arm64"]


class RefsTest(unittest.TestCase):
    def test_refs_are_the_scanned_index_digests_in_release_order_FR_CRT_03(self):
        scanned = sign_plan.parse_images(images_txt(reversed(NAMES)), "scan")
        self.assertEqual(sign_plan.index_refs(scanned, PREFIX + "/", NAMES),
                         [f"{PREFIX}/{n}@{digest('index ' + n)}" for n in NAMES])

    def test_missing_image_fails(self):
        scanned = sign_plan.parse_images(images_txt(NAMES[:3]), "scan")
        with self.assertRaisesRegex(sign_plan.PlanError, "not scanned.*acme-ca"):
            sign_plan.index_refs(scanned, PREFIX, NAMES)

    def test_unexpected_image_fails(self):
        scanned = sign_plan.parse_images(images_txt(NAMES + ["other"]), "scan")
        with self.assertRaisesRegex(sign_plan.PlanError, "not a release image.*other"):
            sign_plan.index_refs(scanned, PREFIX, NAMES)

    def test_two_index_digests_for_one_image_fail(self):
        text = images_txt(NAMES) + line("ray", "linux/amd64", index_seed="moved") + "\n"
        scanned = sign_plan.parse_images(text, "scan")
        with self.assertRaisesRegex(sign_plan.PlanError, "ray was scanned under 2 index digests"):
            sign_plan.index_refs(scanned, PREFIX, NAMES)

    def test_no_images_named_fails(self):
        scanned = sign_plan.parse_images(images_txt(NAMES), "scan")
        with self.assertRaisesRegex(sign_plan.PlanError, "print-images"):
            sign_plan.index_refs(scanned, PREFIX, [])

    def test_malformed_lines_fail(self):
        for text in ("", "x\n", f"{PREFIX}/ray:1.0 linux/amd64 {digest('a')} f\n",
                     f"{PREFIX}/ray@sha256:short linux/amd64 {digest('a')} f\n",
                     f"{PREFIX}/ray@{digest('i')} linux/amd64 {digest('a')}\n"):
            with self.assertRaises(sign_plan.PlanError, msg=text):
                sign_plan.parse_images(text, "scan")


class CompareTest(unittest.TestCase):
    def test_same_digests_pass(self):
        s = sign_plan.parse_images(images_txt(NAMES), "scan")
        sign_plan.compare(s, list(s), PLATFORMS)

    def test_extra_scanned_platform_outside_platforms_is_ignored(self):
        s = sign_plan.parse_images(images_txt(NAMES, PLATFORMS + ["linux/arm/v7"]), "scan")
        b = sign_plan.parse_images(images_txt(NAMES), "sbom")
        sign_plan.compare(s, b, PLATFORMS)

    def test_moved_index_fails(self):
        s = sign_plan.parse_images(images_txt(NAMES), "scan")
        b = [t for t in s if not t[0].endswith("/ray")]
        b += sign_plan.parse_images("\n".join(line("ray", p, index_seed="moved") for p in PLATFORMS), "sbom")
        with self.assertRaisesRegex(sign_plan.PlanError, "differ from the scanned ones") as cm:
            sign_plan.compare(s, b, PLATFORMS)
        self.assertIn("which was not scanned", str(cm.exception))
        self.assertIn("no SBOM of the scanned", str(cm.exception))

    def test_different_platform_digest_fails(self):
        s = sign_plan.parse_images(images_txt(NAMES), "scan")
        b = [t for t in s if not (t[0].endswith("/dataplane") and t[2] == "linux/arm64")]
        b.append((f"{PREFIX}/dataplane", digest("index dataplane"), "linux/arm64", digest("other")))
        with self.assertRaisesRegex(sign_plan.PlanError, "not a scanned platform image"):
            sign_plan.compare(s, b, PLATFORMS)

    def test_missing_sbom_platform_fails(self):
        s = sign_plan.parse_images(images_txt(NAMES), "scan")
        b = [t for t in s if t[2] != "linux/arm64"]
        with self.assertRaisesRegex(sign_plan.PlanError, "no SBOM of the scanned"):
            sign_plan.compare(s, b, PLATFORMS)


class ChartRefTest(unittest.TestCase):
    def test_digest_from_helm_push(self):
        out = (f"Pushed: {PREFIX}/charts/zeroray:0.1.0\nDigest: {digest('chart')}\n")
        self.assertEqual(sign_plan.chart_ref(out, f"{PREFIX}/charts/zeroray"),
                         f"{PREFIX}/charts/zeroray@{digest('chart')}")

    def test_no_or_two_digests_fail(self):
        for out in ("Pushed: x\n", f"Digest: {digest('a')}\nDigest: {digest('b')}\n", "Digest: sha256:abc\n"):
            with self.assertRaises(sign_plan.PlanError, msg=out):
                sign_plan.chart_ref(out, f"{PREFIX}/charts/zeroray")

    def test_cli(self):
        with tempfile.TemporaryDirectory() as d:
            scan = os.path.join(d, "scan.txt")
            with open(scan, "w") as f:
                f.write(images_txt(NAMES[:3]))
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                rc = sign_plan.main(["refs", "--scanned", scan, "--prefix", PREFIX, "--images", " ".join(NAMES)])
            self.assertEqual(rc, 1)
            self.assertIn("sign plan: FAIL: not scanned", err.getvalue())


class PolicyTest(unittest.TestCase):
    """The verification policy operators use (ADR-0079)."""

    def test_identity_regexp_accepts_release_runs_only_supply_chain(self):
        rx = re.compile(sign_plan.IDENTITY_REGEXP)
        base = "https://github.com/zerorayhq/zeroray/.github/workflows/release.yml@"
        for ok in ("refs/tags/v0.1.0", "refs/tags/v1.2.3-rc.1", "refs/heads/main"):
            self.assertTrue(rx.match(base + ok), ok)
        for bad in (base + "refs/heads/feature", base + "refs/tags/x0.1.0", base + "refs/tags/v0.1",
                    base + "refs/pull/1/merge", base + "refs/heads/main2",
                    "https://github.com/zerorayhq/zeroray/.github/workflows/ci.yml@refs/heads/main",
                    "https://github.com/other/zeroray/.github/workflows/release.yml@refs/tags/v0.1.0",
                    "https://github.com/zerorayhq/zerorayXgithub/workflows/release.yml@refs/tags/v0.1.0",
                    "https://github.com/zerorayhq/zeroray/.github/workflows/release.yml@refs/tags/v0.1.0x/y z"):
            self.assertIsNone(rx.match(bad), bad)

    def test_documented_command_matches_policy(self):
        # The operator documentation and the README show the exact policy
        # that verify.sh applies.
        for rel in ("docs/operations/install.md", "deploy/supply-chain/README.md"):
            with open(os.path.join(REPO, rel), encoding="utf-8") as f:
                text = f.read()
            self.assertIn(f"--certificate-identity-regexp '{sign_plan.IDENTITY_REGEXP}'", text, rel)
            self.assertIn(f"--certificate-oidc-issuer {sign_plan.OIDC_ISSUER}", text, rel)

    def test_no_key_based_signing_left(self):
        for name in ("sign.sh", "verify.sh"):
            with open(os.path.join(HERE, name), encoding="utf-8") as f:
                text = f.read()
            for word in ("--key", "COSIGN_PRIVATE_KEY", "insecure-ignore-tlog", "signing-config"):
                self.assertNotIn(word, text, f"{name}: {word}")
        self.assertFalse(os.path.exists(os.path.join(HERE, "signing-config.json")))


COSIGN = """#!/usr/bin/env bash
echo "cosign $*" >> "$CALLS"
[[ "${COSIGN_FAIL:-}" == "$1" ]] && exit 1
exit 0
"""

CRANE = """#!/usr/bin/env bash
echo "crane $*" >> "$CALLS"
if [[ "$1" == digest && "${2:-}" == --platform ]]; then
  echo "sha256:$(printf '%s' "$3" | sha256sum | cut -d' ' -f1)"
elif [[ "$1" == digest ]]; then
  echo "sha256:$(printf '%s' "index" | sha256sum | cut -d' ' -f1)"
fi
"""


class ScriptsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = self.tmp.name
        self.tools = os.path.join(root, "tools")
        os.makedirs(self.tools)
        with open(os.path.join(HERE, "tools.sh")) as f:
            pins = dict(l.strip().split("=", 1) for l in f if re.match(r"^[A-Z_]+_VERSION=", l))
        for name, body in (("cosign", COSIGN), ("crane", CRANE)):
            path = os.path.join(self.tools, name)
            with open(path, "w") as f:
                f.write(body)
            os.chmod(path, 0o755)
            with open(os.path.join(self.tools, f".{name}.version"), "w") as f:
                f.write(pins[f"{name.upper()}_VERSION"] + "\n")
        self.calls = os.path.join(root, "calls.txt")
        self.sbom = os.path.join(root, "sbom")
        os.makedirs(self.sbom)
        with open(os.path.join(self.sbom, "images.txt"), "w") as f:
            f.write(images_txt(["ray", "dataplane"]))
        self.chart = f"{PREFIX}/charts/zeroray@{digest('chart')}"

    def tearDown(self):
        self.tmp.cleanup()

    def run_script(self, name, *args, **extra):
        env = {"PATH": os.environ["PATH"], "HOME": self.tmp.name, "TOOLS_DIR": self.tools, "CALLS": self.calls,
               "ACTIONS_ID_TOKEN_REQUEST_URL": "https://token.example/", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "t"}
        env.update(extra)
        env = {k: v for k, v in env.items() if v is not None}
        return subprocess.run(["bash", os.path.join(HERE, name), *args], env=env, capture_output=True, text=True)

    def calls_made(self):
        if not os.path.exists(self.calls):
            return []
        with open(self.calls) as f:
            return [l.split() for l in f]

    def test_sign_is_keyless_recursive_and_attests_each_platform_FR_CON_01(self):
        res = self.run_script("sign.sh", self.sbom, self.chart)
        self.assertEqual(res.returncode, 0, res.stderr)
        calls = self.calls_made()
        signs = [c for c in calls if c[1] == "sign"]
        attests = [c for c in calls if c[1] == "attest"]
        ray = f"{PREFIX}/ray@{digest('index ray')}"
        dataplane = f"{PREFIX}/dataplane@{digest('index dataplane')}"
        self.assertEqual(signs, [["cosign", "sign", "--yes", "--recursive", ray],
                                 ["cosign", "sign", "--yes", "--recursive", dataplane],
                                 ["cosign", "sign", "--yes", self.chart]])
        self.assertEqual(len(attests), 4)
        for c in attests:
            self.assertEqual(c[2:7], ["--yes", "--type", "spdxjson", "--predicate", c[6]])
            self.assertTrue(c[6].startswith(self.sbom + "/"))
            self.assertRegex(c[7], r"@sha256:[0-9a-f]{64}$")
        for c in calls:
            self.assertNotIn("--key", c)

    def test_sign_without_oidc_token_fails_before_cosign(self):
        res = self.run_script("sign.sh", self.sbom, ACTIONS_ID_TOKEN_REQUEST_TOKEN=None)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("id-token: write", res.stderr)
        self.assertEqual(self.calls_made(), [])

    def test_sign_refuses_artifact_by_tag(self):
        res = self.run_script("sign.sh", self.sbom, f"{PREFIX}/charts/zeroray:0.1.0")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("by digest", res.stderr)
        self.assertEqual(self.calls_made(), [])

    def test_sign_failure_fails(self):
        res = self.run_script("sign.sh", self.sbom, COSIGN_FAIL="attest")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("cannot attest", res.stderr)

    def test_verify_uses_policy_and_checks_every_platform_supply_chain(self):
        res = self.run_script("verify.sh", f"{PREFIX}/ray:0.1.0", "--", self.chart)
        self.assertEqual(res.returncode, 0, res.stderr)
        cos = [c for c in self.calls_made() if c[0] == "cosign"]
        # Index, two platform images, two attestations, the chart.
        self.assertEqual([c[1] for c in cos], ["verify", "verify", "verify-attestation", "verify",
                                               "verify-attestation", "verify"])
        for c in cos:
            self.assertEqual(c[2:6], ["--certificate-identity-regexp", sign_plan.IDENTITY_REGEXP,
                                      "--certificate-oidc-issuer", sign_plan.OIDC_ISSUER])
        self.assertEqual(cos[-1][-1], self.chart)

    def test_verify_with_exact_identity(self):
        ident = "https://github.com/zerorayhq/zeroray/.github/workflows/release.yml@refs/tags/v0.1.0"
        res = self.run_script("verify.sh", f"{PREFIX}/ray:0.1.0", COSIGN_CERTIFICATE_IDENTITY=ident)
        self.assertEqual(res.returncode, 0, res.stderr)
        for c in (c for c in self.calls_made() if c[0] == "cosign"):
            self.assertEqual(c[2:4], ["--certificate-identity", ident])

    def test_verify_failure_fails(self):
        res = self.run_script("verify.sh", f"{PREFIX}/ray:0.1.0", COSIGN_FAIL="verify-attestation")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("no valid SBOM attestation", res.stderr)


if __name__ == "__main__":
    unittest.main()
