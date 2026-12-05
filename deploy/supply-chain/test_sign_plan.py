"""Tests for sign_plan.py, sign.sh and verify.sh: keyless signing of the
release images and chart (ADR-0079; specification section 8.4 "signed
images", WS12 acceptance criterion "images are signed and carry an SBOM").

cosign and crane are replaced by stubs in TOOLS_DIR that record their
arguments, so the tests check what is signed and verified, with which policy,
that SBOMs are signed as blobs (no SBOM content goes to Rekor), and that
nothing uses a key.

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

    def test_hash_field_is_accepted_and_checked(self):
        ok = line("ray", "linux/amd64") + " " + digest("sbom")
        self.assertEqual(len(sign_plan.parse_images(ok, "sbom")), 1)
        with self.assertRaises(sign_plan.PlanError):
            sign_plan.parse_images(line("ray", "linux/amd64") + " md5:abc", "sbom")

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
            for word in ("--key", "COSIGN_PRIVATE_KEY", "insecure-ignore-tlog", "signing-config",
                         "cosign attest", "verify-attestation"):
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
        lines = []
        for l in images_txt(["ray", "dataplane"]).splitlines():
            content = "{\"name\": \"%s\"}\n" % l.split()[3]
            with open(os.path.join(self.sbom, l.split()[3]), "w") as f:
                f.write(content)
            lines.append(f"{l} {digest(content)}")
        with open(os.path.join(self.sbom, "images.txt"), "w") as f:
            f.write("\n".join(lines) + "\n")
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

    def test_sign_is_keyless_recursive_and_signs_sboms_as_blobs_FR_CON_01(self):
        res = self.run_script("sign.sh", self.sbom, self.chart)
        self.assertEqual(res.returncode, 0, res.stderr)
        calls = self.calls_made()
        signs = [c for c in calls if c[1] == "sign"]
        blobs = [c for c in calls if c[1] == "sign-blob"]
        ray = f"{PREFIX}/ray@{digest('index ray')}"
        dataplane = f"{PREFIX}/dataplane@{digest('index dataplane')}"
        self.assertEqual(signs, [["cosign", "sign", "--yes", "--recursive", ray],
                                 ["cosign", "sign", "--yes", "--recursive", dataplane],
                                 ["cosign", "sign", "--yes", self.chart]])
        # One blob signature per SBOM file, then images.txt; no attestation, so
        # no SBOM content is uploaded to the transparency log.
        files = [l.split()[3] for l in images_txt(["ray", "dataplane"]).splitlines()] + ["images.txt"]
        self.assertEqual(blobs, [["cosign", "sign-blob", "--yes", "--bundle",
                                  os.path.join(self.sbom, f) + ".sigstore.json", os.path.join(self.sbom, f)]
                                 for f in files])
        for c in calls:
            self.assertNotIn("--key", c)
            self.assertNotIn("attest", c)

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
        for verb in ("sign", "sign-blob"):
            res = self.run_script("sign.sh", self.sbom, COSIGN_FAIL=verb)
            self.assertNotEqual(res.returncode, 0, verb)
            self.assertIn("cannot sign", res.stderr, verb)

    def test_sign_refuses_sbom_changed_after_hashing(self):
        with open(os.path.join(self.sbom, "ray_linux-arm64.json"), "a") as f:
            f.write(" ")
        res = self.run_script("sign.sh", self.sbom)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("does not match its hash", res.stderr)
        self.assertNotIn("sign-blob", [c[1] for c in self.calls_made()])

    def test_sign_missing_sbom_file_fails(self):
        os.remove(os.path.join(self.sbom, "ray_linux-arm64.json"))
        res = self.run_script("sign.sh", self.sbom)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("is missing", res.stderr)

    def verified_sboms(self, platforms=("linux/amd64", "linux/arm64")):
        """An SBOM directory as sign.sh leaves it, for the crane stub's ray digests."""
        d = os.path.join(self.tmp.name, "verified")
        os.makedirs(d, exist_ok=True)
        idx = "sha256:" + hashlib.sha256(b"index").hexdigest()
        lines = []
        for p in platforms:
            f = f"ray_{p.replace('/', '-')}.spdx.json"
            pd = "sha256:" + hashlib.sha256(p.encode()).hexdigest()
            content = "{\"platform\": \"%s\"}\n" % p
            lines.append(f"{PREFIX}/ray@{idx} {p} {pd} {f} {digest(content)}")
            with open(os.path.join(d, f), "w") as fh:
                fh.write(content)
            with open(os.path.join(d, f + ".sigstore.json"), "w") as fh:
                fh.write("{}\n")
        with open(os.path.join(d, "images.txt"), "w") as fh:
            fh.write("\n".join(lines) + "\n")
        with open(os.path.join(d, "images.txt.sigstore.json"), "w") as fh:
            fh.write("{}\n")
        return d

    def test_verify_uses_policy_and_checks_every_platform_and_sbom_supply_chain(self):
        d = self.verified_sboms()
        res = self.run_script("verify.sh", "--sboms", d, f"{PREFIX}/ray:0.1.0", "--", self.chart)
        self.assertEqual(res.returncode, 0, res.stderr)
        cos = [c for c in self.calls_made() if c[0] == "cosign"]
        # images.txt and two SBOMs, then the index, two platform images, the chart.
        self.assertEqual([c[1] for c in cos], ["verify-blob"] * 3 + ["verify"] * 4)
        for c in cos:
            self.assertEqual(c[2:6], ["--certificate-identity-regexp", sign_plan.IDENTITY_REGEXP,
                                      "--certificate-oidc-issuer", sign_plan.OIDC_ISSUER])
        self.assertEqual(cos[0][6:], ["--bundle", os.path.join(d, "images.txt.sigstore.json"),
                                      os.path.join(d, "images.txt")])
        self.assertEqual(cos[-1][-1], self.chart)

    def test_verify_swapped_sboms_fail_although_each_has_a_bundle_supply_chain(self):
        # Swapping two SBOM files together with their bundles keeps every
        # blob signature valid; the hash in the signed images.txt catches it.
        d = self.verified_sboms()
        a, b = (os.path.join(d, f"ray_linux-{arch}.spdx.json") for arch in ("amd64", "arm64"))
        for ext in ("", ".sigstore.json"):
            os.rename(a + ext, a + ext + ".tmp")
            os.rename(b + ext, a + ext)
            os.rename(a + ext + ".tmp", b + ext)
        res = self.run_script("verify.sh", "--sboms", d, f"{PREFIX}/ray:0.1.0")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("does not match the sha256 in the signed images.txt", res.stderr)

    def test_verify_sbom_line_without_hash_fails(self):
        d = self.verified_sboms()
        path = os.path.join(d, "images.txt")
        with open(path) as fh:
            lines = [" ".join(l.split()[:4]) for l in fh if l.strip()]
        with open(path, "w") as fh:
            fh.write("\n".join(lines) + "\n")
        res = self.run_script("verify.sh", "--sboms", d, f"{PREFIX}/ray:0.1.0")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("(none)", res.stderr)

    def test_verify_platform_without_signed_sbom_fails(self):
        d = self.verified_sboms(platforms=("linux/amd64",))
        res = self.run_script("verify.sh", "--sboms", d, f"{PREFIX}/ray:0.1.0")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("no signed SBOM", res.stderr)

    def test_verify_missing_bundle_fails(self):
        d = self.verified_sboms()
        os.remove(os.path.join(d, "ray_linux-arm64.spdx.json.sigstore.json"))
        res = self.run_script("verify.sh", "--sboms", d, f"{PREFIX}/ray:0.1.0")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("is missing", res.stderr)

    def test_verify_with_exact_identity(self):
        ident = "https://github.com/zerorayhq/zeroray/.github/workflows/release.yml@refs/tags/v0.1.0"
        res = self.run_script("verify.sh", f"{PREFIX}/ray:0.1.0", COSIGN_CERTIFICATE_IDENTITY=ident)
        self.assertEqual(res.returncode, 0, res.stderr)
        for c in (c for c in self.calls_made() if c[0] == "cosign"):
            self.assertEqual(c[2:4], ["--certificate-identity", ident])

    def test_verify_failure_fails(self):
        for verb, msg in (("verify", "no valid signature"), ("verify-blob", "no valid signature")):
            res = self.run_script("verify.sh", "--sboms", self.verified_sboms(), f"{PREFIX}/ray:0.1.0",
                                  COSIGN_FAIL=verb)
            self.assertNotEqual(res.returncode, 0, verb)
            self.assertIn(msg, res.stderr, verb)

if __name__ == "__main__":
    unittest.main()
