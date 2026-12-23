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
import shutil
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


class ChartsTest(unittest.TestCase):
    """Both release charts are signed, the operator chart on its own (issue #327, ADR-0085 decision 10)."""

    ZR = f"{PREFIX}/charts/zeroray@{digest('chart')}"
    OP = f"{PREFIX}/charts/zeroray-operator@{digest('operator chart')}"

    def test_both_release_charts_in_order_FR_ADM_08_FR_CRT_03(self):
        self.assertEqual(sign_plan.CHARTS, ("zeroray", "zeroray-operator"))
        self.assertEqual(sign_plan.chart_refs([self.OP, self.ZR], PREFIX + "/"), [self.ZR, self.OP])

    def test_missing_extra_duplicate_or_tagged_chart_fails(self):
        cases = {
            "release chart not given.*charts/zeroray-operator": [self.ZR],
            "release chart not given.*charts/zeroray$": [self.OP],
            "not a release chart.*charts/other": [self.ZR, self.OP, f"{PREFIX}/charts/other@{digest('x')}"],
            "given twice": [self.ZR, self.OP, f"{PREFIX}/charts/zeroray@{digest('other')}"],
            "not <repo>@sha256": [self.ZR, f"{PREFIX}/charts/zeroray-operator:0.1.0"],
            "release chart not given": [],
        }
        for msg, refs in cases.items():
            with self.assertRaisesRegex(sign_plan.PlanError, msg, msg=refs):
                sign_plan.chart_refs(refs, PREFIX)
        # Charts under another prefix are not this release's.
        with self.assertRaisesRegex(sign_plan.PlanError, "release chart not given"):
            sign_plan.chart_refs([self.ZR, self.OP], "ghcr.io/other/zeroray")

    def test_cli(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = sign_plan.main(["charts", "--prefix", PREFIX, self.ZR, self.OP])
        self.assertEqual((rc, out.getvalue()), (0, f"{self.ZR}\n{self.OP}\n"), err.getvalue())
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = sign_plan.main(["charts", "--prefix", PREFIX, self.ZR])
        self.assertEqual((rc, out.getvalue()), (1, ""))
        self.assertIn("sign plan: FAIL: release chart not given", err.getvalue())

    def test_release_workflow_pushes_and_signs_both_charts_FR_ADM_08(self):
        with open(os.path.join(REPO, ".github/workflows/release.yml"), encoding="utf-8") as f:
            wf = f.read()
        for name in sign_plan.CHARTS:
            self.assertIn(f'helm push "bin/chart/{name}-$RELEASE_VERSION.tgz" "oci://$IMAGE_PREFIX/charts"', wf)
            self.assertIn(f'sign_plan.py chart-ref --repo "$IMAGE_PREFIX/charts/{name}"', wf)
        self.assertIn('ci/scripts/supply-chain.sh supply-chain bin/image-scan/images.txt "${charts[@]}"', wf)


class PolicyTest(unittest.TestCase):
    """The verification policy operators use (ADR-0079)."""

    def test_identity_regexp_accepts_release_runs_only_supply_chain(self):
        rx = re.compile(sign_plan.IDENTITY_REGEXP)
        base = "https://github.com/zerorayhq/zeroray/.github/workflows/release.yml@"
        for ok in ("refs/tags/v0.1.0", "refs/tags/v1.2.3-rc.1"):
            self.assertTrue(rx.match(base + ok), ok)
        for bad in (base + "refs/heads/feature", base + "refs/tags/x0.1.0", base + "refs/tags/v0.1",
                    base + "refs/pull/1/merge", base + "refs/heads/main2", base + "refs/heads/main",
                    "https://github.com/zerorayhq/zeroray/.github/workflows/ci.yml@refs/heads/main",
                    "https://github.com/other/zeroray/.github/workflows/release.yml@refs/tags/v0.1.0",
                    "https://github.com/zerorayhq/zerorayXgithub/workflows/release.yml@refs/tags/v0.1.0",
                    "https://github.com/zerorayhq/zeroray/.github/workflows/release.yml@refs/tags/v0.1.0x/y z"):
            self.assertIsNone(rx.match(bad), bad)

    def test_main_identity_only_for_named_legacy_releases_ADR_0079(self):
        # ADR-0079 amendment of 2026-12-23 (issue #353): releases run only from
        # their tag; the three releases signed from main verify with the main
        # identity only when the release being verified is named.
        base = "https://github.com/zerorayhq/zeroray/.github/workflows/release.yml@refs/"
        self.assertEqual(sign_plan.LEGACY_MAIN_RELEASES, ("v0.1.0-rc.3", "v0.1.0-rc.4", "v0.1.0"))
        self.assertEqual(sign_plan.identity_regexp(), sign_plan.IDENTITY_REGEXP)
        for release in ("v0.1.0", "0.1.0", "v0.1.0-rc.3", "v0.1.0-rc.4"):
            rx = re.compile(sign_plan.identity_regexp(release))
            tag = "v" + release.lstrip("v")
            self.assertTrue(rx.match(base + "tags/" + tag), release)
            self.assertTrue(rx.match(base + "heads/main"), release)
            self.assertIsNone(rx.match(base + "tags/v0.1.1"), release)
        for release in ("v0.1.0-rc.1", "v0.1.0-rc.5", "v0.1.1", "v1.0.0", "v1.0.0-rc.1", "v0.1.0-rc.30"):
            rx = re.compile(sign_plan.identity_regexp(release))
            self.assertTrue(rx.match(base + "tags/" + release), release)
            for bad in ("heads/main", "tags/v0.1.0", "tags/" + release + "x", "tags/" + release.replace(".", "x")):
                self.assertIsNone(rx.match(base + bad), f"{release}: {bad}")
        for bad in ("main", "v1.0", "v1.0.0+build", "v1.0.0 ", "refs/tags/v1.0.0", ""):
            with self.assertRaises(sign_plan.PlanError, msg=bad):
                sign_plan.identity_regexp(bad)

    def test_legacy_sums_pinned_for_main_releases_only_ADR_0079(self):
        # A release signed from main must present the SHA256SUMS it published:
        # assets can be replaced and the main identity is accepted for it.
        self.assertEqual(set(sign_plan.LEGACY_MAIN_SUMS), set(sign_plan.LEGACY_MAIN_RELEASES))
        for tag, pin in sign_plan.LEGACY_MAIN_SUMS.items():
            self.assertRegex(pin, r"^[0-9a-f]{64}$")
            self.assertEqual(sign_plan.legacy_sums_sha256(tag), pin)
            self.assertEqual(sign_plan.legacy_sums_sha256(tag[1:]), pin)
        for tag in ("v0.1.1", "v1.0.0", "v0.1.0-rc.5"):
            self.assertEqual(sign_plan.legacy_sums_sha256(tag), "")
        with self.assertRaises(sign_plan.PlanError):
            sign_plan.legacy_sums_sha256("main")
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = sign_plan.main(["policy", "--field", "legacy-sums-sha256"])
        self.assertEqual(rc, 1)
        self.assertIn("needs --release", err.getvalue())

    def test_policy_cli_release_ADR_0079(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = sign_plan.main(["policy", "--field", "identity-regexp", "--release", "v0.1.0"])
        self.assertEqual((rc, out.getvalue()), (0, sign_plan.identity_regexp("v0.1.0") + "\n"), err.getvalue())
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = sign_plan.main(["policy", "--field", "identity-regexp", "--release", "main"])
        self.assertEqual((rc, out.getvalue()), (1, ""))
        self.assertIn("is not a release tag", err.getvalue())

    def test_documented_command_matches_policy(self):
        # The operator documentation and the README show the exact policy
        # that verify.sh applies.
        for rel in ("docs/operations/install.md", "deploy/supply-chain/README.md"):
            with open(os.path.join(REPO, rel), encoding="utf-8") as f:
                text = f.read()
            self.assertIn(f"--certificate-identity-regexp '{sign_plan.IDENTITY_REGEXP}'", text, rel)
            self.assertIn(f"--certificate-oidc-issuer {sign_plan.OIDC_ISSUER}", text, rel)

    def test_documented_requirements_and_checks_match_tools(self):
        # Issues #226 and #227: the operator documentation names the pinned
        # tool versions, the Sigstore host, the signed SHA256SUMS check and
        # the bundle check.
        with open(os.path.join(HERE, "tools.sh")) as f:
            pins = dict(l.strip().split("=", 1) for l in f if re.match(r"^[A-Z_]+_VERSION=", l))
        for rel in ("docs/operations/install.md", "deploy/supply-chain/README.md"):
            with open(os.path.join(REPO, rel), encoding="utf-8") as f:
                text = " ".join(f.read().split())
            for want in (f"cosign {pins['COSIGN_VERSION']}", f"crane {pins['CRANE_VERSION']}",
                         "tuf-repo-cdn.sigstore.dev", "verify.sh --sums", "sha256sum -c --ignore-missing SHA256SUMS",
                         "cosign verify-blob --bundle SHA256SUMS.sigstore.json SHA256SUMS", "five minutes"):
                self.assertIn(want, text, rel)
        with open(os.path.join(REPO, "docs/operations/install.md"), encoding="utf-8") as f:
            text = f.read()
        for want in (f"download/{pins['COSIGN_VERSION']}/cosign-linux-amd64",
                     f"download/{pins['CRANE_VERSION']}/go-containerregistry_Linux_x86_64.tar.gz",
                     "--sboms supply-chain --bundle zeroray-<version>-linux-amd64"):
            self.assertIn(want, text)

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
elif [[ "$1" == manifest ]]; then
  printf '{"config": {"digest": "sha256:%s"}}\n' "$(printf 'config %s' "${2#*@}" | sha256sum | cut -d' ' -f1)"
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

    def test_verify_release_narrows_identity_and_allows_main_for_legacy_only_ADR_0079(self):
        d = self.verified_sboms()
        for release in ("v0.1.0", "v0.2.0-rc.1"):
            if os.path.exists(self.calls):
                os.remove(self.calls)
            res = self.run_script("verify.sh", "--release", release, "--sboms", d, f"{PREFIX}/ray:0.1.0")
            self.assertEqual(res.returncode, 0, res.stderr)
            cos = [c for c in self.calls_made() if c[0] == "cosign"]
            self.assertTrue(cos)
            for c in cos:
                self.assertEqual(c[2:4], ["--certificate-identity-regexp", sign_plan.identity_regexp(release)])
        res = self.run_script("verify.sh", "--release", "main", "--sboms", d, f"{PREFIX}/ray:0.1.0")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("not a release tag", res.stderr)

    def test_verify_sums_of_legacy_release_must_be_the_published_one_ADR_0079(self):
        d = tempfile.mkdtemp(dir=self.tmp.name)
        sums = os.path.join(d, "SHA256SUMS")
        with open(os.path.join(d, "a.tar.gz"), "w") as fh:
            fh.write("a\n")
        with open(sums, "w") as fh:
            fh.write(digest("a\n").split(":", 1)[1] + "  a.tar.gz\n")
        with open(sums + ".sigstore.json", "w") as fh:
            fh.write("{}\n")
        res = self.run_script("verify.sh", "--release", "v0.1.0", "--sums", sums)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("is not the SHA256SUMS that v0.1.0 published", res.stderr)
        res = self.run_script("verify.sh", "--release", "v0.2.0", "--sums", sums)
        self.assertEqual(res.returncode, 0, res.stderr)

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

    # Issue #226: SHA256SUMS over every release asset, signed as a blob.

    def test_sign_blob_mode_signs_only_the_given_files_FR_CRT_03(self):
        f = os.path.join(self.tmp.name, "SHA256SUMS")
        with open(f, "w") as fh:
            fh.write("a" * 64 + "  zeroray-ray-linux-amd64\n")
        res = self.run_script("sign.sh", "--blob", f)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self.calls_made(), [["cosign", "sign-blob", "--yes", "--bundle", f + ".sigstore.json", f]])

    def test_sign_blob_mode_needs_oidc_and_an_existing_file(self):
        f = os.path.join(self.tmp.name, "SHA256SUMS")
        res = self.run_script("sign.sh", "--blob", f)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("no such file", res.stderr)
        with open(f, "w") as fh:
            fh.write("x\n")
        res = self.run_script("sign.sh", "--blob", f, ACTIONS_ID_TOKEN_REQUEST_TOKEN=None)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("id-token: write", res.stderr)
        res = self.run_script("sign.sh", "--blob")
        self.assertEqual(res.returncode, 2)
        self.assertEqual(self.calls_made(), [])

    def release_dir(self, names=("zeroray-ray-linux-amd64", "supply-chain.tar.gz", "zeroray-0.1.0.tgz")):
        d = os.path.join(self.tmp.name, "release")
        os.makedirs(d, exist_ok=True)
        lines = []
        for n in names:
            content = f"asset {n}\n"
            with open(os.path.join(d, n), "w") as fh:
                fh.write(content)
            lines.append(f"{hashlib.sha256(content.encode()).hexdigest()}  {n}")
        with open(os.path.join(d, "SHA256SUMS"), "w") as fh:
            fh.write("\n".join(lines) + "\n")
        with open(os.path.join(d, "SHA256SUMS.sigstore.json"), "w") as fh:
            fh.write("{}\n")
        return d

    def test_verify_sums_checks_bundle_and_present_assets_FR_CRT_03(self):
        d = self.release_dir()
        os.remove(os.path.join(d, "zeroray-0.1.0.tgz"))  # not downloaded: skipped
        sums = os.path.join(d, "SHA256SUMS")
        res = self.run_script("verify.sh", "--sums", sums)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("SHA256SUMS (3 assets); 2 present", res.stderr)
        calls = self.calls_made()
        # Only cosign: no image was given, so crane is not needed.
        self.assertEqual(calls, [["cosign", "verify-blob", "--certificate-identity-regexp", sign_plan.IDENTITY_REGEXP,
                                  "--certificate-oidc-issuer", sign_plan.OIDC_ISSUER,
                                  "--bundle", sums + ".sigstore.json", sums]])

    def test_verify_sums_with_no_asset_present_fails(self):
        d = self.release_dir()
        for n in ("zeroray-ray-linux-amd64", "supply-chain.tar.gz", "zeroray-0.1.0.tgz"):
            os.remove(os.path.join(d, n))
        res = self.run_script("verify.sh", "--sums", os.path.join(d, "SHA256SUMS"))
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("none of its 3 assets is in", res.stderr)

    def test_verify_sums_with_sboms_and_images(self):
        d = self.release_dir()
        res = self.run_script("verify.sh", "--sums", os.path.join(d, "SHA256SUMS"), "--sboms", self.verified_sboms(),
                              f"{PREFIX}/ray:0.1.0", "--", self.chart)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual([c[1] for c in self.calls_made() if c[0] == "cosign"],
                         ["verify-blob"] * 4 + ["verify"] * 4)

    def test_verify_sums_refuses_changed_asset(self):
        d = self.release_dir()
        with open(os.path.join(d, "supply-chain.tar.gz"), "a") as fh:
            fh.write("tampered\n")
        res = self.run_script("verify.sh", "--sums", os.path.join(d, "SHA256SUMS"))
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("supply-chain.tar.gz: its content does not match the sha256 in the signed SHA256SUMS",
                      res.stderr)

    def test_verify_sums_refuses_bad_signature_or_missing_bundle(self):
        d = self.release_dir()
        sums = os.path.join(d, "SHA256SUMS")
        res = self.run_script("verify.sh", "--sums", sums, COSIGN_FAIL="verify-blob")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("no valid signature", res.stderr)
        os.remove(sums + ".sigstore.json")
        res = self.run_script("verify.sh", "--sums", sums)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("is missing", res.stderr)

    def test_verify_sums_refuses_malformed_lines(self):
        d = self.release_dir()
        sums = os.path.join(d, "SHA256SUMS")
        h = "a" * 64
        for text, msg in ((f"{h}  ../etc/passwd\n", "malformed line"), (f"{h} x\n", "malformed line"),
                          (f"{h}  .\n", "malformed line"), (f"{h}  x\n{h}  x\n", "lists x twice"),
                          ("", "lists no file")):
            with open(sums, "w") as fh:
                fh.write(text)
            res = self.run_script("verify.sh", "--sums", sums)
            self.assertNotEqual(res.returncode, 0, text)
            self.assertIn(msg, res.stderr, text)

    # Issue #227: the images of an offline single-node bundle against the
    # verified index digests.

    ZERORAY = ("controlplane", "dataplane", "ray", "acme-ca")

    def bundle(self, arch="amd64", third_party=True):
        """Signed SBOM dir for all ZeroRay images and an unpacked bundle as build-bundle.sh writes it."""
        idx = "sha256:" + hashlib.sha256(b"index").hexdigest()
        sboms = os.path.join(self.tmp.name, "sboms")
        os.makedirs(sboms, exist_ok=True)
        lines = []
        for n in self.ZERORAY:
            for p in PLATFORMS:
                f = f"{n}_{p.replace('/', '-')}.spdx.json"
                pd = "sha256:" + hashlib.sha256(p.encode()).hexdigest()
                content = "{\"sbom\": \"%s\"}\n" % f
                lines.append(f"{PREFIX}/{n}@{idx} {p} {pd} {f} {digest(content)}")
                for name, body in ((f, content), (f + ".sigstore.json", "{}\n")):
                    with open(os.path.join(sboms, name), "w") as fh:
                        fh.write(body)
        with open(os.path.join(sboms, "images.txt"), "w") as fh:
            fh.write("\n".join(lines) + "\n")
        with open(os.path.join(sboms, "images.txt.sigstore.json"), "w") as fh:
            fh.write("{}\n")
        b = os.path.join(self.tmp.name, f"zeroray-0.1.0-linux-{arch}")
        os.makedirs(os.path.join(b, "images"), exist_ok=True)
        pd = "sha256:" + hashlib.sha256(f"linux/{arch}".encode()).hexdigest()
        config = "sha256:" + hashlib.sha256(f"config {pd}".encode()).hexdigest()
        rows = ["# archive reference manifest-digest config-digest"]
        # The config blob's content hashes to the config digest; the crane
        # stub reports the same digest for the platform manifest.
        entries = [(n, f"{PREFIX}/{n}:0.1.0", pd, config, f"config {pd}") for n in self.ZERORAY]
        if third_party:
            entries.append(("postgresql", "docker.io/library/postgres:16", digest("pg"), digest("pg config"),
                            "pg config"))
        for name, ref, mdigest, cfg, content in entries:
            rows.append(f"{name} {ref} {mdigest} {cfg}")
            self.image_tar(os.path.join(b, "images", name + ".tar"), cfg, content)
        with open(os.path.join(b, "images", "images.txt"), "w") as fh:
            fh.write("\n".join(rows) + "\n")
        self.write_bundle_sums(b)
        return sboms, b

    def image_tar(self, path, cfg, content):
        """A docker-style image archive (crane pull) whose manifest.json names the config blob cfg."""
        work = tempfile.mkdtemp(dir=self.tmp.name)
        with open(os.path.join(work, "manifest.json"), "w") as fh:
            fh.write('[{"Config": "%s", "RepoTags": [], "Layers": []}]' % cfg)
        with open(os.path.join(work, cfg), "w") as fh:
            fh.write(content)
        subprocess.run(["tar", "-cf", path, "-C", work, "manifest.json", cfg], check=True)

    @staticmethod
    def write_bundle_sums(b):
        out = []
        for root, _, files in os.walk(b):
            for f in files:
                rel = os.path.relpath(os.path.join(root, f), b)
                if rel == "SHA256SUMS":
                    continue
                with open(os.path.join(b, rel), "rb") as fh:
                    out.append(f"{hashlib.sha256(fh.read()).hexdigest()}  {rel}")
        with open(os.path.join(b, "SHA256SUMS"), "w") as fh:
            fh.write("\n".join(sorted(out, key=lambda l: l.split('  ')[1])) + "\n")

    def refs(self):
        return [f"{PREFIX}/{n}@sha256:{hashlib.sha256(b'index').hexdigest()}" for n in self.ZERORAY]

    def test_verify_bundle_images_match_verified_index_digests_FR_CRT_03(self):
        for arch in ("amd64", "arm64"):
            sboms, b = self.bundle(arch)
            res = self.run_script("verify.sh", "--sboms", sboms, "--bundle", b, *self.refs())
            self.assertEqual(res.returncode, 0, res.stderr)
            for n in self.ZERORAY:
                self.assertIn(f"bundle: {n} is {PREFIX}/{n}@sha256:", res.stderr)
            self.assertIn("postgresql (docker.io/library/postgres:16", res.stderr)
            self.assertIn("is a third-party image pinned by the chart, not signed by ZeroRay", res.stderr)
            self.assertIn("verified the ZeroRay images in", res.stderr)
            pd = "sha256:" + hashlib.sha256(f"linux/{arch}".encode()).hexdigest()
            self.assertIn(["crane", "manifest", f"{PREFIX}/ray@{pd}"], self.calls_made())

    def test_verify_bundle_needs_sboms_and_image_refs(self):
        sboms, b = self.bundle()
        for args in (["--bundle", b, *self.refs()], ["--sboms", sboms, "--bundle", b]):
            res = self.run_script("verify.sh", *args)
            self.assertNotEqual(res.returncode, 0, args)
            self.assertIn("--bundle needs --sboms", res.stderr)
        res = self.run_script("verify.sh", "--sboms", sboms, "--bundle", b, *self.refs()[:3])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("no index digest of " + PREFIX + "/acme-ca was verified", res.stderr)

    def test_verify_bundle_refuses_unsigned_platform_image(self):
        sboms, b = self.bundle()
        path = os.path.join(b, "images", "images.txt")
        with open(path) as fh:
            text = fh.read()
        other = digest("other ray")
        with open(path, "w") as fh:
            fh.write("\n".join(" ".join([l.split()[0], l.split()[1], other, l.split()[3]]) if l.startswith("ray ") else l
                               for l in text.splitlines()) + "\n")
        self.write_bundle_sums(b)
        res = self.run_script("verify.sh", "--sboms", sboms, "--bundle", b, *self.refs())
        self.assertNotEqual(res.returncode, 0)
        self.assertIn(f"bundle: ray ({other}) is not a platform image of the verified", res.stderr)

    def test_verify_bundle_refuses_wrong_config_or_archive(self):
        sboms, b = self.bundle()
        path = os.path.join(b, "images", "images.txt")
        with open(path) as fh:
            text = fh.read()
        with open(path, "w") as fh:
            fh.write("\n".join(" ".join(l.split()[:3] + [digest("forged")]) if l.startswith("dataplane ") else l
                               for l in text.splitlines()) + "\n")
        self.write_bundle_sums(b)
        res = self.run_script("verify.sh", "--sboms", sboms, "--bundle", b, *self.refs())
        self.assertNotEqual(res.returncode, 0)
        self.assertIn(f"bundle: dataplane records config {digest('forged')}", res.stderr)
        # An archive replaced after the bundle was built fails its SHA256SUMS.
        sboms, b = self.bundle()
        with open(os.path.join(b, "images", "ray.tar"), "ab") as fh:
            fh.write(b"\0" * 512)
        res = self.run_script("verify.sh", "--sboms", sboms, "--bundle", b, *self.refs())
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("files do not match the bundle's SHA256SUMS", res.stderr)

    def test_verify_bundle_refuses_archive_with_other_config(self):
        sboms, b = self.bundle()
        other = "other config"
        self.image_tar(os.path.join(b, "images", "acme-ca.tar"), digest(other), other)
        self.write_bundle_sums(b)
        res = self.run_script("verify.sh", "--sboms", sboms, "--bundle", b, *self.refs())
        self.assertNotEqual(res.returncode, 0)
        self.assertIn(f"images/acme-ca.tar carries a config with {digest(other)}, not", res.stderr)

    def test_verify_bundle_hashes_the_config_blob_not_its_name_FR_CRT_03(self):
        # Review of #229: an archive whose config file keeps the expected
        # name but holds other content must fail.
        sboms, b = self.bundle()
        pd = "sha256:" + hashlib.sha256(b"linux/amd64").hexdigest()
        cfg = digest(f"config {pd}")
        self.image_tar(os.path.join(b, "images", "ray.tar"), cfg, "forged config with the expected name")
        self.write_bundle_sums(b)
        res = self.run_script("verify.sh", "--sboms", sboms, "--bundle", b, *self.refs())
        self.assertNotEqual(res.returncode, 0)
        self.assertIn(f"images/ray.tar carries a config with {digest('forged config with the expected name')}, "
                      f"not {cfg}", res.stderr)

    def test_verify_bundle_refuses_missing_config_blob(self):
        sboms, b = self.bundle()
        pd = "sha256:" + hashlib.sha256(b"linux/amd64").hexdigest()
        work = tempfile.mkdtemp(dir=self.tmp.name)
        with open(os.path.join(work, "manifest.json"), "w") as fh:
            fh.write('[{"Config": "%s"}]' % digest(f"config {pd}"))
        subprocess.run(["tar", "-cf", os.path.join(b, "images", "ray.tar"), "-C", work, "manifest.json"], check=True)
        self.write_bundle_sums(b)
        res = self.run_script("verify.sh", "--sboms", sboms, "--bundle", b, *self.refs())
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("images/ray.tar has no config file", res.stderr)

    def test_verify_bundle_missing_zeroray_image_fails(self):
        sboms, b = self.bundle()
        path = os.path.join(b, "images", "images.txt")
        with open(path) as fh:
            text = fh.read()
        with open(path, "w") as fh:
            fh.write("".join(l for l in text.splitlines(True) if not l.startswith("controlplane ")))
        self.write_bundle_sums(b)
        res = self.run_script("verify.sh", "--sboms", sboms, "--bundle", b, *self.refs())
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("bundle: no controlplane image", res.stderr)


VERSIONED = """#!/usr/bin/env bash
if [[ "$1" == version ]]; then printf '%s\\n' "$VERSION_OUT"; exit 0; fi
echo "$(basename "$0") $*" >> "$CALLS"
"""

GO = """#!/usr/bin/env bash
echo "go $* GOBIN=$GOBIN" >> "$CALLS"
"""


class ToolsTest(unittest.TestCase):
    """tools.sh uses the pinned cosign/crane from PATH without Go (issue #227)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = self.tmp.name
        self.path = os.path.join(root, "path")
        os.makedirs(self.path)
        self.tools = os.path.join(root, "tools")
        self.calls = os.path.join(root, "calls.txt")
        with open(os.path.join(HERE, "tools.sh")) as f:
            self.pins = dict(l.strip().split("=", 1) for l in f if re.match(r"^[A-Z_]+_VERSION=", l))

    def tearDown(self):
        self.tmp.cleanup()

    def put(self, name, body, version_out=""):
        path = os.path.join(self.path, name)
        with open(path, "w") as f:
            f.write(body.replace("$VERSION_OUT", version_out))
        os.chmod(path, 0o755)

    def ensure(self, *tools):
        env = {"PATH": self.path + ":/usr/bin:/bin", "HOME": self.tmp.name, "TOOLS_DIR": self.tools,
               "CALLS": self.calls}
        script = f'source "{HERE}/tools.sh"; ensure_tools {" ".join(tools)}; for t in {" ".join(tools)}; do ' \
                 'command -v "$t"; readlink -f "$(command -v "$t")"; done'
        return subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)

    def calls_made(self):
        if not os.path.exists(self.calls):
            return []
        with open(self.calls) as f:
            return [l.split() for l in f]

    def test_pinned_tools_on_path_are_used_without_go(self):
        cosign = self.pins["COSIGN_VERSION"]
        crane = self.pins["CRANE_VERSION"].lstrip("v")  # release builds print no "v"
        self.put("cosign", VERSIONED, f"  ______\nGitVersion:    {cosign}\nGitCommit:     abc")
        self.put("crane", VERSIONED, crane)
        self.put("go", GO)
        res = self.ensure("cosign", "crane")
        self.assertEqual(res.returncode, 0, res.stderr)
        out = res.stdout.split()
        self.assertEqual(out, [os.path.join(self.tools, "cosign"), os.path.join(self.path, "cosign"),
                               os.path.join(self.tools, "crane"), os.path.join(self.path, "crane")])
        self.assertIn(f"using cosign {cosign} from", res.stderr)
        self.assertEqual(self.calls_made(), [])  # no go install

    def test_other_version_on_path_is_ignored_and_pinned_one_installed(self):
        cosign = self.pins["COSIGN_VERSION"]
        major, minor, patch = cosign.lstrip("v").split(".")
        for other in (f"v{major}.{minor}.{int(patch) + 1}", f"{cosign}0", f"{cosign}-rc.1", "v2.4.1"):
            if os.path.exists(self.calls):
                os.remove(self.calls)
            shutil.rmtree(self.tools, ignore_errors=True)
            self.put("cosign", VERSIONED, f"GitVersion:    {other}")
            self.put("go", GO)
            res = self.ensure("cosign")
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(self.calls_made(), [["go", "install", f"github.com/sigstore/cosign/v3/cmd/cosign@{cosign}",
                                                  f"GOBIN={self.tools}"]], other)

    def test_linked_tool_is_rechecked_on_every_run(self):
        # Review of #229: a PATH binary replaced after it was linked must not
        # be trusted on the marker file alone.
        cosign = self.pins["COSIGN_VERSION"]
        self.put("cosign", VERSIONED, f"GitVersion:    {cosign}")
        self.put("go", GO)
        res = self.ensure("cosign")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue(os.path.islink(os.path.join(self.tools, "cosign")))
        res = self.ensure("cosign")  # unchanged: still used, no go install
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self.calls_made(), [])
        self.put("cosign", VERSIONED, "GitVersion:    v9.9.9")  # replaced on PATH
        res = self.ensure("cosign")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("is no longer cosign", res.stderr)
        self.assertEqual(self.calls_made(), [["go", "install", f"github.com/sigstore/cosign/v3/cmd/cosign@{cosign}",
                                              f"GOBIN={self.tools}"]])
        # The link was removed before go install, so the PATH binary was not overwritten.
        self.assertFalse(os.path.islink(os.path.join(self.tools, "cosign")))
        with open(os.path.join(self.path, "cosign")) as f:
            self.assertIn("v9.9.9", f.read())

    def test_syft_and_trivy_never_come_from_path(self):
        self.put("go", GO)
        for tool in ("syft", "trivy"):
            self.put(tool, VERSIONED, self.pins[f"{tool.upper()}_VERSION"])
            res = self.ensure(tool)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertNotIn("using", res.stderr)
        self.assertEqual([c[:2] for c in self.calls_made()], [["go", "install"], ["go", "install"]])

    def test_without_go_and_without_pinned_tool_fails_clearly(self):
        self.put("cosign", VERSIONED, "GitVersion:    v0.0.1")
        # PATH has the shell tools tools.sh uses, but no go.
        for tool in ("dirname", "mkdir", "date", "cat", "grep", "ln"):
            os.symlink(shutil.which(tool), os.path.join(self.path, tool))
        env = {"PATH": self.path, "HOME": self.tmp.name, "TOOLS_DIR": self.tools, "CALLS": self.calls}
        bash = shutil.which("bash")
        res = subprocess.run([bash, "-c", f'source "{HERE}/tools.sh"; ensure_tools cosign'], env=env,
                             capture_output=True, text=True)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Go is not installed", res.stderr)
        self.assertIn(f"released cosign {self.pins['COSIGN_VERSION']} binary on PATH", res.stderr)


if __name__ == "__main__":
    unittest.main()
