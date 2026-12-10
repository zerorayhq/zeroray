"""Tests for vuln-scan.sh and index_platforms.py (ADR-0078; specification
section 8.4 supply chain, WS12 acceptance criteria: every image for amd64 and
arm64).

crane and Trivy are replaced by stubs in TOOLS_DIR, so the tests check which
platform images are scanned and that a missing platform or a reference that
is not an index fails before any scan.

    python3 -m unittest discover -s deploy/supply-chain -p 'test_*.py'
"""

import json
import os
import re
import subprocess
import tempfile
import unittest

import index_platforms

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "vuln-scan.sh")

CRANE = """#!/usr/bin/env bash
echo "crane $*" >> "$CALLS"
[[ "$1" == --insecure ]] && shift
case "$1" in
  digest)
    if [[ "${2:-}" == --platform ]]; then
      echo "sha256:$(printf '%s' "$3" | sha256sum | cut -d' ' -f1)"
    else
      echo "sha256:$(printf 'a%.0s' {1..64})"
    fi ;;
  manifest) cat "$MANIFEST" ;;
  *) exit 9 ;;
esac
"""

TRIVY = """#!/usr/bin/env bash
echo "trivy $*" >> "$CALLS"
out=""
prev=""
for a in "$@"; do
  [[ "$prev" == --output ]] && out=$a
  prev=$a
done
case "$1" in
  image)
    [[ " $* " == *" --download-db-only "* ]] && exit 0
    cat "$REPORT" > "$out" ;;
  version) echo '{"VulnerabilityDB":{"UpdatedAt":"2026-12-05T01:02:03.456Z"}}' ;;
  convert) echo converted > "$out" ;;
  *) exit 9 ;;
esac
"""

CLEAN_REPORT = {"SchemaVersion": 2, "ArtifactName": "x",
                "Metadata": {"OS": {"Family": "debian", "Name": "13.8"}},
                "Results": [{"Target": "x (debian 13.8)", "Class": "os-pkgs", "Vulnerabilities": None}]}


def entry(os_, arch, variant=None, digest="b"):
    p = {"os": os_, "architecture": arch}
    if variant:
        p["variant"] = variant
    return {"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": "sha256:" + digest * 64,
            "size": 1, "platform": p}


def index(*entries):
    return {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": list(entries)}


ATTESTATION = entry("unknown", "unknown", digest="c")


class IndexPlatformsTest(unittest.TestCase):
    def test_platforms_skip_attestations_and_normalise_arm64_supply_chain(self):
        got = index_platforms.platforms(index(entry("linux", "amd64"), ATTESTATION, entry("linux", "arm64", "v8"),
                                              entry("linux", "arm", "v7")))
        self.assertEqual(got, ["linux/amd64", "linux/arm64", "linux/arm/v7"])

    def test_docker_manifest_list_is_an_index_supply_chain(self):
        doc = index(entry("linux", "amd64"))
        doc["mediaType"] = "application/vnd.docker.distribution.manifest.list.v2+json"
        self.assertEqual(index_platforms.platforms(doc), ["linux/amd64"])

    def test_single_manifest_is_refused_supply_chain(self):
        with self.assertRaisesRegex(ValueError, "not an image index"):
            index_platforms.platforms({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                                       "config": {}, "layers": []})

    def test_index_with_only_attestations_is_refused_supply_chain(self):
        with self.assertRaisesRegex(ValueError, "without platform images"):
            index_platforms.platforms(index(ATTESTATION))


class VulnScanTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = self.tmp.name
        self.tools = os.path.join(root, "tools")
        os.makedirs(self.tools)
        with open(os.path.join(HERE, "tools.sh")) as f:
            pins = dict(line.strip().split("=", 1) for line in f if re.match(r"^[A-Z_]+_VERSION=", line))
        for name, body, version in (("crane", CRANE, pins["CRANE_VERSION"]), ("trivy", TRIVY, pins["TRIVY_VERSION"])):
            path = os.path.join(self.tools, name)
            with open(path, "w") as f:
                f.write(body)
            os.chmod(path, 0o755)
            # tools.sh installs nothing when the binary and its version marker are there.
            with open(os.path.join(self.tools, f".{name}.version"), "w") as f:
                f.write(version + "\n")
        self.calls = os.path.join(root, "calls.txt")
        self.manifest = os.path.join(root, "manifest.json")
        self.report = os.path.join(root, "report.json")
        with open(self.report, "w") as f:
            json.dump(CLEAN_REPORT, f)
        self.exceptions = os.path.join(root, "exceptions.json")
        with open(self.exceptions, "w") as f:
            json.dump({"exceptions": []}, f)
        self.out = os.path.join(root, "out")

    def tearDown(self):
        self.tmp.cleanup()

    def run_scan(self, manifest):
        with open(self.manifest, "w") as f:
            json.dump(manifest, f)
        env = {"PATH": os.environ["PATH"], "HOME": self.tmp.name, "TOOLS_DIR": self.tools, "CALLS": self.calls,
               "MANIFEST": self.manifest, "REPORT": self.report, "VULN_EXCEPTIONS": self.exceptions,
               "TRIVY_CACHE_DIR": os.path.join(self.tmp.name, "cache")}
        return subprocess.run(["bash", SCRIPT, self.out, "reg.test/z/ray:1.0"], env=env, capture_output=True,
                              text=True)

    def scanned_platforms(self):
        with open(self.calls) as f:
            calls = [line.split() for line in f if line.startswith("trivy image") and "--download-db-only" not in line]
        return [c[c.index("--platform") + 1] for c in calls]

    def test_scans_every_platform_of_the_index_supply_chain(self):
        res = self.run_scan(index(entry("linux", "amd64"), ATTESTATION, entry("linux", "arm64", "v8"),
                                  entry("linux", "arm", "v7")))
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(self.scanned_platforms(), ["linux/amd64", "linux/arm64", "linux/arm/v7"])
        with open(os.path.join(self.out, "images.txt")) as f:
            lines = [line.split() for line in f]
        self.assertEqual([line[1] for line in lines], ["linux/amd64", "linux/arm64", "linux/arm/v7"])
        self.assertEqual(lines[0][3], "ray_linux-amd64.trivy.json")
        for name in ("ray_linux-arm64.sarif", "ray_linux-arm-v7.txt", "report.md"):
            self.assertTrue(os.path.exists(os.path.join(self.out, name)), name)
        with open(os.path.join(self.out, "summary.txt")) as f:
            summary = f.read()
        self.assertIn("PASS: 0 critical with a fix", summary)
        self.assertIn("database 2026-12-05T01:02:03)", summary)

    def test_missing_platform_fails_before_any_scan_supply_chain(self):
        res = self.run_scan(index(entry("linux", "amd64"), ATTESTATION))
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("missing platform(s) linux/arm64", res.stderr)
        self.assertEqual(self.scanned_platforms(), [])
        self.assertFalse(os.path.exists(os.path.join(self.out, "summary.txt")))

    def test_single_platform_manifest_fails_supply_chain(self):
        res = self.run_scan({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                             "config": {}, "layers": []})
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("not an image index", res.stderr)
        self.assertEqual(self.scanned_platforms(), [])

    def test_policy_failure_is_the_exit_code_NFR_SEC_05_supply_chain(self):
        """A fixable CRITICAL or HIGH finding (issue #275) is exit code 1."""
        for severity, summary in (("CRITICAL", "FAIL: 1 critical with a fix"),
                                  ("HIGH", "FAIL: 0 critical with a fix, 1 high with a fix")):
            with self.subTest(severity):
                rep = json.loads(json.dumps(CLEAN_REPORT))
                rep["Results"][0]["Vulnerabilities"] = [{"VulnerabilityID": "CVE-2026-1", "PkgName": "libssl3t64",
                                                         "InstalledVersion": "1", "FixedVersion": "2",
                                                         "Status": "fixed", "Severity": severity}]
                with open(self.report, "w") as f:
                    json.dump(rep, f)
                res = self.run_scan(index(entry("linux", "amd64"), entry("linux", "arm64")))
                self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
                with open(os.path.join(self.out, "summary.txt")) as f:
                    self.assertTrue(f.read().startswith(summary))


if __name__ == "__main__":
    unittest.main()
