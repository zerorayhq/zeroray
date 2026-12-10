"""Tests for vuln_gate.py, the policy of the release image vulnerability scan
(ADR-0078 with its amendment of 2026-12-10; specification section 8.4 supply
chain, NFR-SEC-05, WS12 acceptance criterion "the vulnerability scan has no
critical finding"; issue #275: fixable HIGH findings block as well).

    python3 -m unittest discover -s deploy/supply-chain -p 'test_*.py'
"""

import contextlib
import datetime
import io
import json
import os
import tempfile
import unittest
from unittest import mock

import vuln_gate

TODAY = datetime.date(2026, 12, 5)
HERE = os.path.dirname(os.path.abspath(__file__))


def vuln(vid, pkg, sev, fixed="", status=None, installed="1.0"):
    v = {"VulnerabilityID": vid, "PkgName": pkg, "InstalledVersion": installed, "Severity": sev,
         "Title": f"{pkg}: issue | with pipe"}
    if fixed:
        v["FixedVersion"] = fixed
    v["Status"] = status or ("fixed" if fixed else "affected")
    return v


def report(vulns, os_family="debian", os_name="13.8", eosl=False, target="img (debian 13.8)"):
    meta = {"OS": {"Family": os_family, "Name": os_name}}
    if eosl:
        meta["OS"]["EOSL"] = True
    return {"SchemaVersion": 2, "ArtifactName": "x", "Metadata": meta,
            "Results": [{"Target": target, "Class": "os-pkgs", "Vulnerabilities": vulns},
                        {"Target": "usr/bin/app", "Class": "lang-pkgs", "Vulnerabilities": None}]}


class VulnGateTest(unittest.TestCase):
    def setUp(self):
        # The gate writes GitHub annotations when GITHUB_ACTIONS is true;
        # these tests expect plain lines, also when they run in Actions.
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("GITHUB_ACTIONS", None)
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.out = os.path.join(self.dir, "out")
        self.write_exceptions([])

    def tearDown(self):
        self.tmp.cleanup()

    def write_exceptions(self, entries):
        self.exceptions = os.path.join(self.dir, "exceptions.json")
        with open(self.exceptions, "w") as f:
            json.dump({"_comment": "test", "exceptions": entries}, f)

    def write_images(self, images):
        """images: {(name, platform): report dict}"""
        lines = []
        for (name, platform), rep in images.items():
            fname = f"{name}_{platform.replace('/', '-')}.trivy.json"
            with open(os.path.join(self.dir, fname), "w") as f:
                json.dump(rep, f)
            lines.append(f"reg.test/z/{name}@sha256:{'a' * 64} {platform} sha256:{'b' * 64} {fname}")
        path = os.path.join(self.dir, "images.txt")
        with open(path, "w") as f:
            f.write("\n".join(lines) + "\n")
        return path

    def run_gate(self, images, today=TODAY):
        path = self.write_images(images)
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            rc = vuln_gate.main(["--images", path, "--exceptions", self.exceptions, "--out", self.out,
                                 "--scanner", "Trivy v0.0.0", "--db-updated", "2026-12-05",
                                 "--today", today.isoformat()])
        self.stdout, self.stderr = stdout.getvalue(), stderr.getvalue()
        return rc

    def report_md(self):
        with open(os.path.join(self.out, "report.md")) as f:
            return f.read()

    def summary(self):
        with open(os.path.join(self.out, "summary.txt")) as f:
            return f.read().strip()

    def both(self, rep):
        return {("ray", "linux/amd64"): rep, ("ray", "linux/arm64"): rep}

    def test_critical_with_fix_fails_supply_chain(self):
        rc = self.run_gate(self.both(report([vuln("CVE-2026-1", "libssl3t64", "CRITICAL", "3.5.6")])))
        self.assertEqual(rc, 1)
        self.assertTrue(self.summary().startswith("FAIL: 1 critical with a fix"), self.summary())
        md = self.report_md()
        self.assertIn("## Blocking: critical or high with a fix", md)
        # One row for both platforms, and a pipe in the title cannot break the table.
        self.assertEqual(md.count("| ray | amd64, arm64 | CRITICAL | CVE-2026-1 |"), 1)
        self.assertIn("issue / with pipe", md)
        self.assertIn("error: ray: CRITICAL CVE-2026-1 in libssl3t64", self.stdout)

    def test_fixed_status_without_version_counts_as_fix_supply_chain(self):
        rc = self.run_gate(self.both(report([vuln("CVE-2026-1", "x", "CRITICAL", status="fixed")])))
        self.assertEqual(rc, 1)

    def test_high_with_fix_fails_NFR_SEC_05_supply_chain(self):
        """Issue #275: a HIGH vulnerability with a fix blocks like a CRITICAL one."""
        for kw in ({"fixed": "2.0"}, {"status": "fixed"}):
            with self.subTest(**kw):
                rc = self.run_gate(self.both(report([vuln("CVE-2026-3", "libbar", "HIGH", **kw)])))
                self.assertEqual(rc, 1, self.stdout + self.stderr)
                self.assertTrue(self.summary().startswith("FAIL: 0 critical with a fix, 1 high with a fix,"),
                                self.summary())
                md = self.report_md()
                self.assertIn("## Blocking: critical or high with a fix", md)
                self.assertEqual(md.count("| ray | amd64, arm64 | HIGH | CVE-2026-3 |"), 1)
                self.assertIn("error: ray: HIGH CVE-2026-3 in libbar", self.stdout)

    def test_without_fix_and_lower_severities_pass_NFR_SEC_05_supply_chain(self):
        rc = self.run_gate(self.both(report([
            vuln("CVE-2026-2", "libfoo", "CRITICAL", status="affected"),
            vuln("CVE-2026-3", "libbar", "HIGH", status="will_not_fix"),
            vuln("CVE-2026-4", "libbaz", "MEDIUM", "2.0"),
            vuln("CVE-2026-5", "libqux", "LOW", "2.0"),
            vuln("CVE-2026-6", "libquux", "UNKNOWN", "2.0"),
        ])))
        self.assertEqual(rc, 0, self.stdout + self.stderr)
        self.assertEqual(self.summary(), "PASS: 0 critical with a fix, 0 high with a fix, 2 critical or high "
                                         "without a fix, 0 excepted (2 platform images; Trivy v0.0.0, "
                                         "database 2026-12-05)")
        md = self.report_md()
        self.assertIn("## Critical or high without a fix (reported)", md)
        self.assertNotIn("## Blocking", md)
        self.assertNotIn("error:", self.stdout)

    def test_github_annotations_supply_chain(self):
        os.environ["GITHUB_ACTIONS"] = "true"
        self.run_gate(self.both(report([vuln("CVE-2026-1", "x", "CRITICAL", "2"),
                                        vuln("CVE-2026-3", "y", "HIGH", "2")])))
        self.assertIn("::error::ray: CRITICAL CVE-2026-1", self.stdout)
        self.assertIn("::error::ray: HIGH CVE-2026-3", self.stdout)
        # Critical findings come first in the log.
        self.assertLess(self.stdout.index("CRITICAL CVE-2026-1"), self.stdout.index("HIGH CVE-2026-3"))

    def test_blocking_log_lines_are_capped_supply_chain(self):
        vulns = [vuln(f"CVE-2026-{100 + i}", "p", "HIGH", "2") for i in range(vuln_gate.MAX_LOG_LINES + 5)]
        self.assertEqual(self.run_gate(self.both(report(vulns))), 1)
        self.assertEqual(self.stdout.count("error: ray: HIGH"), vuln_gate.MAX_LOG_LINES)
        self.assertIn("5 more blocking vulnerabilities with a fix", self.stdout)
        self.assertEqual(self.report_md().count("| HIGH |"), vuln_gate.MAX_LOG_LINES + 5)

    def test_exception_covers_high_with_fix_NFR_SEC_05_supply_chain(self):
        self.write_exceptions([{"id": "CVE-2026-3", "images": ["acme-ca"], "package": "golang.org/x/net",
                                "reason": "the vulnerable HTML parser is not reached by step-ca",
                                "expires": "2027-01-31"}])
        rep_ = report([vuln("CVE-2026-3", "golang.org/x/net", "HIGH", "0.60.0")])
        rc = self.run_gate({("acme-ca", "linux/amd64"): rep_, ("acme-ca", "linux/arm64"): rep_})
        self.assertEqual(rc, 0, self.stdout + self.stderr)
        self.assertTrue(self.summary().startswith("PASS: 0 critical with a fix, 0 high with a fix, "
                                                  "0 critical or high without a fix, 1 excepted"), self.summary())
        self.assertIn("## Covered by an exception", self.report_md())
        # Expired, the same exception no longer applies and the finding blocks again.
        self.assertEqual(self.run_gate({("acme-ca", "linux/amd64"): rep_}, today=datetime.date(2027, 2, 1)), 1)

    def test_exception_covers_matching_image_and_package_supply_chain(self):
        self.write_exceptions([{"id": "CVE-2026-1", "images": ["ray"], "package": "libssl3t64",
                                "reason": "not reachable in this image, see the ADR", "expires": "2027-01-31"}])
        rc = self.run_gate(self.both(report([vuln("CVE-2026-1", "libssl3t64", "CRITICAL", "3.5.6")])))
        self.assertEqual(rc, 0, self.stdout + self.stderr)
        self.assertIn("1 excepted", self.summary())
        self.assertIn("## Covered by an exception", self.report_md())

    def test_exception_for_another_image_or_package_does_not_apply_supply_chain(self):
        for scope in ({"images": ["acme-ca"]}, {"package": "libother"}):
            with self.subTest(scope=scope):
                self.write_exceptions([dict({"id": "CVE-2026-1", "images": ["ray"], "package": "libssl3t64",
                                             "reason": "not reachable in that image at all",
                                             "expires": "2027-01-31"}, **scope)])
                rc = self.run_gate(self.both(report([vuln("CVE-2026-1", "libssl3t64", "CRITICAL", "3.5.6")])))
                self.assertEqual(rc, 1)
                self.assertIn("matches no finding", self.report_md())

    def test_expired_exception_no_longer_applies_supply_chain(self):
        self.write_exceptions([{"id": "CVE-2026-1", "images": ["ray"], "package": "libssl3t64",
                                "reason": "accepted until the upstream fix", "expires": "2026-12-04"}])
        rc = self.run_gate(self.both(report([vuln("CVE-2026-1", "libssl3t64", "CRITICAL", "3.5.6")])))
        self.assertEqual(rc, 1)
        self.assertIn("exception CVE-2026-1 (ray, libssl3t64) expired on 2026-12-04", self.report_md())

    def test_exception_valid_on_its_expiry_day_supply_chain(self):
        self.write_exceptions([{"id": "CVE-2026-1", "images": ["ray"], "package": "l",
                                "reason": "accepted until the upstream fix", "expires": "2026-12-05"}])
        self.assertEqual(self.run_gate(self.both(report([vuln("CVE-2026-1", "l", "CRITICAL", "2")]))), 0)

    def test_malformed_exceptions_are_refused_supply_chain(self):
        good = {"id": "CVE-2026-1", "images": ["ray"], "package": "libssl3t64",
                "reason": "a reason that is long enough", "expires": "2027-01-31"}
        eosl = {"eosl": True, "images": ["ray"], "reason": "a reason that is long enough", "expires": "2027-02-01"}
        cases = {
            "missing reason": {k: v for k, v in good.items() if k != "reason"},
            "short reason": dict(good, reason="wontfix"),
            "missing expiry": {k: v for k, v in good.items() if k != "expires"},
            "bad date": dict(good, expires="31.01.2027"),
            "too far ahead": dict(good, expires="2027-12-31"),
            "unknown key": dict(good, severity="LOW"),
            "bad id": dict(good, id="libssl"),
            "images not a list": dict(good, images="ray"),
            "missing images": {k: v for k, v in good.items() if k != "images"},
            "empty images": dict(good, images=[]),
            "missing package": {k: v for k, v in good.items() if k != "package"},
            "empty package": dict(good, package=""),
            "eosl with id": dict(eosl, id="CVE-2026-1"),
            "eosl with package": dict(eosl, package="musl"),
            "eosl without images": {k: v for k, v in eosl.items() if k != "images"},
            "eosl false": dict(eosl, eosl=False),
            "eosl beyond 90 days": dict(eosl, expires="2027-03-06"),
        }
        for name, entry in cases.items():
            with self.subTest(name):
                self.write_exceptions([entry])
                rc = self.run_gate(self.both(report([])))
                self.assertEqual(rc, 2, name)
                self.assertIn("FAIL", self.stderr)

    def test_end_of_life_os_without_exception_fails_supply_chain(self):
        rc = self.run_gate(self.both(report([], os_family="alpine", os_name="3.18.12", eosl=True)))
        self.assertEqual(rc, 1)
        self.assertIn("end-of-life base without an exception: ray", self.summary())
        md = self.report_md()
        self.assertIn("alpine 3.18.12 (end of life)", md)
        self.assertIn("- ray (linux/arm64), alpine 3.18.12: **blocking: no valid end-of-life exception**", md)
        self.assertIn("error: ray (linux/amd64): alpine 3.18.12 is past its end of life", self.stdout)

    def test_end_of_life_exception_applies_to_its_images_supply_chain(self):
        self.write_exceptions([{"eosl": True, "images": ["ray"], "reason": "threat model finding F13, plan agreed",
                                "expires": "2027-03-05"}])
        rep_ = report([], os_family="alpine", os_name="3.18.12", eosl=True)
        self.assertEqual(self.run_gate(self.both(rep_)), 0, self.stdout + self.stderr)
        md = self.report_md()
        self.assertIn("alpine 3.18.12 (end of life, excepted)", md)
        self.assertIn("excepted until 2027-03-05: threat model finding F13", md)
        # The same exception does not cover another image.
        self.assertEqual(self.run_gate({("acme-ca", "linux/amd64"): rep_, ("acme-ca", "linux/arm64"): rep_}), 1)

    def test_expired_end_of_life_exception_fails_supply_chain(self):
        self.write_exceptions([{"eosl": True, "images": ["ray"], "reason": "threat model finding F13, plan agreed",
                                "expires": "2026-12-04"}])
        rc = self.run_gate(self.both(report([], os_family="alpine", os_name="3.18.12", eosl=True)))
        self.assertEqual(rc, 1)
        self.assertIn("exception end-of-life base of ray expired on 2026-12-04", self.report_md())

    def test_report_without_results_is_refused_supply_chain(self):
        cases = {
            "no results": {"ArtifactName": "x", "Metadata": {}},
            "empty results": {"ArtifactName": "x", "Metadata": {}, "Results": []},
            "os without os-pkgs result": {"ArtifactName": "x", "Metadata": {"OS": {"Family": "debian", "Name": "13"}},
                                          "Results": [{"Target": "usr/bin/app", "Class": "lang-pkgs"}]},
        }
        for name, doc in cases.items():
            with self.subTest(name):
                self.assertEqual(self.run_gate(self.both(doc)), 2, name)
                self.assertIn("ray_linux-", self.stderr)

    def test_findings_merge_across_platforms_and_binaries_supply_chain(self):
        """One finding per image, vulnerability and package: the OS target carries the per-platform digest and a
        Go module can sit in two binaries, but neither multiplies the count."""
        def rep_(digest):
            return {"ArtifactName": "x", "Metadata": {"OS": {"Family": "debian", "Name": "13.4"}}, "Results": [
                {"Target": f"reg.test/z/acme-ca@sha256:{digest * 64} (debian 13.4)", "Class": "os-pkgs",
                 "Vulnerabilities": [vuln("CVE-2026-1", "libssl3t64", "CRITICAL", "3.5.6")]},
                {"Target": "usr/local/bin/step", "Class": "lang-pkgs",
                 "Vulnerabilities": [vuln("CVE-2026-9", "github.com/jackc/pgx/v5", "CRITICAL", "5.9.0")]},
                {"Target": "usr/local/bin/step-ca", "Class": "lang-pkgs",
                 "Vulnerabilities": [vuln("CVE-2026-9", "github.com/jackc/pgx/v5", "CRITICAL", "5.9.0")]}]}
        rc = self.run_gate({("acme-ca", "linux/amd64"): rep_("c"), ("acme-ca", "linux/arm64"): rep_("d")})
        self.assertEqual(rc, 1)
        self.assertTrue(self.summary().startswith("FAIL: 2 critical with a fix"), self.summary())
        md = self.report_md()
        self.assertIn("| acme-ca | amd64, arm64 | CRITICAL | CVE-2026-1 | libssl3t64 | 1.0 | 3.5.6 | OS packages |", md)
        self.assertIn("| CVE-2026-9 | github.com/jackc/pgx/v5 | 1.0 | 5.9.0 | usr/local/bin/step, usr/local/bin/step-ca |", md)

    def test_counts_per_platform_image_supply_chain(self):
        rc = self.run_gate({
            ("controlplane", "linux/amd64"): report([vuln("CVE-2026-3", "a", "HIGH", "2"),
                                                    vuln("CVE-2026-5", "b", "LOW")]),
            ("controlplane", "linux/arm64"): report([]),
        })
        self.assertEqual(rc, 1)
        md = self.report_md()
        self.assertIn("| controlplane | linux/amd64 | `sha256:" + "b" * 64 + "` | debian 13.8 | 0 / 0 | 1 / 0 | 0 | 1 | 0 | 0 |", md)
        self.assertIn("| controlplane | linux/arm64 |", md)

    def test_missing_or_invalid_report_is_refused_supply_chain(self):
        path = self.write_images(self.both(report([])))
        os.remove(os.path.join(self.dir, "ray_linux-arm64.trivy.json"))
        with contextlib.redirect_stderr(io.StringIO()) as err:
            rc = vuln_gate.main(["--images", path, "--exceptions", self.exceptions, "--out", self.out,
                                 "--today", TODAY.isoformat()])
        self.assertEqual(rc, 2)
        self.assertIn("ray_linux-arm64.trivy.json", err.getvalue())
        self.assertFalse(os.path.exists(os.path.join(self.out, "summary.txt")))
        self.assertEqual(self.run_gate({("ray", "linux/amd64"): ["not", "a", "report"]}), 2)
        self.assertEqual(self.run_gate({("ray", "linux/amd64"): {"Results": []}}), 2)

    def test_empty_images_list_is_refused_supply_chain(self):
        path = os.path.join(self.dir, "images.txt")
        open(path, "w").close()
        with contextlib.redirect_stderr(io.StringIO()):
            rc = vuln_gate.main(["--images", path, "--exceptions", self.exceptions, "--out", self.out])
        self.assertEqual(rc, 2)

    def test_committed_exceptions_file_is_valid_supply_chain(self):
        """The reviewed exceptions file loads with the rules above (no expiry check against today, so the
        test does not break on the expiry date; an expired entry stops applying in the scan instead)."""
        path = os.path.join(HERE, "vuln-exceptions.json")
        with open(path) as f:
            entries = json.load(f)["exceptions"]
        dates = [datetime.date.fromisoformat(e["expires"]) for e in entries]
        day = min(dates) if dates else TODAY
        valid, expired = vuln_gate.load_exceptions(path, day)
        self.assertEqual(len(valid) + len(expired), len(entries))
        self.assertEqual(expired, [])


if __name__ == "__main__":
    unittest.main()
