"""Tests for notices.py (ADR-0048; specification section 8.4, supply chain).

    python3 -m unittest discover -s deploy/supply-chain -p 'test_*.py'
"""

import contextlib
import io
import json
import os
import re
import tempfile
import unittest
from unittest import mock

import notices


def spdx(packages):
    doc = {"spdxVersion": "SPDX-2.3", "documentDescribes": ["SPDXRef-image"], "packages": [
        {"SPDXID": "SPDXRef-image", "name": "registry.test/x/ray", "versionInfo": "sha256:aa",
         "licenseDeclared": "NOASSERTION", "externalRefs": []}]}
    for i, (name, version, lic, purl) in enumerate(packages):
        doc["packages"].append({"SPDXID": f"SPDXRef-p{i}", "name": name, "versionInfo": version,
                                "licenseDeclared": lic, "downloadLocation": "NOASSERTION",
                                "externalRefs": [{"referenceType": "purl", "referenceLocator": purl}]})
    return doc


# A repository value in values.yaml at any indentation, quoted or not.
REPOSITORY_LINE = re.compile(r"^\s+repository:\s*[\"']?([^\"'\s#]+)")


class NoticesTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        amd = spdx([("busybox", "1.36.1-r7", "GPL-2.0-only", "pkg:apk/alpine/busybox@1.36.1-r7?arch=x86_64&distro=alpine-3.18.12"),
                    ("libc6", "2.41-1", "LGPL-2.1-or-later", "pkg:deb/debian/libc6@2.41-1?arch=amd64&upstream=glibc&distro=debian-13"),
                    ("github.com/jackc/pgx/v5", "v5.13.0", "MIT", "pkg:golang/github.com/jackc/pgx/v5@v5.13.0")])
        arm = spdx([("busybox", "1.36.1-r7", "GPL-2.0-only", "pkg:apk/alpine/busybox@1.36.1-r7?arch=aarch64&distro=alpine-3.18.12")])
        for name, doc in (("c_linux-amd64.spdx.json", amd), ("c_linux-arm64.spdx.json", arm)):
            with open(os.path.join(self.dir, name), "w", encoding="utf-8") as fh:
                json.dump(doc, fh)
        with open(os.path.join(self.dir, "images.txt"), "w", encoding="utf-8") as fh:
            fh.write("registry.test/x/ray@sha256:aa linux/amd64 sha256:bb c_linux-amd64.spdx.json\n")
            fh.write("registry.test/x/ray@sha256:aa linux/arm64 sha256:cc c_linux-arm64.spdx.json\n")

    def test_lists_every_package_once_per_image(self):
        text = notices.render(notices.load(self.dir))
        self.assertEqual(text.count("| busybox | 1.36.1-r7 | GPL-2.0-only |\n"), 1)
        self.assertIn("| github.com/jackc/pgx/v5 | v5.13.0 | MIT |", text)
        self.assertNotIn("| registry.test/x/ray |", text, "the image itself is not a component")
        self.assertIn("ADR-0048", text)

    def test_reads_images_txt_with_sbom_hashes_supply_chain(self):
        # sbom.sh adds each SBOM's sha256 as a fifth field (ADR-0079).
        before = notices.render(notices.load(self.dir))
        path = os.path.join(self.dir, "images.txt")
        with open(path, encoding="utf-8") as fh:
            lines = [l.rstrip("\n") + " sha256:" + "d" * 64 for l in fh]
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        self.assertEqual(notices.render(notices.load(self.dir)), before)

    def test_copyleft_components_have_source_locations(self):
        text = notices.render(notices.load(self.dir))
        section = text.split("## Copyleft components and their source", 1)[1]
        self.assertIn("https://pkgs.alpinelinux.org/packages?name=busybox&branch=v3.18", section)
        self.assertIn("https://snapshot.debian.org/package/glibc/2.41-1/", section)
        self.assertNotIn("pgx", section, "MIT is not copyleft")

    def test_components_built_from_source_are_added(self):
        extra = {"ray": [{"name": "LibVNCServer", "version": "0.9.15", "license": "GPL-2.0-or-later",
                                "source": "https://example.test/libvncserver-0.9.15.tar.gz"}]}
        text = notices.render(notices.load(self.dir), extra)
        section = text.split("## Copyleft components and their source", 1)[1]
        self.assertIn("| LibVNCServer | 0.9.15 | GPL-2.0-or-later | https://example.test/libvncserver-0.9.15.tar.gz | ray |", section)

    def test_copyleft_spellings(self):
        for lic in ("GPL", "GPLv2+", "LGPLv2.1", "GPL-any", "LicenseRef-GPL", "gpl-2.0", "GPL-2.0-only",
                    "LGPL-2.1-or-later", "AGPL-3.0", "MPL-2.0", "EPL-1.0", "CDDL-1.0", "EUPL-1.2", "OSL-3.0",
                    "MIT AND GPL-2.0+", "(GPL-2.0 OR MIT)"):
            self.assertTrue(notices.COPYLEFT.search(lic), lic)
        for lic in ("MIT", "Apache-2.0", "BSD-3-Clause", "ISC", "NOASSERTION", "Zlib", "Unlicense", "Simplified-BSD"):
            self.assertFalse(notices.COPYLEFT.search(lic), lic)

    def test_debian_source_version(self):
        def loc(purl):
            return notices.source_location({"externalRefs": [{"referenceType": "purl", "referenceLocator": purl}]})
        self.assertEqual(loc("pkg:deb/debian/libssl3t64@3.5.1-1?upstream=openssl&distro=debian-13"),
                         "https://snapshot.debian.org/package/openssl/3.5.1-1/")
        self.assertEqual(loc("pkg:deb/debian/libgcc-s1@14.2.0-19?upstream=gcc-14%4014.2.0-19&distro=debian-13"),
                         "https://snapshot.debian.org/package/gcc-14/14.2.0-19/")
        self.assertEqual(loc("pkg:deb/debian/libfoo1@1.2-3+b2?upstream=foo&distro=debian-13"),
                         "https://snapshot.debian.org/package/foo/1.2-3/")
        self.assertEqual(loc("pkg:deb/debian/tzdata@2025b-4?distro=debian-13"),
                         "https://snapshot.debian.org/package/tzdata/2025b-4/")

    def test_shipped_extra_components_file_is_valid(self):
        here = os.path.dirname(os.path.abspath(__file__))
        extra = notices.load_extra(os.path.join(here, "extra-components.json"))
        self.assertIn("ray", extra)
        for c in extra["ray"]:
            self.assertTrue(c["name"] and c["version"] and c["license"] and c["source"], c)

    def test_acme_ca_binaries_are_listed_FR_CRT_03(self):
        """FR-CRT-03, ADR-0056: the private ACME CA image's Go binaries carry
        their licence and source here, at the upstream release tags that
        deploy/acme-ca/build/go.mod requires and deploy/acme-ca/Dockerfile
        builds and stamps as the version (ADR-0056 amendment of 2026-12-10)."""
        root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        extra = notices.load_extra(os.path.join(root, "deploy/supply-chain/extra-components.json"))
        with open(os.path.join(root, "deploy/acme-ca/build/go.mod"), encoding="utf-8") as fh:
            gomod = fh.read()
        with open(os.path.join(root, "deploy/acme-ca/Dockerfile"), encoding="utf-8") as fh:
            dockerfile = fh.read()
        # Unmodified upstream source: no replace directive swaps a module
        # for another source.
        self.assertNotRegex(gomod, r"(?m)^\s*replace\b")
        comps = {c["name"].split(" (")[0]: c for c in extra.get("acme-ca", [])}
        self.assertEqual(set(comps), {"step-ca", "step CLI", "step-kms-plugin"})
        for name, module, arg in (("step-ca", "github.com/smallstep/certificates", "STEP_CA_VERSION"),
                                  ("step CLI", "github.com/smallstep/cli", "STEP_CLI_VERSION"),
                                  ("step-kms-plugin", "github.com/smallstep/step-kms-plugin",
                                   "STEP_KMS_PLUGIN_VERSION")):
            req = re.search(r"^\t" + re.escape(module) + r" v(\d+\.\d+\.\d+)\b", gomod, re.M)
            self.assertIsNotNone(req, f"deploy/acme-ca/build/go.mod does not require a release of {module}")
            self.assertEqual(comps[name]["version"], req.group(1), name)
            self.assertIn(f"\nARG {arg}={req.group(1)}\n", dockerfile, f"{arg} differs from build/go.mod")
            self.assertEqual(comps[name]["source"], f"https://{module}/archive/refs/tags/v{req.group(1)}.tar.gz")
        for c in comps.values():
            self.assertEqual(c["license"], "Apache-2.0", c)
            self.assertIn(c["version"], c["source"], c)
        text = notices.render({"registry.test/x/acme-ca@sha256:aa": {}}, extra)
        self.assertIn("| step-kms-plugin (github.com/smallstep/step-kms-plugin) | "
                      + comps["step-kms-plugin"]["version"] + " | Apache-2.0 |", text)


class GoModuleLicenceTest(unittest.TestCase):
    """FR-CRT-03, ADR-0066: Go modules embedded in the images (the step-ca
    binaries of the ACME CA image and the project's own binaries) carry
    their licence, MPL-2.0 modules reach the copyleft section, and a Go
    module without a licence fails the notice step."""

    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

    def write(self, packages):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "a.spdx.json"), "w", encoding="utf-8") as fh:
            json.dump(spdx(packages), fh)
        with open(os.path.join(d, "images.txt"), "w", encoding="utf-8") as fh:
            fh.write("registry.test/x/acme-ca@sha256:aa linux/amd64 sha256:bb a.spdx.json\n")
        return d

    def run_main(self, d):
        out = os.path.join(d, "NOTICE.md")
        err = io.StringIO()
        with contextlib.redirect_stderr(err), mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "false"}):
            code = notices.main(["notices.py", d, out])
        with open(out, encoding="utf-8") as fh:
            return code, fh.read(), err.getvalue()

    def test_mpl_go_module_with_concluded_licence_is_copyleft_FR_CRT_03(self):
        # Syft's Go licence search fills licenseConcluded, not licenseDeclared.
        d = self.write([])
        with open(os.path.join(d, "a.spdx.json"), encoding="utf-8") as fh:
            doc = json.load(fh)
        doc["packages"].append({"SPDXID": "SPDXRef-v", "name": "github.com/hashicorp/vault/api", "versionInfo": "v1.22.0",
                                "licenseDeclared": "NOASSERTION", "licenseConcluded": "MPL-2.0",
                                "externalRefs": [{"referenceType": "purl",
                                                  "referenceLocator": "pkg:golang/github.com/hashicorp/vault/api@v1.22.0"}]})
        with open(os.path.join(d, "a.spdx.json"), "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        code, text, _ = self.run_main(d)
        self.assertEqual(code, 0)
        section = text.split("## Copyleft components and their source", 1)[1]
        self.assertIn("| github.com/hashicorp/vault/api | v1.22.0 | MPL-2.0 | "
                      "https://proxy.golang.org/github.com/hashicorp/vault/api/@v/v1.22.0.zip | acme-ca |", section)
        self.assertNotIn("without a detected licence", text)

    def test_go_module_without_licence_fails_FR_CRT_03(self):
        d = self.write([("github.com/hashicorp/go-multierror", "v1.1.1", "NOASSERTION",
                         "pkg:golang/github.com/hashicorp/go-multierror@v1.1.1")])
        code, text, err = self.run_main(d)
        self.assertEqual(code, 1, "an unresolved Go module could be copyleft, so the step must fail")
        self.assertIn("github.com/hashicorp/go-multierror v1.1.1 has no recognised licence", err)
        self.assertIn("FAIL", err)
        section = text.split("## Components without a detected licence", 1)[1]
        self.assertIn("| github.com/hashicorp/go-multierror | v1.1.1 | "
                      "https://proxy.golang.org/github.com/hashicorp/go-multierror/@v/v1.1.1.zip | acme-ca |", section)

    def test_other_component_without_licence_warns_FR_CRT_03(self):
        d = self.write([("libfoo1", "1.0-1", "NOASSERTION", "pkg:deb/debian/libfoo1@1.0-1?distro=debian-13")])
        code, text, err = self.run_main(d)
        self.assertEqual(code, 0)
        self.assertIn("WARNING: acme-ca: libfoo1 1.0-1 has no recognised licence", err)
        self.assertIn("| libfoo1 | 1.0-1 | https://snapshot.debian.org/package/libfoo1/1.0-1/ | acme-ca |", text)

    def test_go_module_with_only_licence_refs_fails_FR_CRT_03(self):
        # Syft writes LicenseRef-<hash> for a licence file it cannot classify:
        # that could hide a copyleft licence, so it counts as unresolved.
        refs = "LicenseRef-0406cb3e AND LicenseRef-e66a6197"
        d = self.write([("example.com/odd", "v1.0.0", refs, "pkg:golang/example.com/odd@v1.0.0"),
                        ("example.com/one", "v2.0.0", "(LicenseRef-aa)", "pkg:golang/example.com/one@v2.0.0"),
                        ("example.com/mixed", "v1.0.0", "AGPL-3.0-only AND LicenseRef-fea4f277",
                         "pkg:golang/example.com/mixed@v1.0.0"),
                        ("example.com/mit", "v1.0.0", "MIT OR LicenseRef-bb", "pkg:golang/example.com/mit@v1.0.0"),
                        ("tzdata", "2025b-4", "LicenseRef-public-domain", "pkg:deb/debian/tzdata@2025b-4?distro=debian-13")])
        code, text, err = self.run_main(d)
        self.assertEqual(code, 1)
        self.assertIn("example.com/odd v1.0.0 has no recognised licence", err)
        self.assertIn("example.com/one v2.0.0 has no recognised licence", err)
        for ok in ("example.com/mixed", "example.com/mit", "tzdata"):
            self.assertNotIn(ok, err, "a classified term, or a non-Go package, is resolved")
        copyleft, unknown = text.split("## Copyleft components and their source", 1)[1].split(
            "## Components without a detected licence", 1)
        self.assertIn("| example.com/odd | v1.0.0 | https://proxy.golang.org/example.com/odd/@v/v1.0.0.zip | acme-ca |", unknown)
        self.assertIn("| example.com/mixed | v1.0.0 | AGPL-3.0-only AND LicenseRef-fea4f277 |", copyleft)
        self.assertNotIn("example.com/odd", copyleft)
        self.assertNotIn("tzdata", unknown)

    def test_override_covers_go_module_with_only_licence_refs_FR_CRT_03(self):
        pkg = {"licenseConcluded": "LicenseRef-0406cb3e", "externalRefs": [
            {"referenceType": "purl", "referenceLocator": "pkg:golang/example.com/odd@v1.0.0"}]}
        overrides = {"pkg:golang/example.com/odd@v1.0.0": {"license": "BSD-2-Clause", "reason": "read LICENSE"}}
        self.assertEqual(notices.licence_of(pkg, overrides), "BSD-2-Clause")
        images = {"registry.test/x/ray@sha256:aa": {("example.com/odd", "v1.0.0"): pkg}}
        self.assertEqual(notices.unresolved(images, overrides), [])
        self.assertEqual(len(notices.unresolved(images, {})), 1)

    def test_github_actions_annotations_FR_CRT_03(self):
        images = {"registry.test/x/ray@sha256:aa": {
            ("example.com/m", "v1.0.0"): {"licenseDeclared": "NOASSERTION", "externalRefs": [
                {"referenceType": "purl", "referenceLocator": "pkg:golang/example.com/m@v1.0.0"}]}}}
        err = io.StringIO()
        with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}):
            self.assertEqual(notices.report_unresolved(images, {}, err), 1)
        self.assertTrue(err.getvalue().startswith("::error::ray: example.com/m v1.0.0 has no recognised licence"))

    def test_overrides_FR_CRT_03(self):
        def pkg(purl):
            return {"licenseDeclared": "NOASSERTION", "externalRefs": [{"referenceType": "purl", "referenceLocator": purl}]}
        overrides = {"pkg:golang/example.com/any": {"license": "MPL-2.0", "reason": "r"},
                     "pkg:golang/example.com/one@v1.0.0": {"license": "MIT", "reason": "r"}}
        self.assertEqual(notices.licence_of(pkg("pkg:golang/example.com/any@v9.9.9"), overrides), "MPL-2.0")
        self.assertEqual(notices.licence_of(pkg("pkg:golang/example.com/one@v1.0.0?type=module"), overrides), "MIT")
        self.assertEqual(notices.licence_of(pkg("pkg:golang/example.com/one@v1.0.1"), overrides), "NOASSERTION")
        declared = pkg("pkg:golang/example.com/any@v1.0.0")
        declared["licenseDeclared"] = "BSD-3-Clause"
        self.assertEqual(notices.licence_of(declared, overrides), "BSD-3-Clause", "the SBOM's licence wins")

    def test_shipped_overrides_are_valid_FR_CRT_03(self):
        overrides = notices.load_overrides(os.path.join(self.root, "deploy/supply-chain/licence-overrides.json"))
        own = notices.licence_of({"licenseDeclared": "NOASSERTION", "externalRefs": [{"referenceType": "purl",
            "referenceLocator": "pkg:golang/github.com/zerorayhq/zeroray@v0.0.0-20261202000000-000000000000"}]}, overrides)
        self.assertEqual(own, "AGPL-3.0-only")
        with open(os.path.join(self.root, "LICENSE"), encoding="utf-8") as fh:
            self.assertIn("GNU AFFERO GENERAL PUBLIC LICENSE", fh.readline())
        bad = os.path.join(tempfile.mkdtemp(), "o.json")
        with open(bad, "w", encoding="utf-8") as fh:
            json.dump({"pkg:golang/example.com/m": {"license": "MIT"}}, fh)
        with self.assertRaises(ValueError):
            notices.load_overrides(bad)
        with open(bad, "w", encoding="utf-8") as fh:
            json.dump({"pkg:golang/example.com/m": "MIT"}, fh)
        with self.assertRaisesRegex(ValueError, r"o\.json: entry 'pkg:golang/example.com/m'"):
            notices.load_overrides(bad)

    def test_sbom_script_enables_go_licence_search_FR_CRT_03(self):
        with open(os.path.join(self.root, "deploy/supply-chain/sbom.sh"), encoding="utf-8") as fh:
            script = fh.read()
        for var in ("SYFT_GOLANG_SEARCH_LOCAL_MOD_CACHE_LICENSES", "SYFT_GOLANG_SEARCH_REMOTE_LICENSES"):
            self.assertRegex(script, r"export %s=\$\{%s:-true\}" % (var, var))
        self.assertIn("go env GOMODCACHE", script)


class ShippedNoticesTest(unittest.TestCase):
    """The static notices that ship with the ray image and the chart (#124)."""

    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

    def test_ray_notice_lists_extra_components(self):
        with open(os.path.join(self.root, "deploy/ray/LICENSES.md"), encoding="utf-8") as fh:
            text = fh.read()
        extra = notices.load_extra(os.path.join(self.root, "deploy/supply-chain/extra-components.json"))
        for c in extra["ray"]:
            self.assertIn(f"| {c['name']} | {c['version']} | {c['license']} | {c['source']} |", text)
        with open(os.path.join(self.root, "deploy/ray/Dockerfile"), encoding="utf-8") as fh:
            self.assertIn("LICENSES.md /licenses/", fh.read())

    def test_chart_notice_names_every_third_party_image(self):
        with open(os.path.join(self.root, "deploy/helm/zeroray/NOTICE"), encoding="utf-8") as fh:
            text = fh.read()
        with open(os.path.join(self.root, "deploy/helm/zeroray/values.yaml"), encoding="utf-8") as fh:
            repos = [m.group(1) for m in (REPOSITORY_LINE.match(line) for line in fh) if m]
        third = [r for r in repos if "zerorayhq/zeroray" not in r]
        self.assertTrue(third)
        for r in third:
            self.assertIn(r, text)


if __name__ == "__main__":
    unittest.main()
