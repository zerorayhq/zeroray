"""Tests for notices.py (ADR-0048; specification section 8.4, supply chain).

    python3 -m unittest discover -s deploy/supply-chain -p 'test_*.py'
"""

import json
import os
import re
import tempfile
import unittest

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
        """FR-CRT-03, ADR-0056: the private ACME CA image's Go binaries, which the
        SBOM scan lists without a licence, carry their licence and source here,
        at the version of the step-ca base image pinned in deploy/acme-ca/Dockerfile."""
        root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        extra = notices.load_extra(os.path.join(root, "deploy/supply-chain/extra-components.json"))
        with open(os.path.join(root, "deploy/acme-ca/Dockerfile"), encoding="utf-8") as fh:
            base = re.search(r"^FROM (docker\.io/smallstep/step-ca:(\d+\.\d+\.\d+)-hsm@sha256:[0-9a-f]{64})$", fh.read(), re.M)
        self.assertIsNotNone(base, "deploy/acme-ca/Dockerfile no longer starts from a pinned step-ca HSM build")
        with open(os.path.join(root, "deploy/supply-chain/extra-components.json"), encoding="utf-8") as fh:
            comment = json.load(fh)["_comment_acme-ca"]
        self.assertIn(base.group(1), comment, "the acme-ca entries were read from another base image; re-read them")
        comps = {c["name"].split(" (")[0]: c for c in extra.get("acme-ca", [])}
        self.assertEqual(set(comps), {"step-ca", "step CLI", "step-kms-plugin"})
        self.assertEqual(comps["step-ca"]["version"], base.group(2))
        for c in comps.values():
            self.assertEqual(c["license"], "Apache-2.0", c)
            self.assertIn(c["version"], c["source"], c)
        text = notices.render({"registry.test/x/acme-ca@sha256:aa": {}}, extra)
        self.assertIn("| step-kms-plugin (github.com/smallstep/step-kms-plugin) | 0.16.2 | Apache-2.0 |", text)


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
