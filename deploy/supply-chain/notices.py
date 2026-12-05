#!/usr/bin/env python3
"""Third-party licence notice from the SBOMs of sbom.sh (ADR-0048).

    python3 deploy/supply-chain/notices.py <sbom-dir> [<out-file>]

Reads <sbom-dir>/images.txt and the SPDX JSON files it lists and writes a
Markdown notice (default <sbom-dir>/THIRD_PARTY_NOTICES.md): per image, every
package with version and declared licence, and a section with the copyleft
components and where their corresponding source is published. Standard
library only, so it runs in the CI image as it is.

Components without a licence (NOASSERTION) cannot be classified, so a
copyleft component could be missing from the source section (ADR-0066):

- a Go module without a licence, or with only LicenseRef-* terms (licence
  files Syft could not classify), fails the run (exit 1). sbom.sh lets Syft
  read Go module licences from the module cache and the Go module proxy, so
  every published module resolves; a gap means the lookup failed or the
  module has no licence file, and a maintainer adds a reviewed entry to
  licence-overrides.json;
- any other component without a licence is a warning on stderr, and the
  notice lists it in its own section with its source location.

Exit status: 0 notice written, 1 notice written but unresolved Go modules,
2 usage error.
"""

import json
import os
import re
import sys
from urllib.parse import quote, unquote

# Licence identifiers whose terms tie distribution of binaries to the
# availability of source code (strong or weak copyleft). SBOM licence fields
# are not always SPDX identifiers, so this also matches GPL, GPLv2+,
# LGPLv2.1, GPL-any, LicenseRef-GPL and lowercase forms: the name must not be
# part of a longer word, but may be followed by a version, "v", "+" or "-".
COPYLEFT = re.compile(
    r"(?<![a-z])(?:[al]?gpl|mpl|epl|cddl|eupl|osl)(?![a-uw-z])",
    re.IGNORECASE,
)

POLICY = """\
ZeroRay images are published on the GitHub container registry with each
release (ADR-0048). The components below are used unmodified. For every
component in the copyleft section, the complete corresponding source is
published at the location listed there, and for at least three years after
each release the maintainers provide a copy on request through the issue
tracker of https://github.com/zerorayhq/zeroray (written offer under GPL-2.0
section 3(b) and LGPL-2.1 section 6(c)).
"""


def purl_of(pkg):
    for ref in pkg.get("externalRefs", []):
        if ref.get("referenceType") == "purl":
            return ref.get("referenceLocator", "")
    return ""


def parse_purl(purl):
    """pkg:type/namespace/name@version?qualifiers -> (type, ns, name, version, quals)."""
    m = re.match(r"^pkg:([^/]+)/(.+?)(?:@([^?#]+))?(?:\?([^#]*))?(?:#.*)?$", purl)
    if not m:
        return None
    typ, path, version, query = m.groups()
    parts = [unquote(p) for p in path.split("/")]
    quals = {}
    for kv in (query or "").split("&"):
        if "=" in kv:
            k, v = kv.split("=", 1)
            quals[k] = unquote(v)
    return typ, "/".join(parts[:-1]), parts[-1], unquote(version or ""), quals


def source_location(pkg):
    """Where the corresponding source of a package is published."""
    p = parse_purl(purl_of(pkg))
    if p:
        typ, ns, name, version, quals = p
        if typ == "deb":
            # Debian publishes source by source package and source version:
            # "upstream=<source>@<version>" when either differs from the
            # binary; a binNMU (+bN) keeps the source version without it.
            src, _, src_version = quals.get("upstream", name).partition("@")
            src_version = src_version or re.sub(r"\+b[0-9]+$", "", version)
            return f"https://snapshot.debian.org/package/{quote(src)}/{quote(src_version)}/"
        if typ == "apk":
            # The APKBUILD and source links of the origin package, in
            # whichever repository (main, community) of that release.
            src = quals.get("upstream", name)
            m = re.search(r"(\d+\.\d+)", quals.get("distro", ""))
            branch = f"&branch=v{m.group(1)}" if m else ""
            return f"https://pkgs.alpinelinux.org/packages?name={quote(src)}{branch}"
        if typ == "golang":
            mod = f"{ns}/{name}" if ns else name
            return f"https://proxy.golang.org/{mod.lower()}/@v/{version}.zip"
        if typ == "npm":
            full = f"{ns}/{name}" if ns else name
            return f"https://registry.npmjs.org/{full}/-/{name}-{version}.tgz"
    loc = pkg.get("downloadLocation", "")
    if loc and loc not in ("NOASSERTION", "NONE"):
        return loc
    return "upstream project of the package (no location in the SBOM)"


# Terms of an SPDX licence expression, without operators and parentheses.
EXPRESSION_TERM = re.compile(r"[^\s()]+")
EXPRESSION_OPERATORS = {"AND", "OR", "WITH"}


def only_licence_refs(lic):
    """True when every term of the expression is a LicenseRef-*: for a Go
    module that is what Syft writes for a licence file it cannot classify."""
    terms = [t for t in EXPRESSION_TERM.findall(lic) if t.upper() not in EXPRESSION_OPERATORS]
    return bool(terms) and all(t.startswith("LicenseRef-") for t in terms)


def scanned_licence(pkg):
    for key in ("licenseDeclared", "licenseConcluded"):
        v = pkg.get(key, "")
        if v and v not in ("NOASSERTION", "NONE"):
            return v
    return "NOASSERTION"


def is_unresolved(pkg, lic):
    """No usable licence: NOASSERTION, or a Go module whose licence consists
    of unclassified licence files only (ADR-0066)."""
    return lic == "NOASSERTION" or (is_go_module(pkg) and only_licence_refs(lic))


def licence_of(pkg, overrides=None):
    """The SBOM's licence; a reviewed override only where the SBOM has none
    usable (is_unresolved)."""
    lic = scanned_licence(pkg)
    if is_unresolved(pkg, lic):
        entry = override_for(pkg, overrides or {})
        if entry:
            return entry["license"]
    return lic


def purl_key(pkg):
    """The purl without qualifiers and subpath, and the same without version."""
    purl = re.split(r"[?#]", purl_of(pkg), maxsplit=1)[0]
    return purl, purl.rsplit("@", 1)[0] if "@" in purl else purl


def override_for(pkg, overrides):
    """licence-overrides.json entry for a package: exact purl@version first,
    then the purl without version (any version)."""
    for key in purl_key(pkg):
        if key and key in overrides:
            return overrides[key]
    return None


def load_overrides(path):
    """licence-overrides.json -> {purl[@version]: {"license", "reason"}}."""
    if not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    out = {}
    for k, v in data.items():
        if k.startswith("_"):
            continue
        if not k.startswith("pkg:") or not isinstance(v, dict) or not v.get("license") or not v.get("reason"):
            raise ValueError(f"{path}: entry {k!r} needs a purl key, a license and a reason")
        out[k] = v
    return out


def is_go_module(pkg):
    return purl_of(pkg).startswith("pkg:golang/")


def unresolved(images, overrides=None):
    """[(image, name, version, is_go_module)] of components without a licence."""
    out = []
    for image in sorted(images):
        for (name, version) in sorted(images[image]):
            pkg = images[image][(name, version)]
            if is_unresolved(pkg, licence_of(pkg, overrides)):
                out.append((image, name, version, is_go_module(pkg)))
    return out


def load_extra(path):
    """extra-components.json -> {image name: [component]}."""
    if not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    return {k: v for k, v in data.items() if not k.startswith("_")}


def image_short(image):
    return image.rsplit("/", 1)[-1].split("@")[0].split(":")[0]


def load(sbom_dir):
    """images.txt -> {image: {(name, version): pkg}} with platforms merged."""
    images = {}
    with open(os.path.join(sbom_dir, "images.txt"), encoding="utf-8") as fh:
        for line in fh:
            fields = line.split()
            # Four fields, or five with the SBOM's hash (sbom.sh, ADR-0079).
            if len(fields) not in (4, 5):
                continue
            index, _platform, _digest, sbom = fields[:4]
            with open(os.path.join(sbom_dir, sbom), encoding="utf-8") as sf:
                doc = json.load(sf)
            described = set(doc.get("documentDescribes", []))
            pkgs = images.setdefault(index, {})
            for pkg in doc.get("packages", []):
                # The image itself is a package in syft's SBOM; skip it.
                if pkg.get("SPDXID") in described or purl_of(pkg).startswith("pkg:oci/"):
                    continue
                key = (pkg.get("name", ""), pkg.get("versionInfo", ""))
                pkgs.setdefault(key, pkg)
    return images


def render(images, extra=None, overrides=None):
    extra = extra or {}
    out = ["# Third-party notices", "", POLICY]
    copyleft = {}
    unknown = {}
    for image in sorted(images):
        pkgs = images[image]
        out += [f"## {image}", "", "| Package | Version | Licence |", "| --- | --- | --- |"]
        for (name, version) in sorted(pkgs):
            pkg = pkgs[(name, version)]
            lic = licence_of(pkg, overrides)
            out.append(f"| {name} | {version} | {lic} |")
            if is_unresolved(pkg, lic):
                unknown.setdefault((name, version), (source_location(pkg), set()))[1].add(image)
            elif COPYLEFT.search(lic):
                copyleft.setdefault((name, version, lic), (source_location(pkg), set()))[1].add(image)
        built = extra.get(image_short(image), [])
        if built:
            out += ["", "Built from source inside the base image (not visible to the SBOM scan):", "",
                    "| Component | Version | Licence | Source |", "| --- | --- | --- | --- |"]
            for c in built:
                out.append(f"| {c['name']} | {c['version']} | {c['license']} | {c['source']} |")
                if COPYLEFT.search(c["license"]):
                    copyleft.setdefault((c["name"], c["version"], c["license"]), (c["source"], set()))[1].add(image)
        out.append("")
    out += ["## Copyleft components and their source", ""]
    if not copyleft:
        out += ["None.", ""]
    else:
        out += ["| Package | Version | Licence | Source | Images |", "| --- | --- | --- | --- | --- |"]
        for (name, version, lic) in sorted(copyleft):
            src, imgs = copyleft[(name, version, lic)]
            names = ", ".join(sorted(image_short(i) for i in imgs))
            out.append(f"| {name} | {version} | {lic} | {src} | {names} |")
        out.append("")
    if unknown:
        out += ["## Components without a detected licence", "",
                "The SBOM scan found no licence for these components. Their terms are those of the source "
                "listed here; any copyleft obligation is met in the same way as for the section above.", "",
                "| Package | Version | Source | Images |", "| --- | --- | --- | --- |"]
        for (name, version) in sorted(unknown):
            src, imgs = unknown[(name, version)]
            names = ", ".join(sorted(image_short(i) for i in imgs))
            out.append(f"| {name} | {version} | {src} | {names} |")
        out.append("")
    return "\n".join(out)


def report_unresolved(images, overrides, stream=None):
    """Warns about every component without a licence; returns the number of
    Go modules among them, which fail the run (ADR-0066)."""
    stream = stream or sys.stderr
    annotate = os.environ.get("GITHUB_ACTIONS") == "true"
    gaps = unresolved(images, overrides)
    for image, name, version, go in gaps:
        level = "error" if go else "warning"
        msg = f"{image_short(image)}: {name} {version} has no recognised licence in the SBOM"
        if go:
            msg += " (Go module: the Syft module licence lookup failed; see licence-overrides.json)"
        print(f"::{level}::{msg}" if annotate else f"notices: {level.upper()}: {msg}", file=stream)
    return sum(1 for g in gaps if g[3])


def main(argv):
    if len(argv) not in (2, 3):
        print(__doc__.strip(), file=sys.stderr)
        return 2
    sbom_dir = argv[1]
    target = argv[2] if len(argv) == 3 else os.path.join(sbom_dir, "THIRD_PARTY_NOTICES.md")
    here = os.path.dirname(os.path.abspath(__file__))
    extra = load_extra(os.path.join(here, "extra-components.json"))
    overrides = load_overrides(os.path.join(here, "licence-overrides.json"))
    images = load(sbom_dir)
    text = render(images, extra, overrides)
    with open(target, "w", encoding="utf-8") as fh:
        fh.write(text)
    print(f"wrote {target}", file=sys.stderr)
    failed = report_unresolved(images, overrides)
    if failed:
        print(f"notices: FAIL: {failed} Go module(s) without a licence; the notice cannot show whether they "
              "are copyleft (ADR-0066)", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
