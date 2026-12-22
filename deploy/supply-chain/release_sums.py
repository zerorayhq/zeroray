#!/usr/bin/env python3
"""SHA256SUMS over every GitHub release asset (FR-CRT-03 supply chain, ADR-0079).

    release_sums.py assets --version <version>
    release_sums.py write --dir <asset dir> --version <version>
    release_sums.py check --dir <asset dir> --version <version>

assets  prints the name of every file the release uploads besides SHA256SUMS
        and its Sigstore bundle, one per line: the static binaries, the
        single-node bundles and their .sha256 files, the Helm chart packages
        (zeroray and zeroray-operator),
        supply-chain.tar.gz, the vulnerability scan files and the stamped
        single-node get.sh.
write   fails unless <asset dir> holds exactly those files (a missing asset or
        a stray file stops the release), then writes <asset dir>/SHA256SUMS in
        the format of sha256sum, sorted by name, so "sha256sum -c" checks any
        downloaded asset. The release job runs it as the last step that adds
        an asset and then signs SHA256SUMS keylessly (sign.sh --blob).
check   fails unless <asset dir> holds exactly the assets, SHA256SUMS and
        SHA256SUMS.sigstore.json, and SHA256SUMS lists exactly the assets with
        their current sha256. The release job runs it right before the upload,
        which then uploads that directory and nothing else.

<version> is the release version without the leading "v" (release_meta.py),
as the image tags, the chart and the bundles carry it.

Python standard library only.
"""

import argparse
import hashlib
import os
import re
import sys

SUMS = "SHA256SUMS"
SUMS_BUNDLE = SUMS + ".sigstore.json"
# The loops of the "Binaries" and "Single-node installation bundles" steps of
# .github/workflows/release.yml (checked by test_release_sums.py).
ARCHES = ("amd64", "arm64")
BINARIES = ("dataplane", "ray")
# get.sh: deploy/single-node/get.sh stamped with the release (stamp-get.sh,
# issue #286).
FIXED = ("supply-chain.tar.gz", "image-scan.tar.gz", "image-scan-report.md", "get.sh")

VERSION = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$")
LINE = re.compile(r"^([0-9a-f]{64}) [ *]([^/\s]+)$")


class SumsError(Exception):
    """The release assets or their checksums are not what the release publishes."""


def expected_assets(version):
    """Returns the sorted names of every release asset except SHA256SUMS and its bundle."""
    if not VERSION.match(version or ""):
        raise SumsError(f"version {version!r} is not <major>.<minor>.<patch>[-<pre-release>] without a leading v")
    names = [f"zeroray-{b}-linux-{a}" for b in BINARIES for a in ARCHES]
    for a in ARCHES:
        bundle = f"zeroray-{version}-linux-{a}.tar.gz"
        names += [bundle, bundle + ".sha256"]
    # The Helm chart packages of the "Helm chart" step: the zeroray chart and
    # the operator chart published on its own (ADR-0085 decision 10).
    names += [f"zeroray-{version}.tgz", f"zeroray-operator-{version}.tgz"]
    names += FIXED
    return sorted(names)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def dir_entries(d):
    names = set()
    for name in os.listdir(d):
        path = os.path.join(d, name)
        if os.path.islink(path) or not os.path.isfile(path):
            raise SumsError(f"{path} is not a regular file; the release uploads only files")
        names.add(name)
    return names


def compare_names(have, want, where):
    problems = []
    missing = sorted(want - have)
    stray = sorted(have - want)
    if missing:
        problems.append("missing: " + ", ".join(missing))
    if stray:
        problems.append("not a release asset: " + ", ".join(stray))
    if problems:
        raise SumsError(f"{where}: " + "; ".join(problems))


def render(d, names):
    """Returns the SHA256SUMS text for names in directory d."""
    return "".join(f"{sha256_file(os.path.join(d, n))}  {n}\n" for n in sorted(names))


def parse(text, source):
    """Returns {name: sha256} from SHA256SUMS text; refuses malformed or duplicate lines."""
    out = {}
    for n, line in enumerate(text.splitlines(), 1):
        m = LINE.match(line)
        if not m or m.group(2) in (".", ".."):
            raise SumsError(f"{source}:{n}: malformed line {line!r}")
        if m.group(2) in out:
            raise SumsError(f"{source}:{n}: {m.group(2)} is listed twice")
        out[m.group(2)] = m.group(1)
    if not out:
        raise SumsError(f"{source}: lists no file")
    return out


def write(d, version):
    want = set(expected_assets(version))
    compare_names(dir_entries(d), want, d)
    text = render(d, want)
    with open(os.path.join(d, SUMS), "w", encoding="utf-8") as fh:
        fh.write(text)
    return text


def check(d, version):
    want = set(expected_assets(version))
    compare_names(dir_entries(d), want | {SUMS, SUMS_BUNDLE}, d)
    path = os.path.join(d, SUMS)
    with open(path, encoding="utf-8") as fh:
        listed = parse(fh.read(), path)
    compare_names(set(listed), want, path)
    for name in sorted(want):
        got = sha256_file(os.path.join(d, name))
        if got != listed[name]:
            raise SumsError(f"{name}: sha256 {got} differs from {listed[name]} in {SUMS}")
    return sorted(want)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("assets")
    a.add_argument("--version", required=True)
    for name in ("write", "check"):
        p = sub.add_parser(name)
        p.add_argument("--dir", required=True)
        p.add_argument("--version", required=True)
    args = ap.parse_args(argv)
    try:
        if args.cmd == "assets":
            print("\n".join(expected_assets(args.version)))
        elif args.cmd == "write":
            sys.stdout.write(write(args.dir, args.version))
        else:
            names = check(args.dir, args.version)
            print(f"release sums: {len(names)} assets match {SUMS}", file=sys.stderr)
    except (SumsError, OSError) as err:
        print(f"release sums: FAIL: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
