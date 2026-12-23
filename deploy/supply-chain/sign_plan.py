#!/usr/bin/env python3
"""What the release signs, and the policy it is verified against (ADR-0079).

    sign_plan.py refs --scanned <scan images.txt> --prefix <image prefix> --images "<name> ..."
    sign_plan.py compare --scanned <scan images.txt> --sbom <sbom images.txt> --platforms <p1,p2>
    sign_plan.py chart-ref --repo <chart repository>  < helm push output
    sign_plan.py charts --prefix <image prefix> <chart ref>...
    sign_plan.py policy --field identity-regexp|oidc-issuer [--release <tag>]

refs     prints "<prefix>/<name>@<index digest>" for every released image, in
         the order of --images (make print-images), taken from the images.txt
         that the vulnerability scan wrote (vuln-scan.sh). It fails when an
         image is missing, an unexpected image was scanned, one image was
         scanned under two index digests, or a line is malformed. The release
         signs these digests, never a tag resolved again later.
compare  fails unless the SBOM step (sbom.sh) covered exactly the scanned
         image indexes and, for every platform in --platforms, exactly the
         scanned platform digests. A tag that moved between the scan and the
         SBOMs, or an SBOM of an image that was not scanned, stops the release
         before anything is signed.
chart-ref prints "<repo>@<digest>" from the "Digest: sha256:..." line of
         "helm push", so a chart is signed by the digest it was pushed as.
charts   prints the chart references to sign, one per line in the order of
         CHARTS (the zeroray chart, then the operator chart published on its
         own, ADR-0085 decision 10), each "<prefix>/charts/<name>@sha256:...".
         It fails when a release chart is missing, a reference is not a
         release chart, a chart is given twice, or a reference is not by
         digest, so the release never signs only some of its charts.
policy   prints one field of the verification policy (the certificate
         identity's regular expression or the OIDC issuer), for verify.sh;
         the documentation test checks the documented command against it.
         With --release <tag> the expression accepts that release's tag only,
         and also the run on main if the tag is one of LEGACY_MAIN_RELEASES.

Python standard library only.
"""

import argparse
import re
import sys

# Keyless signing identity of release.yml (ADR-0079): the certificate's
# subject alternative name is the workflow file at the ref that started it.
# Since the amendment of 2026-12-23 (issue #353) a release runs only from its
# tag v<SemVer>, so the policy accepts tag identities only.
OIDC_ISSUER = "https://token.actions.githubusercontent.com"
IDENTITY_PREFIX = r"^https://github\.com/zerorayhq/zeroray/\.github/workflows/release\.yml@refs/"
TAG_PATTERN = r"v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?"
IDENTITY_REGEXP = IDENTITY_PREFIX + "tags/" + TAG_PATTERN + "$"

# The releases that were started from the Actions tab and therefore signed as
# release.yml@refs/heads/main (their release notes print that identity). They
# verify with the main identity when, and only when, the release being
# verified is named explicitly (--release); no other release ever does.
# Keep in step with release_identity_regexp in deploy/single-node/get.sh and
# install.sh (TestSingleNodeSignaturePins_NFR_OPS_01 compares them).
LEGACY_MAIN_RELEASES = ("v0.1.0-rc.3", "v0.1.0-rc.4", "v0.1.0")
# The sha256 of the SHA256SUMS each of them published. Release assets can be
# replaced and the run on main is accepted for these tags, so a SHA256SUMS
# signed later from main must not pass as theirs: verifiers also require
# this digest (get.sh and install.sh legacy_sums_sha256, verify.sh --sums).
LEGACY_MAIN_SUMS = {
    "v0.1.0-rc.3": "16895730fbd06d8a23f67e0136aa702f22e379d5064bf2056efe08daf6b15d83",
    "v0.1.0-rc.4": "af04bc3250e8b6f2abdf8f9e5dc369fadde48fa14b7cfce84d749dbf16f97316",
    "v0.1.0": "e86670668abd9a6472ca5f01cb09b69eaa31d6651f9af95b5b9622ab6233cd43",
}

DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")

# The Helm charts every release pushes to <prefix>/charts and signs (ADR-0079):
# the zeroray chart and the operator chart, which is also published on its own
# for clusters without ZeroRay (ADR-0085 decision 10).
CHARTS = ("zeroray", "zeroray-operator")


class PlanError(Exception):
    """The digests to sign do not match what was scanned."""


def identity_regexp(release=None):
    """The certificate identity expression, for all releases or for one tag.

    Without a release: any release tag (IDENTITY_REGEXP). With one: exactly
    that tag, and additionally refs/heads/main for LEGACY_MAIN_RELEASES.
    """
    if release is None:
        return IDENTITY_REGEXP
    tag = "v" + release[1:] if release.startswith("v") else "v" + release
    if not re.fullmatch(TAG_PATTERN, tag):
        raise PlanError(f"{release!r} is not a release tag v<major>.<minor>.<patch>[-<pre-release>]")
    escaped = tag.replace(".", r"\.")
    if tag in LEGACY_MAIN_RELEASES:
        return f"{IDENTITY_PREFIX}(tags/{escaped}|heads/main)$"
    return f"{IDENTITY_PREFIX}tags/{escaped}$"


def legacy_sums_sha256(release):
    """The pinned sha256 of a legacy release's SHA256SUMS, or "" for any other tag."""
    identity_regexp(release)  # validates the tag
    tag = "v" + release[1:] if release.startswith("v") else "v" + release
    return LEGACY_MAIN_SUMS.get(tag, "")


def parse_images(text, source):
    """Parses images.txt lines "<repo>@<index> <platform> <platform digest> <file> [sha256:<file hash>]".

    Returns a list of (repo, index, platform, platform_digest) tuples.
    """
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        fields = line.split()
        if len(fields) not in (4, 5) or "@" not in fields[0] or (len(fields) == 5 and not DIGEST.match(fields[4])):
            raise PlanError(f"{source}:{n}: malformed line {line!r}")
        repo, index = fields[0].rsplit("@", 1)
        platform, pdigest = fields[1], fields[2]
        if not repo or not DIGEST.match(index) or not DIGEST.match(pdigest) or platform.count("/") < 1:
            raise PlanError(f"{source}:{n}: malformed line {line!r}")
        out.append((repo, index, platform, pdigest))
    if not out:
        raise PlanError(f"{source}: no image listed")
    return out


def index_refs(scanned, prefix, images):
    """Returns "<prefix>/<name>@<index>" for each name of images, from the scan."""
    prefix = prefix.rstrip("/")
    by_repo = {}
    for repo, index, _, _ in scanned:
        by_repo.setdefault(repo, set()).add(index)
    expected = [f"{prefix}/{name}" for name in images]
    if not expected:
        raise PlanError("no release image named (make print-images printed nothing)")
    missing = [r for r in expected if r not in by_repo]
    extra = sorted(r for r in by_repo if r not in expected)
    if missing:
        raise PlanError("not scanned, so not signed: " + ", ".join(missing))
    if extra:
        raise PlanError("scanned but not a release image (make print-images): " + ", ".join(extra))
    refs = []
    for repo in expected:
        digests = by_repo[repo]
        if len(digests) != 1:
            raise PlanError(f"{repo} was scanned under {len(digests)} index digests: {', '.join(sorted(digests))}")
        refs.append(f"{repo}@{next(iter(digests))}")
    return refs


def compare(scanned, sbom, platforms):
    """Raises PlanError unless the SBOM list covers exactly the scanned images."""
    wanted = set(platforms)
    scanned_idx = {(r, i) for r, i, _, _ in scanned}
    sbom_idx = {(r, i) for r, i, _, _ in sbom}
    problems = []
    for r, i in sorted(sbom_idx - scanned_idx):
        problems.append(f"SBOM of {r}@{i}, which was not scanned")
    for r, i in sorted(scanned_idx - sbom_idx):
        problems.append(f"no SBOM of the scanned {r}@{i}")
    scanned_plat = {t for t in scanned if t[2] in wanted}
    sbom_plat = set(sbom)
    for r, i, p, d in sorted(sbom_plat - scanned_plat):
        problems.append(f"SBOM of {r}@{d} ({p}, index {i}), which is not a scanned platform image")
    for r, i, p, d in sorted(scanned_plat - sbom_plat):
        problems.append(f"no SBOM of the scanned {r}@{d} ({p}, index {i})")
    if problems:
        raise PlanError("the digests to sign differ from the scanned ones:\n  " + "\n  ".join(problems))


def chart_ref(helm_output, repo):
    """Returns "<repo>@<digest>" from the output of helm push."""
    digests = set(re.findall(r"^Digest:\s*(sha256:[0-9a-f]{64})\s*$", helm_output, re.MULTILINE))
    if len(digests) != 1:
        raise PlanError(f"helm push output has {len(digests)} chart digests, expected exactly one")
    if not repo or "@" in repo:
        raise PlanError(f"bad chart repository {repo!r}")
    return f"{repo}@{digests.pop()}"


def chart_refs(refs, prefix):
    """Returns the chart references in the order of CHARTS, one per release chart."""
    prefix = prefix.rstrip("/")
    by_repo = {}
    for ref in refs:
        repo, _, digest = ref.rpartition("@")
        if not repo or not DIGEST.match(digest):
            raise PlanError(f"chart reference {ref!r} is not <repo>@sha256:<digest>")
        if repo in by_repo:
            raise PlanError(f"chart {repo} given twice")
        by_repo[repo] = ref
    expected = [f"{prefix}/charts/{name}" for name in CHARTS]
    missing = [r for r in expected if r not in by_repo]
    extra = sorted(r for r in by_repo if r not in expected)
    if missing:
        raise PlanError("release chart not given, so not signed: " + ", ".join(missing))
    if extra:
        raise PlanError("not a release chart (sign_plan.py CHARTS): " + ", ".join(extra))
    return [by_repo[r] for r in expected]


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("refs")
    r.add_argument("--scanned", required=True)
    r.add_argument("--prefix", required=True)
    r.add_argument("--images", required=True)
    c = sub.add_parser("compare")
    c.add_argument("--scanned", required=True)
    c.add_argument("--sbom", required=True)
    c.add_argument("--platforms", required=True)
    h = sub.add_parser("chart-ref")
    h.add_argument("--repo", required=True)
    ch = sub.add_parser("charts")
    ch.add_argument("--prefix", required=True)
    ch.add_argument("refs", nargs="*")
    pol = sub.add_parser("policy")
    pol.add_argument("--field", required=True, choices=["identity-regexp", "oidc-issuer", "legacy-sums-sha256"])
    pol.add_argument("--release", help="verify one release tag (vX.Y.Z[-pre]) only")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "refs":
            scanned = parse_images(read(args.scanned), args.scanned)
            print("\n".join(index_refs(scanned, args.prefix, args.images.split())))
        elif args.cmd == "compare":
            compare(parse_images(read(args.scanned), args.scanned),
                    parse_images(read(args.sbom), args.sbom),
                    [p for p in args.platforms.split(",") if p])
        elif args.cmd == "chart-ref":
            print(chart_ref(sys.stdin.read(), args.repo))
        elif args.cmd == "charts":
            print("\n".join(chart_refs(args.refs, args.prefix)))
        else:
            if args.field == "identity-regexp":
                print(identity_regexp(args.release))
            elif args.field == "legacy-sums-sha256":
                if args.release is None:
                    raise PlanError("legacy-sums-sha256 needs --release")
                print(legacy_sums_sha256(args.release))
            else:
                print(OIDC_ISSUER)
    except (PlanError, OSError) as err:
        print(f"sign plan: FAIL: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
