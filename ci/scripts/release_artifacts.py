#!/usr/bin/env python3
"""The "Artifacts" section of the GitHub release notes (ci/README.md "Releases").

    release_artifacts.py --prefix <image prefix> --version <version> --images "<name> ..." \\
        --supply-chain <dir> --scan-summary <file>

Lists every released image (make print-images) with the index digest that was
scanned and signed, the Helm chart with its digest, the SBOMs, the scan
result, and how to verify the keyless signatures (ADR-0079). <dir> is the
output of ci/scripts/supply-chain.sh: status.txt, refs.txt, signed.txt and
identity.txt.

Exits 1 unless status.txt says "signed" and every released image and the
chart are among the signed references: a release is never announced as
signed when it is not, and never published unsigned.

Python standard library only.
"""

import argparse
import os
import sys

OIDC_ISSUER = "https://token.actions.githubusercontent.com"
DOCS = "https://github.com/zerorayhq/zeroray/blob/v{version}/docs/operations/install.md#verify-the-release-signatures"


class ArtifactsError(Exception):
    pass


def read_lines(path):
    with open(path, encoding="utf-8") as fh:
        return [line.strip() for line in fh if line.strip()]


def section(prefix, version, images, status, signed, identity, scan_summary):
    """Returns the markdown of the Artifacts section."""
    if status != "signed":
        raise ArtifactsError(f"supply-chain status is {status!r}, not 'signed': the release is not published")
    if not identity.startswith("https://"):
        raise ArtifactsError(f"signing identity {identity!r} is not a workflow URL")
    prefix = prefix.rstrip("/")
    by_repo = {}
    for ref in signed:
        repo, _, digest = ref.rpartition("@")
        if not repo or not digest.startswith("sha256:"):
            raise ArtifactsError(f"signed reference {ref!r} is not <repo>@sha256:<digest>")
        by_repo[repo] = digest
    chart_repo = f"{prefix}/charts/zeroray"
    missing = [f"{prefix}/{n}" for n in images if f"{prefix}/{n}" not in by_repo]
    if chart_repo not in by_repo:
        missing.append(chart_repo)
    if missing:
        raise ArtifactsError("not signed: " + ", ".join(missing))

    first = f"{prefix}/{images[0]}@{by_repo[f'{prefix}/{images[0]}']}"
    lines = ["## Artifacts", ""]
    for name in images:
        repo = f"{prefix}/{name}"
        lines.append(f"- `{repo}:{version}` (linux/amd64, linux/arm64), index digest `{by_repo[repo]}`")
    lines.append(f"- Helm chart `oci://{chart_repo}` version {version}, digest `{by_repo[chart_repo]}`")
    lines.append("- SBOMs (SPDX) and third-party notices: `supply-chain.tar.gz` "
                 "(signed: every image, each platform image's SBOM attestation and the chart)")
    lines.append("- Vulnerability scan of every image and platform (ADR-0078): `image-scan-report.md`, with the "
                 f"JSON, SARIF and table reports in `image-scan.tar.gz` ({scan_summary})")
    lines += [
        "",
        "### Signatures",
        "",
        "Every image index and platform image above, each platform image's SPDX SBOM attestation and the Helm "
        "chart are signed keylessly with Sigstore cosign by this release's GitHub Actions workflow (ADR-0079); "
        "the signatures are recorded in the public Rekor transparency log. Verify an image by the digest you "
        f"install ([how to verify]({DOCS.format(version=version)})):",
        "",
        "```sh",
        f"cosign verify {first} \\",
        f"  --certificate-identity '{identity}' \\",
        f"  --certificate-oidc-issuer {OIDC_ISSUER}",
        "```",
        "",
        "The same flags verify the chart (`cosign verify "
        f"{chart_repo}@{by_repo[chart_repo]} ...`) and, with `cosign verify-attestation --type spdxjson`, the SBOM "
        "of a platform image.",
    ]
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--prefix", required=True)
    ap.add_argument("--version", required=True)
    ap.add_argument("--images", required=True)
    ap.add_argument("--supply-chain", required=True)
    ap.add_argument("--scan-summary", required=True)
    args = ap.parse_args(argv)
    d = args.supply_chain
    try:
        images = args.images.split()
        if not images:
            raise ArtifactsError("no release image named (make print-images printed nothing)")
        status_lines = read_lines(os.path.join(d, "status.txt")) if os.path.exists(os.path.join(d, "status.txt")) else []
        status = status_lines[0] if status_lines else "missing"
        signed = read_lines(os.path.join(d, "signed.txt")) if status == "signed" else []
        identity = read_lines(os.path.join(d, "identity.txt"))[0] if status == "signed" else ""
        summary = " ".join(read_lines(args.scan_summary)) or "no summary"
        sys.stdout.write(section(args.prefix, args.version, images, status, signed, identity, summary))
    except (ArtifactsError, OSError, IndexError) as err:
        print(f"release artifacts: FAIL: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
