#!/usr/bin/env python3
"""Fail when a GitHub Actions `uses:` reference is not pinned (issue #276, ci/README.md).

Every third-party action and reusable workflow must be referenced by a full
40-character commit SHA followed by a comment naming its version tag:

    uses: actions/checkout@<40 hex characters> # v7.0.1

Dependabot (github-actions ecosystem, .github/dependabot.yml) updates the SHA
and the comment together. Local references (`./...`) are allowed as they are;
`docker://` images must be pinned by digest (`@sha256:<64 hex>`).

Usage: check_action_pins.py [PATH ...]
Without paths it scans .github/workflows/*.yml|yaml and
.github/actions/**/action.yml|yaml below the repository root.
The script uses the standard library only, so it runs on a bare runner.
"""

import pathlib
import re
import sys

USES = re.compile(r"""^\s*(?:-\s+)?uses:\s*(?P<q>["']?)(?P<ref>[^\s"'#]+)(?P=q)\s*(?:#\s*(?P<comment>.*?))?\s*$""")
SHA_REF = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[^@\s]+)?@[0-9a-f]{40}$")
DOCKER_DIGEST = re.compile(r"^docker://[^@\s]+@sha256:[0-9a-f]{64}$")
VERSION_COMMENT = re.compile(r"^v?\d+(?:\.\d+)*\S*$")


def check_line(line):
    """Return an error message for an unpinned `uses:` line, or None."""
    m = USES.match(line)
    if not m:
        return None
    ref, comment = m.group("ref"), (m.group("comment") or "").strip()
    if ref.startswith("./"):
        return None
    if ref.startswith("docker://"):
        if DOCKER_DIGEST.match(ref):
            return None
        return f"docker image not pinned by digest (docker://image@sha256:<digest>): {ref}"
    if not SHA_REF.match(ref):
        return f"not pinned to a full 40-character commit SHA: {ref}"
    if not VERSION_COMMENT.match(comment.split()[0] if comment else ""):
        return f"pinned SHA lacks a trailing version comment (# vX.Y.Z): {ref}"
    return None


def check_file(path):
    errors = []
    text = pathlib.Path(path).read_text(encoding="utf-8")
    for n, line in enumerate(text.splitlines(), start=1):
        msg = check_line(line)
        if msg:
            errors.append(f"{path}:{n}: {msg}")
    return errors


def default_paths(root):
    root = pathlib.Path(root)
    paths = []
    for pattern in ("*.yml", "*.yaml"):
        paths += (root / ".github" / "workflows").glob(pattern)
    for name in ("action.yml", "action.yaml"):
        paths += (root / ".github" / "actions").rglob(name)
    return sorted(paths)


def main(argv):
    paths = argv or default_paths(pathlib.Path(__file__).resolve().parents[2])
    errors = []
    for p in paths:
        errors += check_file(p)
    for e in errors:
        print(e, file=sys.stderr)
    if errors:
        print(f"{len(errors)} unpinned action reference(s); pin to a commit SHA with '# <version>' "
              "(ci/README.md \"Pinned actions\")", file=sys.stderr)
        return 1
    print(f"all action references pinned ({len(paths)} files)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
