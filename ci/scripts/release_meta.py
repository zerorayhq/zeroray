#!/usr/bin/env python3
"""Release metadata for a tag pipeline (ci/README.md "Releases").

Reads the tag (argument or CI_COMMIT_TAG) and prints dotenv lines:

  RELEASE_VERSION=0.2.0-rc.1   the tag without the leading "v" (chart
                               version, appVersion and image tag)
  RELEASE_PRERELEASE=true      only for a SemVer pre-release suffix
                               (v0.1.0 is the first stable release)
  RELEASE_NOTES=docs/releases/v0.2.0-rc.1.md

Exits 1 when the tag is not "v" followed by a SemVer 2.0.0 version without
build metadata (Helm and OCI tags do not allow "+").
"""

import os
import re
import sys

SEMVER = re.compile(
    r"^v(?P<major>0|[1-9]\d*)\.(?P<minor>0|[1-9]\d*)\.(?P<patch>0|[1-9]\d*)"
    r"(?:-(?P<pre>(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*))?$"
)


def meta(tag):
    m = SEMVER.match(tag)
    if not m:
        raise ValueError(f"tag {tag!r} is not v<major>.<minor>.<patch>[-<pre-release>] (SemVer 2.0.0, no build metadata)")
    pre = m.group("pre") is not None
    return {
        "RELEASE_VERSION": tag[1:],
        "RELEASE_PRERELEASE": "true" if pre else "false",
        "RELEASE_NOTES": f"docs/releases/{tag}.md",
    }


def main(argv):
    tag = argv[1] if len(argv) > 1 else os.environ.get("CI_COMMIT_TAG", "")
    try:
        out = meta(tag)
    except ValueError as e:
        print(f"release: {e}", file=sys.stderr)
        return 1
    for k, v in out.items():
        print(f"{k}={v}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
