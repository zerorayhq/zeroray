#!/usr/bin/env python3
"""Platforms of a pushed image index, for vuln-scan.sh (ADR-0078).

    crane manifest <ref> | index_platforms.py <ref> <required platforms, comma separated>

Reads the manifest of an image reference on stdin and prints one platform
per line (os/arch, or os/arch/variant) for every image in the index, so the
scan covers every platform the release publishes, not only the expected ones.
Attestation entries (platform unknown/unknown, which buildx adds) are not
images and are skipped. linux/arm64/v8 is printed as linux/arm64, the same
platform.

Exits 1 when the reference is not an index (a single-platform manifest) or
when a required platform is missing. Python standard library only.
"""

import json
import sys

INDEX_TYPES = {
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}


def platforms(manifest):
    """Returns the platforms of an index manifest (dict); raises ValueError."""
    media = manifest.get("mediaType", "")
    entries = manifest.get("manifests")
    if media not in INDEX_TYPES and not (not media and isinstance(entries, list)):
        raise ValueError(f"not an image index (media type {media or 'none'}): every release image is multi-platform")
    if not isinstance(entries, list):
        raise ValueError("image index without manifests")
    out = []
    for m in entries:
        p = m.get("platform") or {}
        os_, arch, variant = p.get("os", "unknown"), p.get("architecture", "unknown"), p.get("variant", "")
        if os_ == "unknown" or arch == "unknown":
            continue
        if arch == "arm64" and variant == "v8":
            variant = ""
        name = "/".join(x for x in (os_, arch, variant) if x)
        if name not in out:
            out.append(name)
    if not out:
        raise ValueError("image index without platform images")
    return out


def main(argv):
    if len(argv) != 3:
        print(__doc__.split("\n\n")[1].strip(), file=sys.stderr)
        return 2
    ref, required = argv[1], [p for p in argv[2].split(",") if p]
    try:
        found = platforms(json.load(sys.stdin))
    except (ValueError, AttributeError) as e:
        print(f"{ref}: {e}", file=sys.stderr)
        return 1
    missing = [p for p in required if p not in found]
    if missing:
        print(f"{ref}: missing platform(s) {', '.join(missing)}; the index has {', '.join(found)}", file=sys.stderr)
        return 1
    print("\n".join(found))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
