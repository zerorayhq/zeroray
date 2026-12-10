#!/usr/bin/env bash
# Image vulnerability scan step of the release and nightly workflows
# (ADR-0078): every image the release publishes, for linux/amd64 and
# linux/arm64, scanned with WS12's deploy/supply-chain/vuln-scan.sh.
#
#   ci/scripts/image-scan.sh <out-dir> <image-prefix> <image-tag>
#
# The images are those "make print-images" names: the three components and,
# when deploy/acme-ca is on the commit, the chart's ACME CA (ADR-0056). Writes the per-image reports,
# report.md and summary.txt to <out-dir> and exits non-zero when the policy
# refuses the images (a critical or high vulnerability with a fix and no
# valid exception, ADR-0078) or the scan cannot run. Registry credentials come from the
# Docker configuration (docker login); SCAN_INSECURE_REGISTRY=1 for a plain
# HTTP registry such as the nightly job's local one.
set -euo pipefail

[[ $# -eq 3 ]] || { echo "usage: $0 <out-dir> <image-prefix> <image-tag>" >&2; exit 2; }
out=$1
prefix=$2
tag=$3
[[ -n "$prefix" && -n "$tag" ]] || { echo "image scan: FAIL: empty image prefix or tag" >&2; exit 2; }
# The image list comes from the Makefile, the same list images-multiarch
# builds, so a new release image cannot be left out of the scan.
read -r -a images <<<"$(make --no-print-directory -s print-images)"
[[ ${#images[@]} -gt 0 ]] || { echo "image scan: FAIL: make print-images printed no image" >&2; exit 1; }

refs=()
for image in "${images[@]}"; do
  refs+=("$prefix/$image:$tag")
done
mkdir -p "$out"
bash deploy/supply-chain/vuln-scan.sh "$out" "${refs[@]}"
