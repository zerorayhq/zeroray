#!/usr/bin/env bash
# Supply-chain step of the release workflow (ADR-0048 decision 8, ADR-0079):
# SBOMs, the third-party notice, keyless signatures and their verification
# for the images and the Helm charts the release has just pushed.
#
#   ci/scripts/supply-chain.sh <out-dir> <scanned-images.txt> <chart-ref>...
#
# <scanned-images.txt> is the images.txt that the vulnerability scan wrote
# (ci/scripts/image-scan.sh, ADR-0078). The step signs exactly the image index
# digests recorded there, one per image that "make print-images" names, never
# a tag resolved again: an image missing from the scan, an extra one, or SBOM
# digests that differ from the scanned ones fail the step before anything is
# signed (deploy/supply-chain/sign_plan.py). Each <chart-ref> is a chart as
# pushed, <repo>@sha256:... (sign_plan.py chart-ref): the zeroray chart and
# the zeroray-operator chart (ADR-0085 decision 10). A release chart missing
# from the arguments, or an argument that is not a release chart, fails the
# step before anything is signed (sign_plan.py charts).
#
# Writes to <out-dir> the SBOMs, images.txt and THIRD_PARTY_NOTICES.md (WS12's
# scripts in deploy/supply-chain), a Sigstore bundle <file>.sigstore.json for
# every SBOM and for images.txt (sign.sh signs them as blobs, so only their
# hashes go to the transparency log), and:
#
#   refs.txt      the image references signed, <repo>@<index digest>
#   charts.txt    the chart references signed, in the order of sign_plan.py CHARTS
#   signed.txt    every reference signed: the images, then the charts
#   identity.txt  the certificate identity the signatures were made with
#   status.txt    "signed" once every signature and SBOM bundle is verified
#
# Signing is keyless (ADR-0079): cosign uses the job's GitHub Actions OpenID
# Connect token, so the job needs "permissions: id-token: write"; the
# signatures are verified against this run's own workflow identity
# (GITHUB_SERVER_URL/GITHUB_WORKFLOW_REF). There is no unsigned outcome: any
# failure exits non-zero and fails the release.
set -euo pipefail

[[ $# -ge 3 ]] || { echo "usage: $0 <out-dir> <scanned-images.txt> <chart-ref>..." >&2; exit 2; }
out=$1
scanned=$2
shift 2
sc=deploy/supply-chain

fail() { echo "supply chain: FAIL: $*" >&2; exit 1; }

[[ -f "$sc/sbom.sh" ]] || fail "$sc/sbom.sh is not on this commit"
[[ -s "$scanned" ]] || fail "$scanned (the vulnerability scan's images.txt) is missing or empty"
for chart in "$@"; do
  [[ "$chart" =~ ^[^@[:space:]]+@sha256:[0-9a-f]{64}$ ]] || fail "chart reference '$chart' is not <repo>@sha256:<digest>"
done
: "${CI_REGISTRY:?}" "${CI_REGISTRY_IMAGE:?}" "${CI_REGISTRY_USER:?}" "${CI_REGISTRY_PASSWORD:?}"
[[ -n "${GITHUB_WORKFLOW_REF:-}" ]] || fail "GITHUB_WORKFLOW_REF is not set: keyless signing runs in GitHub Actions only"
identity="${GITHUB_SERVER_URL:-https://github.com}/$GITHUB_WORKFLOW_REF"
if [[ -z "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" || -z "${ACTIONS_ID_TOKEN_REQUEST_TOKEN:-}" ]]; then
  fail "no GitHub Actions OpenID Connect token: the release job needs 'permissions: id-token: write' (ADR-0079)"
fi

read -r -a images <<<"$(make --no-print-directory -s print-images)"
[[ ${#images[@]} -gt 0 ]] || fail "make print-images printed no image"

mkdir -p "$out"
rm -f "$out/status.txt"
python3 "$sc/sign_plan.py" refs --scanned "$scanned" --prefix "$CI_REGISTRY_IMAGE" \
  --images "${images[*]}" > "$out/refs.txt" || fail "the scanned images are not the release images; see above"
mapfile -t refs < "$out/refs.txt"
python3 "$sc/sign_plan.py" charts --prefix "$CI_REGISTRY_IMAGE" "$@" > "$out/charts.txt" \
  || fail "the chart references are not the release charts; see above"
mapfile -t charts < "$out/charts.txt"

# Registry credentials for crane, Syft and cosign, in a Docker configuration
# outside the artifacts, removed at exit. No Docker daemon is needed.
DOCKER_CONFIG=$(mktemp -d)
export DOCKER_CONFIG
trap 'rm -rf "$DOCKER_CONFIG"' EXIT
auth=$(printf '%s:%s' "$CI_REGISTRY_USER" "$CI_REGISTRY_PASSWORD" | base64 -w0)
printf '{"auths":{"%s":{"auth":"%s"}}}\n' "$CI_REGISTRY" "$auth" > "$DOCKER_CONFIG/config.json"
unset auth

bash "$sc/sbom.sh" "$out" "${refs[@]}"
python3 "$sc/sign_plan.py" compare --scanned "$scanned" --sbom "$out/images.txt" \
  --platforms "${PLATFORMS:-linux/amd64,linux/arm64}" || fail "nothing was signed; see above"
python3 "$sc/notices.py" "$out"

echo "$identity" > "$out/identity.txt"
bash "$sc/sign.sh" "$out" "${charts[@]}"
COSIGN_CERTIFICATE_IDENTITY=$identity bash "$sc/verify.sh" --sboms "$out" "${refs[@]}" -- "${charts[@]}"
printf '%s\n' "${refs[@]}" "${charts[@]}" > "$out/signed.txt"
echo signed > "$out/status.txt"
echo "supply chain: signed (keyless, $identity) and verified ${refs[*]} ${charts[*]}"
