#!/usr/bin/env bash
# Supply-chain step of the main and release pipelines (ADR-0048 decision 8):
# SBOMs, the third-party notice, signatures and their verification for the
# images just pushed to this project's registry: the three components and,
# when deploy/acme-ca is on the commit, the chart's ACME CA (ADR-0056).
#
#   ci/scripts/supply-chain.sh <out-dir> <image-tag>
#
# Writes the SBOMs, images.txt and THIRD_PARTY_NOTICES.md (WS12's scripts in
# deploy/supply-chain) to <out-dir>, and <out-dir>/status.txt with one word:
#
#   skipped   deploy/supply-chain is not on this commit; nothing was done
#   unsigned  SBOMs and notice written; COSIGN_PRIVATE_KEY or COSIGN_PASSWORD
#             is not set and deploy/supply-chain/cosign.pub is not committed
#             (until a maintainer creates the key pair)
#   signed    images signed, SBOMs attested, and both verified with
#             deploy/supply-chain/cosign.pub
#
# The skipped and unsigned cases exit 0 with the reason in the log and in
# <out-dir>/status.txt. Once cosign.pub is committed, signing is expected:
# a missing key or password fails (both are protected variables, so an
# unprotected ref fails too). A signing key without a committed public key
# also fails, because nobody could verify what it signs.
set -euo pipefail

[[ $# -eq 2 ]] || { echo "usage: $0 <out-dir> <image-tag>" >&2; exit 2; }
out=$1
tag=$2
sc=deploy/supply-chain
images=(controlplane dataplane ray)
if [[ -f deploy/acme-ca/Dockerfile ]]; then images+=(acme-ca); fi

finish() {
  echo "$1" > "$out/status.txt"
  shift
  echo "supply chain: $*"
  exit 0
}

mkdir -p "$out"
if [[ ! -f "$sc/sbom.sh" ]]; then
  finish skipped "skipped: $sc/sbom.sh is not on this commit, so no SBOM, notice or signature was made"
fi
[[ -n "$tag" ]] || { echo "supply chain: FAIL: empty image tag" >&2; exit 1; }
: "${CI_REGISTRY:?}" "${CI_REGISTRY_IMAGE:?}" "${CI_REGISTRY_USER:?}" "${CI_REGISTRY_PASSWORD:?}"

refs=()
for image in "${images[@]}"; do
  refs+=("$CI_REGISTRY_IMAGE/$image:$tag")
done
printf '%s\n' "${refs[@]}" > "$out/refs.txt"

# Registry credentials for crane, Syft and cosign, in a Docker configuration
# outside the artifacts, removed at exit. No Docker daemon is needed.
DOCKER_CONFIG=$(mktemp -d)
export DOCKER_CONFIG
trap 'rm -rf "$DOCKER_CONFIG"' EXIT
auth=$(printf '%s:%s' "$CI_REGISTRY_USER" "$CI_REGISTRY_PASSWORD" | base64 -w0)
printf '{"auths":{"%s":{"auth":"%s"}}}\n' "$CI_REGISTRY" "$auth" > "$DOCKER_CONFIG/config.json"
unset auth

bash "$sc/sbom.sh" "$out" "${refs[@]}"
python3 "$sc/notices.py" "$out"

if [[ -z "${COSIGN_PRIVATE_KEY:-}" || -z "${COSIGN_PASSWORD+x}" ]]; then
  if [[ -f "$sc/cosign.pub" ]]; then
    echo "supply chain: FAIL: $sc/cosign.pub is committed, so the images must be signed, but" \
      "COSIGN_PRIVATE_KEY or COSIGN_PASSWORD is not set (protected variables: is this ref protected?)" >&2
    exit 1
  fi
  finish unsigned "SBOMs and THIRD_PARTY_NOTICES.md written; images NOT signed because" \
    "COSIGN_PRIVATE_KEY or COSIGN_PASSWORD is not set (protected CI variables, ADR-0048 decision 3)"
fi
if [[ ! -f "$sc/cosign.pub" ]]; then
  echo "supply chain: FAIL: COSIGN_PRIVATE_KEY is set but $sc/cosign.pub is not committed;" \
    "commit the public key of the pair before signing (ADR-0048 decision 3)" >&2
  exit 1
fi
bash "$sc/sign.sh" "$out"
bash "$sc/verify.sh" "${refs[@]}"
finish signed "signed and verified ${refs[*]}"
