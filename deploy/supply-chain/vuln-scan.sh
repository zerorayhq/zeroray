#!/usr/bin/env bash
# Vulnerability scan of the release images (specification section 8.4,
# WS12 acceptance criterion "the vulnerability scan has no critical finding",
# ADR-0078).
#
#   deploy/supply-chain/vuln-scan.sh <out-dir> <image-ref>...
#
# For every image reference (registry:tag or registry@digest), which must be
# a multi-platform index containing every platform of PLATFORMS (default
# linux/amd64,linux/arm64), the script scans every platform image of the index
# (index_platforms.py; buildx attestation entries are skipped) in the registry
# with the pinned Trivy (tools.sh) and writes to <out-dir>:
#
#   <name>_<os>-<arch>.trivy.json   Trivy's JSON report
#   <name>_<os>-<arch>.sarif        the same findings as SARIF
#   <name>_<os>-<arch>.txt          the same findings as Trivy's table
#   images.txt                      "<ref>@<index digest> <platform> <platform digest> <json file>"
#   report.md, summary.txt          the policy result of vuln_gate.py
#
# and then applies the policy (vuln_gate.py with vuln-exceptions.json): it
# exits 1 when an image has a CRITICAL or HIGH vulnerability with a fix
# available or an operating system past its end of life that no valid
# exception covers, and 0 otherwise; unfixed findings and lower severities
# are reported, not enforced (ADR-0078, amendment of 2026-12-10). A reference that is not an index, a missing platform, a scan
# error, an empty report or a malformed exceptions file fails as well.
#
# Registry credentials come from the Docker configuration (docker login).
#
#   SCAN_INSECURE_REGISTRY=1   the registry is plain HTTP or has an untrusted
#                              certificate (the nightly local registry)
#   TRIVY_CACHE_DIR            vulnerability database cache
#                              (default <repo>/bin/trivy-cache)
#   VULN_EXCEPTIONS            exceptions file (default vuln-exceptions.json
#                              next to this script)
set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=tools.sh
source "$(dirname "${BASH_SOURCE[0]}")/tools.sh"

[[ $# -ge 2 ]] || { echo "usage: $0 <out-dir> <image-ref>..." >&2; exit 2; }
out=$1; shift
mkdir -p "$out"
ensure_tools trivy crane

export TRIVY_CACHE_DIR=${TRIVY_CACHE_DIR:-$REPO_ROOT/bin/trivy-cache}
exceptions=${VULN_EXCEPTIONS:-$SUPPLY_CHAIN_DIR/vuln-exceptions.json}
# No trivy.yaml or .trivyignore from the working directory: the policy and
# its exceptions are vuln_gate.py and vuln-exceptions.json only.
common_flags=(--quiet --config=)
trivy_flags=("${common_flags[@]}" --skip-version-check --disable-telemetry --ignorefile=)
crane_flags=()
if [[ "${SCAN_INSECURE_REGISTRY:-}" == 1 ]]; then
  trivy_flags+=(--insecure)
  crane_flags+=(--insecure)
fi

# One database download for all scans; the scans then skip the update, so
# every image is judged against the same database.
sc_log "downloading the Trivy vulnerability database"
trivy image "${trivy_flags[@]}" --download-db-only || sc_die "cannot download the Trivy vulnerability database"
db_updated=$(trivy version --format json --cache-dir "$TRIVY_CACHE_DIR" 2>/dev/null \
  | python3 -c 'import json, sys; print(((json.load(sys.stdin).get("VulnerabilityDB") or {}).get("UpdatedAt") or "unknown")[:19])' \
  || echo unknown)

: > "$out/images.txt"
for ref in "$@"; do
  repo=$(image_repo "$ref")
  index=$(crane "${crane_flags[@]}" digest "$ref") || sc_die "cannot resolve $ref"
  name=$(image_name "$ref")
  # Every platform image of the pushed index is scanned, not only the
  # expected ones; the reference must be an index, and every platform of
  # PLATFORMS must be in it (WS12 acceptance criteria: amd64 and arm64).
  manifest=$(crane "${crane_flags[@]}" manifest "$repo@$index") || sc_die "cannot read the manifest of $ref"
  plats_text=$(python3 "$SUPPLY_CHAIN_DIR/index_platforms.py" "$ref" "$PLATFORMS" <<<"$manifest") \
    || sc_die "$ref: the image index does not have the platforms the release publishes; see above"
  mapfile -t plats <<<"$plats_text"
  for p in "${plats[@]}"; do
    pd=$(crane "${crane_flags[@]}" digest --platform "$p" "$repo@$index") || sc_die "$ref has no $p image"
    base="${name}_${p//\//-}"
    sc_log "scanning $repo@$pd ($p)"
    trivy image "${trivy_flags[@]}" --skip-db-update --image-src remote --scanners vuln \
      --platform "$p" --list-all-pkgs=false --format json --output "$out/$base.trivy.json" "$repo@$pd" \
      || sc_die "Trivy could not scan $repo@$pd ($p); see its output above"
    trivy convert "${common_flags[@]}" --format sarif --output "$out/$base.sarif" "$out/$base.trivy.json" \
      || sc_die "cannot convert $base.trivy.json to SARIF"
    trivy convert "${common_flags[@]}" --format table --output "$out/$base.txt" "$out/$base.trivy.json" \
      || sc_die "cannot convert $base.trivy.json to a table"
    echo "$repo@$index $p $pd $base.trivy.json" >> "$out/images.txt"
  done
done
[[ -s "$out/images.txt" ]] || sc_die "no image scanned"

rc=0
python3 "$SUPPLY_CHAIN_DIR/vuln_gate.py" --images "$out/images.txt" --exceptions "$exceptions" \
  --scanner "Trivy $TRIVY_VERSION" --db-updated "$db_updated" --out "$out" || rc=$?
sc_log "$(cat "$out/summary.txt" 2>/dev/null || echo "no summary written")"
exit "$rc"
