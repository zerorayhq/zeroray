#!/usr/bin/env bash
# Sets version and appVersion of the operator chart (deploy/helm/zeroray-operator)
# and the version of the zeroray chart's dependency on it to <version>, so
# that the operator subchart packaged into the zeroray chart defaults to the
# release's operator image (ADR-0085 decision 10). The release workflow runs
# it before "helm package"; the zeroray chart's own version comes from the
# --version and --app-version flags of helm package.
#
#   deploy/helm/set-operator-chart-version.sh 1.2.3
#   deploy/helm/set-operator-chart-version.sh 1.2.3 <copy of the zeroray chart>
#
# Without a directory it edits the charts next to this script (the checkout;
# the zeroray chart's charts/zeroray-operator links to the operator chart).
# With one it edits only that copy of the zeroray chart and the operator
# subchart inside it (<dir>/charts/zeroray-operator), as build-bundle.sh
# does for the chart of an installation bundle.
#
# Helm matches a dependency by name and version: with a version that differs
# from the subchart's, the alias "operator" and the condition operator.enabled
# would no longer apply, so both are always set together.
set -euo pipefail
[[ ($# -eq 1 || $# -eq 2) && "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] \
  || { echo "usage: $0 <SemVer version without v> [<zeroray chart directory>]" >&2; exit 2; }
if [[ $# -eq 2 ]]; then
  [[ -f "$2/Chart.yaml" && -f "$2/charts/zeroray-operator/Chart.yaml" ]] \
    || { echo "$2 is not a zeroray chart with the subchart charts/zeroray-operator" >&2; exit 2; }
  OPERATOR_CHART=$2/charts/zeroray-operator/Chart.yaml
  PARENT_CHART=$2/Chart.yaml
else
  DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
  OPERATOR_CHART=$DIR/zeroray-operator/Chart.yaml
  PARENT_CHART=$DIR/zeroray/Chart.yaml
fi
python3 - "$1" "$OPERATOR_CHART" "$PARENT_CHART" <<'PY'
import re, sys
version, op, parent = sys.argv[1:4]
s = open(op, encoding="utf-8").read()
s, n1 = re.subn(r"(?m)^version: .*$", f"version: {version}", s)
s, n2 = re.subn(r"(?m)^appVersion: .*$", f'appVersion: "{version}"', s)
if (n1, n2) != (1, 1):
    sys.exit(f"{op}: expected one version and one appVersion line")
open(op, "w", encoding="utf-8").write(s)
p = open(parent, encoding="utf-8").read()
p, n = re.subn(r"(?m)^(  - name: zeroray-operator\n    version: ).*$", lambda m: m.group(1) + version, p)
if n != 1:
    sys.exit(f"{parent}: expected the dependency zeroray-operator with its version on the next line")
open(parent, "w", encoding="utf-8").write(p)
PY
