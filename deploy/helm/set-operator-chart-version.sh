#!/usr/bin/env bash
# Sets version and appVersion of the operator chart (deploy/helm/zeroray-operator)
# and the version of the zeroray chart's dependency on it to <version>, so
# that the operator subchart packaged into the zeroray chart defaults to the
# release's operator image (ADR-0085 decision 10). The release workflow runs
# it before "helm package"; the zeroray chart's own version comes from the
# --version and --app-version flags of helm package.
#
#   deploy/helm/set-operator-chart-version.sh 1.2.3
#
# Helm matches a dependency by name and version: with a version that differs
# from the subchart's, the alias "operator" and the condition operator.enabled
# would no longer apply, so both are always set together.
set -euo pipefail
[[ $# -eq 1 && "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] \
  || { echo "usage: $0 <SemVer version without v>" >&2; exit 2; }
DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
python3 - "$1" "$DIR/zeroray-operator/Chart.yaml" "$DIR/zeroray/Chart.yaml" <<'PY'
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
