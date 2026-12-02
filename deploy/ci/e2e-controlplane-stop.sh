#!/usr/bin/env bash
# NFR-HA-02 drill hook (ZERORAY_E2E_CONTROLPLANE_STOP_CMD): scales the
# control plane to zero and returns once its pod is gone, so the data plane
# loses the edge link. The Admin API port-forward of the installation is
# stopped too; e2e-controlplane-start.sh starts it again.
set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=e2e-hook-lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/e2e-hook-lib.sh"
ns=zeroray-controlplane
kube -n "$ns" scale deployment/zeroray-controlplane --replicas=0 >/dev/null
kube -n "$ns" wait --for=delete pod -l app.kubernetes.io/component=controlplane --timeout=180s >/dev/null
