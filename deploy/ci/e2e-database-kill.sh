#!/usr/bin/env bash
# NFR-HA-03 drill hook (ZERORAY_E2E_DATABASE_KILL_CMD, written by
# k3d-install.sh with K3D_DATABASE=cloudnativepg): force-deletes the current
# CloudNativePG primary and returns at once; the caller measures the logins
# that follow. Prints the name of the deleted pod.
set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=e2e-hook-lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/e2e-hook-lib.sh"
kill_one zeroray-controlplane cnpg.io/cluster=zeroray-pg,cnpg.io/instanceRole=primary
