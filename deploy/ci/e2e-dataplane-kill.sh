#!/usr/bin/env bash
# NFR-HA-01 drill hook (ZERORAY_E2E_DATAPLANE_KILL_CMD): force-deletes
# one ready data plane replica without a graceful shutdown and returns at
# once. Prints the name of the deleted pod.
set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=e2e-hook-lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/e2e-hook-lib.sh"
kill_one zeroray-dataplane app.kubernetes.io/component=dataplane "?(@.status.containerStatuses[0].ready==true)"
