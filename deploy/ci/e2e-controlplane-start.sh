#!/usr/bin/env bash
# NFR-HA-02 drill hook (ZERORAY_E2E_CONTROLPLANE_START_CMD): scales the
# control plane back to one replica, waits until it is ready and starts the
# Admin API port-forward of the installation again (localhost:<port> of
# ZERORAY_E2E_ADMIN_URL, PID file in ZERORAY_E2E_HOOK_DIR), because
# the old one may have given up during a long outage.
set -euo pipefail
here=$(dirname "${BASH_SOURCE[0]}")
# shellcheck source-path=SCRIPTDIR source=e2e-hook-lib.sh
. "$here/e2e-hook-lib.sh"
ns=zeroray-controlplane
kube -n "$ns" scale deployment/zeroray-controlplane --replicas=1 >/dev/null
kube -n "$ns" rollout status deployment/zeroray-controlplane --timeout=300s >/dev/null
dir=${ZERORAY_E2E_HOOK_DIR:?ZERORAY_E2E_HOOK_DIR (directory of the e2e env file) is not set}
port=$(sed -n 's#^https://localhost:\([0-9]*\)/.*#\1#p' <<<"${ZERORAY_E2E_ADMIN_URL:-}")
port=${port:-18444}
# The port-forward loop of k3d-install.sh calls "$KUBECTL" with no
# arguments of ours, so the context (required by e2e-hook-lib.sh) goes
# through a small wrapper.
wrapper="$dir/kubectl-context.sh"
printf '#!/usr/bin/env bash\nexec %q --context %q "$@"\n' "$(command -v "${KUBECTL:-kubectl}")" "$ZERORAY_E2E_KUBE_CONTEXT" > "$wrapper"
chmod 700 "$wrapper"
export KUBECTL=$wrapper
# shellcheck source-path=SCRIPTDIR source=k3d-install.sh
. "$here/k3d-install.sh"
stop_persistent_port_forward "$dir/admin-port-forward.pid"
pf=$(persistent_port_forward "$CP_NS" zeroray-controlplane "$port:443" "$dir/admin-port-forward.log") \
  || die "no port-forward to the Admin API on $port"
echo "$pf" > "$dir/admin-port-forward.pid"
