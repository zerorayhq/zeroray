# Shared by the e2e fault injection hooks (e2e-*-kill.sh,
# e2e-controlplane-*.sh). They kill pods and scale the control plane, so
# they run only against the cluster named in ZERORAY_E2E_KUBE_CONTEXT
# (written by k3d-install.sh into E2E_ENV_FILE), never against the current
# context, and only against a k3d cluster unless
# ZERORAY_E2E_HOOKS_ALLOW_ANY_CONTEXT=1.
# shellcheck shell=bash
hook_die() { echo "$(basename "$0"): $*" >&2; exit 1; }

[[ -n "${ZERORAY_E2E_KUBE_CONTEXT:-}" ]] \
  || hook_die "ZERORAY_E2E_KUBE_CONTEXT is not set; refusing to disturb whatever cluster the current kubectl context points at"
if [[ "$ZERORAY_E2E_KUBE_CONTEXT" != k3d-* && "${ZERORAY_E2E_HOOKS_ALLOW_ANY_CONTEXT:-0}" != "1" ]]; then
  hook_die "context $ZERORAY_E2E_KUBE_CONTEXT is not a k3d cluster (k3d-*); set ZERORAY_E2E_HOOKS_ALLOW_ANY_CONTEXT=1 to run the drill against it on purpose"
fi

kube() {
  "${KUBECTL:-kubectl}" --context "$ZERORAY_E2E_KUBE_CONTEXT" "$@"
}

# kill_one <namespace> <label selector> [jsonpath filter]: force-deletes the
# first matching pod and prints its name.
kill_one() {
  local ns=$1 sel=$2 filter=${3:-} pod
  pod=$(kube -n "$ns" get pods -l "$sel" \
    -o jsonpath="{range .items[${filter:-*}]}{.metadata.name}{\"\\n\"}{end}" | head -n1) \
    || hook_die "cannot list pods ($sel) in $ns"
  [[ -n "$pod" ]] || hook_die "no pod matching $sel${filter:+ and $filter} in $ns"
  kube -n "$ns" delete pod "$pod" --grace-period=0 --force --wait=false >/dev/null \
    || hook_die "could not delete $ns/$pod"
  echo "$pod"
}
