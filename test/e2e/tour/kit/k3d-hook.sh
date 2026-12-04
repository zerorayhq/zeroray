#!/usr/bin/env bash
# Kit hook of the k3d tour profile (kit_cmd in profiles/k3d.yaml,
# framework/kit.ts kitHook; ADR-0061, issue #158, NFR-QA-02): changes to the
# installation that no API offers, for the features that need them. The tour
# runs it from test/e2e/tour with the e2e settings of the install in its
# environment (E2E_ENV_FILE of deploy/ci/k3d-install.sh). Like the fault
# injection hooks of the Go suite it acts only on the cluster named in
# ZERORAY_E2E_KUBE_CONTEXT, and only on a k3d cluster (e2e-hook-lib.sh).
#
#   k3d-hook.sh recording-storage stop|start
#     Scales the bundled recording store (StatefulSet zeroray-minio) to zero
#     and returns once its pod is gone, or back to one replica and returns
#     once it is ready (recordings.required-mode).
#   k3d-hook.sh ray-start <name>
#     Starts a ray with the enrollment token in UXT_KIT_ENROLLMENT_TOKEN (the
#     environment, never the command line) in the Compose project
#     zeroray-ray-<name>, next to its own sample web target target-web:8080
#     (deploy/ci/e2e-ray.sh, no remote-access targets). <name> must be
#     run-scoped (uxt-...).
#   k3d-hook.sh ray-kill <name>
#     Kills that ray's container at once, as a crash would; its target stays.
#   k3d-hook.sh ray-stop <name>
#     Removes that ray, its target and its state volume.
#   k3d-hook.sh dataplane-add
#     Adds one data plane replica and prints the new pod's name (its replica
#     name) once it is ready.
#   k3d-hook.sh dataplane-remove <pod>
#     Removes that replica: the Deployment shrinks by one and deletes exactly
#     that pod (pod-deletion-cost), with no replacement.
#   k3d-hook.sh restart dataplane|controlplane
#     Rolling restart of the component; returns once the new pods are ready.
#   k3d-hook.sh kit-drive-files
#     Names of the files on the RDP session drives of the kit ray (its state
#     volume, /var/lib/zeroray/ray/drive/<grant>/), one per line; nothing
#     when no session had a drive yet.
#   k3d-hook.sh run-end <run id>
#     End of a tour run: removes the rays of that run that a feature left
#     behind and starts the recording store if it is stopped.
#
# It prints nothing secret; the tour keeps its output for the evidence.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$here/../../../.." && pwd)
# shellcheck source=../../../../deploy/ci/e2e-hook-lib.sh
. "$root/deploy/ci/e2e-hook-lib.sh"

CP_NS=${ZERORAY_E2E_CP_NAMESPACE:-zeroray-controlplane}
DP_NS=${ZERORAY_E2E_DP_NAMESPACE:-zeroray-dataplane}
DP_SEL=app.kubernetes.io/component=dataplane

recording_storage() {
  case "${1:-}" in
    stop)
      kube -n "$CP_NS" scale statefulset/zeroray-minio --replicas=0 >/dev/null
      kube -n "$CP_NS" wait --for=delete pod -l app.kubernetes.io/component=minio --timeout=180s >/dev/null
      echo "recording storage stopped"
      ;;
    start)
      kube -n "$CP_NS" scale statefulset/zeroray-minio --replicas=1 >/dev/null
      kube -n "$CP_NS" rollout status statefulset/zeroray-minio --timeout=300s >/dev/null
      echo "recording storage started"
      ;;
    *) hook_die "usage: recording-storage stop|start" ;;
  esac
}

run_scoped() {
  [[ "${1:-}" =~ ^uxt-[a-z0-9-]{1,80}$ ]] || hook_die "ray name must be run-scoped (uxt-<run id>-...), got ${1:-(none)}"
}

ray() {
  local verb=$1 name=$2
  run_scoped "$name"
  case "$verb" in
    start)
      [[ -n "${UXT_KIT_ENROLLMENT_TOKEN:-}" ]] || hook_die "ray-start needs UXT_KIT_ENROLLMENT_TOKEN"
      ZERORAY_E2E_ENROLLMENT_TOKEN=$UXT_KIT_ENROLLMENT_TOKEN ZERORAY_E2E_RAY_NAME=$name REMOTE_TARGETS=0 \
        ZERORAY_E2E_RAY_COMPOSE_FILES='' "$root/deploy/ci/e2e-ray.sh" start >/dev/null 2>&1 \
        || hook_die "could not start ray $name"
      echo "ray $name started"
      ;;
    kill)
      docker kill "zeroray-ray-$name-ray-1" >/dev/null || hook_die "could not kill ray $name"
      echo "ray $name killed"
      ;;
    stop)
      ZERORAY_E2E_ENROLLMENT_TOKEN='' ZERORAY_E2E_RAY_NAME=$name REMOTE_TARGETS=0 ZERORAY_E2E_RAY_COMPOSE_FILES='' \
        "$root/deploy/ci/e2e-ray.sh" stop >/dev/null 2>&1 || hook_die "could not remove ray $name"
      echo "ray $name removed"
      ;;
  esac
}

dataplane_add() {
  local before n pod
  before=$(kube -n "$DP_NS" get pods -l "$DP_SEL" -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}')
  n=$(kube -n "$DP_NS" get deployment/zeroray-dataplane -o jsonpath='{.spec.replicas}')
  kube -n "$DP_NS" scale deployment/zeroray-dataplane --replicas=$((n + 1)) >/dev/null
  kube -n "$DP_NS" rollout status deployment/zeroray-dataplane --timeout=300s >/dev/null
  pod=$(kube -n "$DP_NS" get pods -l "$DP_SEL" -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' | grep -vxF -f <(printf '%s\n' "$before") | head -n1) \
    || hook_die "no new data plane pod after scaling to $((n + 1))"
  echo "$pod"
}

dataplane_remove() {
  local pod=${1:-} n
  [[ "$pod" =~ ^zeroray-dataplane-[a-z0-9-]+$ ]] || hook_die "usage: dataplane-remove <data plane pod>"
  n=$(kube -n "$DP_NS" get deployment/zeroray-dataplane -o jsonpath='{.spec.replicas}')
  # The ReplicaSet removes the pod with the lowest deletion cost first.
  kube -n "$DP_NS" annotate pod "$pod" controller.kubernetes.io/pod-deletion-cost=-1000 --overwrite >/dev/null \
    || hook_die "no data plane pod $pod"
  kube -n "$DP_NS" scale deployment/zeroray-dataplane --replicas=$((n - 1)) >/dev/null
  kube -n "$DP_NS" wait --for=delete "pod/$pod" --timeout=180s >/dev/null
  echo "data plane replica $pod removed"
}

restart() {
  case "${1:-}" in
    dataplane) kube -n "$DP_NS" rollout restart deployment/zeroray-dataplane >/dev/null
      kube -n "$DP_NS" rollout status deployment/zeroray-dataplane --timeout=300s >/dev/null ;;
    controlplane) kube -n "$CP_NS" rollout restart deployment/zeroray-controlplane >/dev/null
      kube -n "$CP_NS" rollout status deployment/zeroray-controlplane --timeout=300s >/dev/null ;;
    *) hook_die "usage: restart dataplane|controlplane" ;;
  esac
  echo "$1 restarted"
}

kit_drive_files() {
  # docker cp needs no tools in the (distroless) ray image.
  docker cp zeroray-ray-tour-kit-ray-1:/var/lib/zeroray/ray/drive - 2>/dev/null | tar -tf - 2>/dev/null \
    | sed -n 's#^.*/\([^/][^/]*\)$#\1#p' || true
}

run_end() {
  local run=${1:-} p
  [[ "$run" =~ ^[0-9]{12}-[0-9a-f]{4}$ ]] || hook_die "usage: run-end <run id>"
  for p in $(docker ps -a --format '{{.Label "com.docker.compose.project"}}' | sort -u | grep -E "^zeroray-ray-uxt-$run-" || true); do
    ray stop "${p#zeroray-ray-}"
  done
  if [[ "$(kube -n "$CP_NS" get statefulset/zeroray-minio -o jsonpath='{.spec.replicas}')" == "0" ]]; then
    recording_storage start
  fi
}

case "${1:-}" in
  recording-storage) shift; recording_storage "$@" ;;
  ray-start|ray-kill|ray-stop) verb=${1#ray-}; shift; ray "$verb" "${1:-}" ;;
  dataplane-add) dataplane_add ;;
  dataplane-remove) shift; dataplane_remove "$@" ;;
  restart) shift; restart "$@" ;;
  kit-drive-files) kit_drive_files ;;
  run-end) shift; run_end "$@" ;;
  *) hook_die "unknown command ${1:-(none)}; known: recording-storage, ray-start, ray-kill, ray-stop, dataplane-add, dataplane-remove, restart, kit-drive-files, run-end" ;;
esac
