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
#     run-scoped (uxt-...). With UXT_KIT_CA_FINGERPRINTS (the token's
#     ca_fingerprints, comma separated; public) the ray gets them as
#     ZERORAY_ENROLLMENT_CA_FINGERPRINTS and pins them at enrollment
#     (kit/compose.pin.yaml, ADR-0094).
#   k3d-hook.sh ray-target-host <name>
#     Prints the host name of that ray's sample web target, the name that
#     target (traefik/whoami) puts in its answers as "Hostname:", so that an
#     answer maps to the ray that carried it.
#   k3d-hook.sh ray-logs <name>
#     Prints the last 200 lines of that ray's log, for failure reports.
#   k3d-hook.sh ray-kill <name>
#     Kills that ray's container at once, as a crash would; its target stays.
#   k3d-hook.sh ray-stop <name>
#     Removes that ray, its target and its state volume.
#   k3d-hook.sh dataplane-add
#     Adds one data plane replica and prints the new pod's name (its replica
#     name) once it is ready. The pod gets the label zeroray.io/tour-added,
#     and the Deployment's replica count before the first addition is kept
#     in the state directory (dataplane-replicas), so that run-end can
#     restore it after a feature that timed out.
#   k3d-hook.sh dataplane-remove <pod>
#     Removes that replica: the Deployment shrinks by one and deletes exactly
#     that pod (pod-deletion-cost), with no replacement. The pod's name and
#     the time go to the state directory (removed-replicas): the registry
#     lists it as down until ReplicaRetention (15 minutes), and
#     connectivity.dashboard tolerates exactly those replicas for that long.
#   k3d-hook.sh restart dataplane|controlplane
#     Rolling restart of the component; returns once the new pods are ready.
#   k3d-hook.sh audit-verify-anchors
#     Runs controlplane audit verify-anchors on standard input (an exported
#     SIEM copy of the signed audit checkpoints) in the control plane
#     container, as docs/operations/siem.md tells the operator
#     (siem.checkpoint-anchoring, FR-AUD-03). Prints "status <exit status>"
#     and then the command's JSON report; it fails only when the command
#     printed no report (the comparison could not run).
#   k3d-hook.sh kit-drive-files
#     Names of the files on the RDP session drives of the kit ray (its state
#     volume, /var/lib/zeroray/ray/drive/<grant>/), one per line; nothing
#     when no session had a drive yet.
#   k3d-hook.sh k8s-operator-ready
#     Fails unless the operator's custom resource definitions are installed
#     and deployment/zeroray-operator (namespace OPERATOR_NS, default
#     zeroray-operator) has a ready replica: the start-up probe's check of
#     the capability kubernetes-operator (issue #327).
#   k3d-hook.sh k8s-application <name> <slug>
#     The Kubernetes operator (area kubernetes, FR-ADM-08): applies a
#     run-scoped Application custom resource <name> in the namespace of the
#     operator examples (deploy/kubernetes/operator, UXT_K8S_NAMESPACE,
#     default web-team) for their Service hello, through their RayGroup web
#     and AccessPolicy engineering, waits until it is Ready and prints its
#     .status.id. deploy/ci/k3d-operator.sh with OPERATOR_FOR_TOUR=1 leaves
#     the operator and the examples installed for the tour.
#   k3d-hook.sh k8s-ingress <name> <host> [policy]
#     Applies a run-scoped Ingress <name> of class zeroray in that namespace
#     with the host and the zeroray.io/policy annotation (none when policy
#     is empty), to the named port http of the Service hello (FR-ADM-09).
#   k3d-hook.sh k8s-ingress-app <name>
#     Waits until the Application generated from that Ingress is Ready and
#     prints its name and .status.id.
#   k3d-hook.sh k8s-events application|ingress <name> [Normal|Warning]
#     Reasons of the Events about that object, one per line.
#   k3d-hook.sh k8s-ray-pin <namespace> <pod>
#     The CA pin of an in-cluster ray pod of a RayGroup (ADR-0094): prints
#     "token_file <path>" and "fingerprints_file <path>", the values of the
#     ray container's ZERORAY_ENROLLMENT_TOKEN_FILE and
#     ZERORAY_ENROLLMENT_CA_FINGERPRINTS_FILE (empty when unset), and
#     "fingerprints <value>", the public key <pod>.ca-fingerprints of the
#     enrollment Secret <RayGroup>-ray-enrollment (empty when missing). It
#     never reads or prints a token key.
#   k3d-hook.sh k8s-delete application|ingress <name>
#     Deletes that object and waits until it is gone (the operator deletes
#     the application in ZeroRay first).
#   k3d-hook.sh run-end <run id>
#     End of a tour run: removes the rays of that run that a feature left
#     behind, removes the data plane replicas the tour added and restores
#     the replica count, starts the recording store if it is stopped, and
#     deletes the run's Ingresses and Applications in the namespace of the
#     operator examples. Each part runs on its own.
#
# The state directory is UXT_STATE_DIR (kitHook passes the tour's), by
# default bin/tour/state of the repository.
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
ADDED_LABEL=zeroray.io/tour-added
K8S_NS=${UXT_K8S_NAMESPACE:-web-team}
RUN_LABEL=zeroray.io/tour-run
STATE_DIR=${UXT_STATE_DIR:-$root/bin/tour/state}

state_file() {
  mkdir -p -m 0700 "$STATE_DIR"
  printf '%s/%s' "$STATE_DIR" "$1"
}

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

# with_tail runs a command quietly; when it fails, the last lines of its
# output go to standard error (kitHook puts the end of it in the error),
# with the enrollment token, should it appear, replaced.
with_tail() {
  local out rc=0 tok=${UXT_KIT_ENROLLMENT_TOKEN:-}
  out=$("$@" 2>&1) || rc=$?
  if ((rc != 0)); then
    [[ -n "$tok" ]] && out=${out//"$tok"/***}
    printf '%s\n' "$out" | tail -n 15 >&2
  fi
  return "$rc"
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
      local pin=${UXT_KIT_CA_FINGERPRINTS:-} files=''
      if [[ -n "$pin" ]]; then
        [[ "$pin" =~ ^[0-9a-f]{64}(,[0-9a-f]{64})?$ ]] || hook_die "UXT_KIT_CA_FINGERPRINTS must be one or two lower-case hex SHA-256 values, comma separated"
        files="$here/compose.pin.yaml"
      fi
      ZERORAY_E2E_ENROLLMENT_TOKEN=$UXT_KIT_ENROLLMENT_TOKEN ZERORAY_E2E_RAY_NAME=$name REMOTE_TARGETS=0 \
        ZERORAY_ENROLLMENT_CA_FINGERPRINTS=$pin ZERORAY_E2E_RAY_COMPOSE_FILES=$files \
        with_tail "$root/deploy/ci/e2e-ray.sh" start \
        || hook_die "could not start ray $name"
      echo "ray $name started"
      ;;
    target-host)
      docker inspect -f '{{.Config.Hostname}}' "zeroray-ray-$name-target-web-1" || hook_die "no sample web target for ray $name"
      ;;
    logs)
      # The end of the ray's log, for a failure report (tunnel spread, ADR-0080).
      docker logs --timestamps --tail 200 "zeroray-ray-$name-ray-1" 2>&1 || hook_die "no ray container for $name"
      ;;
    kill)
      docker kill "zeroray-ray-$name-ray-1" >/dev/null || hook_die "could not kill ray $name"
      echo "ray $name killed"
      ;;
    stop)
      ZERORAY_E2E_ENROLLMENT_TOKEN='' ZERORAY_E2E_RAY_NAME=$name REMOTE_TARGETS=0 ZERORAY_E2E_RAY_COMPOSE_FILES='' \
        with_tail "$root/deploy/ci/e2e-ray.sh" stop || hook_die "could not remove ray $name"
      echo "ray $name removed"
      ;;
  esac
}

dataplane_add() {
  local before n pod orig
  before=$(kube -n "$DP_NS" get pods -l "$DP_SEL" -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}')
  n=$(kube -n "$DP_NS" get deployment/zeroray-dataplane -o jsonpath='{.spec.replicas}')
  orig=$(state_file dataplane-replicas)
  [[ -s "$orig" ]] || printf '%s\n' "$n" >"$orig"
  kube -n "$DP_NS" scale deployment/zeroray-dataplane --replicas=$((n + 1)) >/dev/null
  kube -n "$DP_NS" rollout status deployment/zeroray-dataplane --timeout=300s >/dev/null
  pod=$(kube -n "$DP_NS" get pods -l "$DP_SEL" -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' | grep -vxF -f <(printf '%s\n' "$before") | head -n1) \
    || hook_die "no new data plane pod after scaling to $((n + 1))"
  kube -n "$DP_NS" label pod "$pod" "$ADDED_LABEL=true" --overwrite >/dev/null
  echo "$pod"
}

dataplane_remove() {
  local pod=${1:-} n orig
  [[ "$pod" =~ ^zeroray-dataplane-[a-z0-9-]+$ ]] || hook_die "usage: dataplane-remove <data plane pod>"
  # Recorded first: a replica that reported is listed as down from here on.
  printf '%s %s\n' "$(date +%s)" "$pod" >>"$(state_file removed-replicas)"
  n=$(kube -n "$DP_NS" get deployment/zeroray-dataplane -o jsonpath='{.spec.replicas}')
  # The ReplicaSet removes the pod with the lowest deletion cost first.
  kube -n "$DP_NS" annotate pod "$pod" controller.kubernetes.io/pod-deletion-cost=-1000 --overwrite >/dev/null \
    || hook_die "no data plane pod $pod"
  kube -n "$DP_NS" scale deployment/zeroray-dataplane --replicas=$((n - 1)) >/dev/null
  kube -n "$DP_NS" wait --for=delete "pod/$pod" --timeout=180s >/dev/null
  orig=$(state_file dataplane-replicas)
  if [[ -s "$orig" && "$(cat "$orig")" == "$((n - 1))" ]]; then rm -f "$orig"; fi
  echo "data plane replica $pod removed"
}

# restore_dataplanes removes the replicas dataplane-add made and sets the
# Deployment back to the replica count before the first addition.
restore_dataplanes() {
  local orig n p
  orig=$(state_file dataplane-replicas)
  [[ -s "$orig" ]] || return 0
  n=$(cat "$orig")
  [[ "$n" =~ ^[0-9]+$ ]] || hook_die "unreadable $orig"
  for p in $(kube -n "$DP_NS" get pods -l "$DP_SEL,$ADDED_LABEL=true" -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}'); do
    printf '%s %s\n' "$(date +%s)" "$p" >>"$(state_file removed-replicas)"
    kube -n "$DP_NS" annotate pod "$p" controller.kubernetes.io/pod-deletion-cost=-1000 --overwrite >/dev/null
  done
  kube -n "$DP_NS" scale deployment/zeroray-dataplane --replicas="$n" >/dev/null
  kube -n "$DP_NS" rollout status deployment/zeroray-dataplane --timeout=300s >/dev/null
  rm -f "$orig"
  echo "data plane replicas restored to $n"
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

audit_verify_anchors() {
  local out err rc=0
  err=$(mktemp)
  out=$(kube -n "$CP_NS" exec -i deploy/zeroray-controlplane -c controlplane -- \
    controlplane audit verify-anchors - 2>"$err") || rc=$?
  if [[ "$out" != "{"* ]]; then
    tail -n 20 "$err" >&2 || true
    rm -f "$err"
    hook_die "audit-verify-anchors: no report (exit status $rc)"
  fi
  rm -f "$err"
  printf 'status %d\n%s\n' "$rc" "$out"
}

kit_drive_files() {
  # docker cp needs no tools in the (distroless) ray image.
  docker cp zeroray-ray-tour-kit-ray-1:/var/lib/zeroray/ray/drive - 2>/dev/null | tar -tf - 2>/dev/null \
    | sed -n 's#^.*/\([^/][^/]*\)$#\1#p' || true
}

# k8s_run <name>: the name must be run-scoped (uxt-<run id>-...); prints the
# run ID for the label zeroray.io/tour-run.
k8s_run() {
  [[ "${1:-}" =~ ^uxt-([0-9]{12}-[0-9a-f]{4})-[a-z0-9-]{1,30}$ ]] || hook_die "name must be run-scoped (uxt-<run id>-...), got ${1:-(none)}"
  printf '%s' "${BASH_REMATCH[1]}"
}

k8s_kind() {
  case "${1:-}" in
    application) echo applications.zeroray.io ;;
    ingress) echo ingresses.networking.k8s.io ;;
    *) hook_die "kind must be application or ingress, got ${1:-(none)}" ;;
  esac
}

# k8s_wait_ready <name>: the Application is Ready within 240 seconds.
# k8s_wait_ready <application> [seconds, default 240]
k8s_wait_ready() {
  local i st limit=${2:-240}
  for ((i = 0; i < limit; i += 3)); do
    st=$(kube -n "$K8S_NS" get "applications.zeroray.io/$1" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null || true)
    [[ "$st" == True ]] && return 0
    sleep 3
  done
  hook_die "Application $1 in $K8S_NS is not Ready: $(kube -n "$K8S_NS" get "applications.zeroray.io/$1" \
    -o jsonpath='{range .status.conditions[*]}{.type}={.status}/{.reason}: {.message}; {end}' 2>&1 | tail -c 400)"
}

k8s_operator_ready() {
  local ns=${OPERATOR_NS:-zeroray-operator} ready
  kube get crd applications.zeroray.io >/dev/null 2>&1 \
    || hook_die "the CRD applications.zeroray.io is not installed (deploy/ci/k3d-operator.sh with OPERATOR_FOR_TOUR=1)"
  ready=$(kube -n "$ns" get deployment/zeroray-operator -o jsonpath='{.status.readyReplicas}' 2>/dev/null || true)
  [[ "${ready:-0}" -ge 1 ]] || hook_die "deployment/zeroray-operator in $ns has no ready replica"
  echo ready
}

k8s_application() {
  local name=${1:-} slug=${2:-} run
  run=$(k8s_run "$name")
  [[ "$slug" =~ ^[a-z0-9-]{1,63}$ ]] || hook_die "usage: k8s-application <name> <slug>"
  kube apply -f - >/dev/null <<EOF
apiVersion: zeroray.io/v1alpha1
kind: Application
metadata:
  name: $name
  namespace: $K8S_NS
  labels: {$RUN_LABEL: "$run"}
spec:
  name: $name
  description: Declared in the cluster (feature tour).
  slug: $slug
  protocol: http
  target: {host: hello.$K8S_NS.svc.cluster.local, port: 8080}
  rayGroupRef: {name: web}
  policyRef: {name: engineering}
EOF
  k8s_wait_ready "$name"
  kube -n "$K8S_NS" get "applications.zeroray.io/$name" -o jsonpath='{.status.id}'
  echo
}

k8s_ingress() {
  local name=${1:-} host=${2:-} policy=${3:-} run annotations
  run=$(k8s_run "$name")
  [[ "$host" =~ ^[a-z0-9.-]{1,253}$ ]] || hook_die "usage: k8s-ingress <name> <host> [policy]"
  [[ -z "$policy" || "$policy" =~ ^(cluster/)?[a-z0-9-]{1,63}$ ]] || hook_die "policy must be <name> or cluster/<name>"
  annotations="zeroray.io/description: Published from an Ingress (feature tour).${policy:+, zeroray.io/policy: $policy}"
  kube apply -f - >/dev/null <<EOF
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: $name
  namespace: $K8S_NS
  labels: {$RUN_LABEL: "$run"}
  annotations: {$annotations}
spec:
  ingressClassName: zeroray
  rules:
    - host: $host
      http:
        paths:
          - path: /
            pathType: Prefix
            backend: {service: {name: hello, port: {name: http}}}
EOF
  echo "ingress $name applied"
}

k8s_ingress_app() {
  local name=${1:-} i app=""
  k8s_run "$name" >/dev/null
  # Both waits together stay below the 360 s limit of the hook call.
  for ((i = 0; i < 120; i += 3)); do
    app=$(kube -n "$K8S_NS" get applications.zeroray.io -l "zeroray.io/ingress=$name" -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)
    [[ -n "$app" ]] && break
    sleep 3
  done
  [[ -n "$app" ]] || hook_die "Ingress $name generated no Application (Events: $(k8s_events ingress "$name" Warning | tr '\n' ' '))"
  k8s_wait_ready "$app" $((300 - i))
  printf '%s %s\n' "$app" "$(kube -n "$K8S_NS" get "applications.zeroray.io/$app" -o jsonpath='{.status.id}')"
}

k8s_events() {
  local kind=${1:-} name=${2:-} type=${3:-} k sel
  k=$(k8s_kind "$kind")
  [[ "$name" =~ ^[a-z0-9.-]{1,253}$ ]] || hook_die "usage: k8s-events application|ingress <name> [Normal|Warning]"
  case "$k" in applications.zeroray.io) k=Application ;; *) k=Ingress ;; esac
  sel="involvedObject.kind=$k,involvedObject.name=$name"
  [[ -n "$type" ]] && sel+=",type=$type"
  kube -n "$K8S_NS" get events --field-selector "$sel" -o jsonpath='{range .items[*]}{.reason}{"\n"}{end}'
}

k8s_ray_pin() {
  local ns=${1:-} pod=${2:-} sts env fps
  [[ "$ns" =~ ^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$ && "$pod" =~ ^[a-z0-9][a-z0-9.-]{0,240}-ray-[0-9]{1,2}$ ]] \
    || hook_die "usage: k8s-ray-pin <namespace> <RayGroup>-ray-<ordinal>"
  sts=${pod%-*}
  env=$(kube -n "$ns" get pod "$pod" -o json | python3 -c '
import json, sys
env = {}
for c in json.load(sys.stdin)["spec"]["containers"]:
    if c["name"] == "ray":
        env = {e["name"]: e.get("value", "") for e in c.get("env") or []}
print("token_file " + env.get("ZERORAY_ENROLLMENT_TOKEN_FILE", ""))
print("fingerprints_file " + env.get("ZERORAY_ENROLLMENT_CA_FINGERPRINTS_FILE", ""))') \
    || hook_die "cannot read pod $pod in $ns"
  # Only the public fingerprints key is decoded; token keys stay untouched.
  fps=$(kube -n "$ns" get secret "$sts-enrollment" -o json | python3 -c '
import base64, json, sys
v = (json.load(sys.stdin).get("data") or {}).get(sys.argv[1] + ".ca-fingerprints", "")
print(base64.b64decode(v).decode().strip())' "$pod") \
    || hook_die "cannot read the enrollment Secret $sts-enrollment in $ns"
  [[ -z "$fps" || "$fps" =~ ^[0-9a-f]{64}(,[0-9a-f]{64})?$ ]] || hook_die "the fingerprints key of $pod is not a list of hex SHA-256 values"
  printf '%s\nfingerprints %s\n' "$env" "$fps"
}

k8s_delete() {
  local k
  k=$(k8s_kind "${1:-}")
  k8s_run "${2:-}" >/dev/null
  kube -n "$K8S_NS" delete "$k/$2" --ignore-not-found --wait=true --timeout=180s >/dev/null \
    || hook_die "could not delete $1 $2 in $K8S_NS"
  echo "$1 $2 deleted"
}

# k8s_run_end <run id>: deletes the run's Ingresses first (their generated
# Applications go with them), then its Applications, and those of crashed
# runs older than 24 hours (the run ID starts with its UTC start,
# YYYYMMDDHHMM). The setup sweeper leaves objects the operator manages to
# these deletions (issue #327). Nothing to do when the operator's CRDs are
# not installed.
k8s_run_end() {
  local kind runs r cutoff
  kube get crd applications.zeroray.io >/dev/null 2>&1 || return 0
  # GNU date (Linux), else BSD date (macOS).
  cutoff=$(date -u -d '24 hours ago' +%Y%m%d%H%M 2>/dev/null || date -u -v-24H +%Y%m%d%H%M)
  for kind in ingresses applications.zeroray.io; do
    runs=$(kube -n "$K8S_NS" get "$kind" -l "$RUN_LABEL" -o jsonpath="{range .items[*]}{.metadata.labels['zeroray\.io/tour-run']}{\"\\n\"}{end}" | sort -u)
    for r in $1 $runs; do
      [[ "$r" =~ ^[0-9]{12}-[0-9a-f]{4}$ ]] || continue
      [[ "$r" == "$1" || "${r:0:12}" < "$cutoff" ]] || continue
      kube -n "$K8S_NS" delete "$kind" -l "$RUN_LABEL=$r" --ignore-not-found --wait=true --timeout=180s >/dev/null
    done
  done
}

run_end() {
  local run=${1:-} p failed=0
  [[ "$run" =~ ^[0-9]{12}-[0-9a-f]{4}$ ]] || hook_die "usage: run-end <run id>"
  for p in $(docker ps -a --format '{{.Label "com.docker.compose.project"}}' | sort -u | grep -E "^zeroray-ray-uxt-$run-" || true); do
    (ray stop "${p#zeroray-ray-}") || failed=1
  done
  (restore_dataplanes) || failed=1
  if [[ "$(kube -n "$CP_NS" get statefulset/zeroray-minio -o jsonpath='{.spec.replicas}')" == "0" ]]; then
    (recording_storage start) || failed=1
  fi
  (k8s_run_end "$run") || failed=1
  ((failed == 0)) || hook_die "run-end: a part failed (see above)"
}

case "${1:-}" in
  recording-storage) shift; recording_storage "$@" ;;
  ray-start|ray-kill|ray-stop|ray-logs|ray-target-host) verb=${1#ray-}; shift; ray "$verb" "${1:-}" ;;
  dataplane-add) dataplane_add ;;
  dataplane-remove) shift; dataplane_remove "$@" ;;
  restart) shift; restart "$@" ;;
  audit-verify-anchors) audit_verify_anchors ;;
  kit-drive-files) kit_drive_files ;;
  k8s-operator-ready) k8s_operator_ready ;;
  k8s-application) shift; k8s_application "$@" ;;
  k8s-ingress) shift; k8s_ingress "$@" ;;
  k8s-ingress-app) shift; k8s_ingress_app "$@" ;;
  k8s-events) shift; k8s_events "$@" ;;
  k8s-ray-pin) shift; k8s_ray_pin "$@" ;;
  k8s-delete) shift; k8s_delete "$@" ;;
  run-end) shift; run_end "$@" ;;
  *) hook_die "unknown command ${1:-(none)}; known: recording-storage, ray-start, ray-kill, ray-stop, ray-logs, ray-target-host, dataplane-add, dataplane-remove, restart, audit-verify-anchors, kit-drive-files, k8s-operator-ready, k8s-application, k8s-ingress, k8s-ingress-app, k8s-events, k8s-ray-pin, k8s-delete, run-end" ;;
esac
