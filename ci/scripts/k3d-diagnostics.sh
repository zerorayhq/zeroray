#!/usr/bin/env bash
# Saves what is needed to debug a failed "Helm install on k3d" run as job
# artifacts (ci/README.md): the logs of every container of the ZeroRay
# pods, including the previous instance of restarted containers,
# "kubectl describe" of pods that are not healthy, the cluster events, and
# the logs of the ray containers that run in Docker next to the
# cluster, and the kernel's reports of crashed processes.
#
#   ci/scripts/k3d-diagnostics.sh STAGE   writes bin/e2e/diagnostics/STAGE/
#
# Each stage of the job (install, live, browsers) has its own directory, so
# a later failure is captured after an earlier one; a second call for the
# same stage does nothing. It runs inside the job's script, not in
# after_script: the job's Docker daemon, and with it the k3d cluster, is gone
# by then. It never fails the job. Every kubectl and docker call has a
# timeout, each log keeps its last DIAG_LOG_BYTES bytes, and collection stops
# once bin/e2e/diagnostics/ holds DIAG_TOTAL_KB kilobytes. Environment
# variables of containers are not saved (the ray's enrollment token is
# one). DIAG_SUMMARY=1 also prints the remote-access lines of the ray,
# guacd and data plane logs and the kernel crash reports to the job log.
set -uo pipefail

stage=${1:?usage: $0 STAGE}
root=${DIAG_ROOT:-bin/e2e/diagnostics}
out="$root/$stage"
KUBECTL=${KUBECTL:-kubectl}
LOG_BYTES=${DIAG_LOG_BYTES:-2000000}
TOTAL_KB=${DIAG_TOTAL_KB:-200000}
T=${DIAG_TIMEOUT:-30s}

if [ -e "$out" ]; then
  echo "k3d-diagnostics: $out already exists, skipped"
  exit 0
fi
mkdir -p "$out"
echo "k3d-diagnostics: collecting into $out"

full() {
  local used
  used=$(du -sk "$root" 2>/dev/null | cut -f1)
  if [ "${used:-0}" -ge "$TOTAL_KB" ]; then
    echo "k3d-diagnostics: size cap of $TOTAL_KB KB reached, the rest is skipped" | tee -a "$out/TRUNCATED.txt"
    return 0
  fi
  return 1
}

k() { timeout "$T" "$KUBECTL" --request-timeout="$T" "$@"; }

# container_log <ns> <pod> <container> <file> [--previous]
container_log() {
  local ns=$1 pod=$2 c=$3 file=$4
  shift 4
  k -n "$ns" logs "$pod" -c "$c" --timestamps "$@" 2>&1 | tail -c "$LOG_BYTES" >"$file"
}

collect_cluster() {
  k get pods -A -o wide >"$out/pods.txt" 2>&1
  k get events -A --sort-by=.lastTimestamp 2>&1 | tail -n 500 >"$out/events.txt"
  local ns pod c json restarted
  for ns in $(k get ns -o jsonpath='{.items[*].metadata.name}' 2>/dev/null | tr ' ' '\n' | grep '^zeroray'); do
    json=$(k -n "$ns" get pods -o json 2>/dev/null) || continue
    # One line per container: pod, container, restart count (init containers
    # included; ephemeral ones are not).
    while read -r pod c restarted; do
      full && return
      container_log "$ns" "$pod" "$c" "$out/$ns.$pod.$c.log"
      if [ "${restarted:-0}" -gt 0 ]; then
        container_log "$ns" "$pod" "$c" "$out/$ns.$pod.$c.previous.log" --previous
      fi
    done < <(jq -r '.items[] | .metadata.name as $p
        | ((.status.initContainerStatuses // []) + (.status.containerStatuses // []))[]
        | "\($p) \(.name) \(.restartCount)"' <<<"$json")
    # Describe pods that are not Succeeded and not Running with every
    # container ready, and pods with restarted containers.
    while read -r pod; do
      full && return
      k -n "$ns" describe pod "$pod" >"$out/$ns.$pod.describe.txt" 2>&1
    done < <(jq -r '.items[]
        | select(
            (.status.phase != "Succeeded") and (
              (.status.phase != "Running")
              or any((.status.containerStatuses // [])[]; (.ready | not) or .restartCount > 0)
              or any((.status.initContainerStatuses // [])[]; .restartCount > 0)))
        | .metadata.name' <<<"$json")
  done
}

collect_docker() {
  timeout "$T" docker ps -a --format '{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Label "com.docker.compose.project"}}' >"$out/docker-ps.txt" 2>&1
  local name project
  while read -r name project; do
    case "$project" in
      zeroray-ray-*)
        full && return
        timeout "$T" docker logs --timestamps "$name" 2>&1 | tail -c "$LOG_BYTES" >"$out/docker.$name.log"
        timeout "$T" docker inspect --format '{{json .State}}' "$name" >"$out/docker.$name.state.json" 2>&1
        ;;
    esac
  done < <(timeout "$T" docker ps -a --format '{{.Names}} {{.Label "com.docker.compose.project"}}' 2>/dev/null)
}

# collect_kernel saves the kernel's reports of crashed and killed processes
# (segfaults, traps, the OOM killer). guacd's parent logs nothing when one of
# its connection processes crashes, only "Connection ... removed", so these
# lines are the one place a crash of guacd shows (issue #154). The job runs
# on a disposable runner, where sudo needs no password; without it dmesg is
# tried as is, and the file says when neither works.
collect_kernel() {
  local log
  log=$(timeout "$T" sudo -n dmesg --ctime 2>/dev/null || timeout "$T" dmesg --ctime 2>/dev/null) ||
    { echo "k3d-diagnostics: the kernel log is not readable" >"$out/kernel-crashes.txt"; return 0; }
  grep -Ei 'segfault|general protection|traps:|killed process|out of memory' <<<"$log" | tail -n 200 >"$out/kernel-crashes.txt"
}

# print_remote_summary prints the remote-access lines of the collected ray
# (ray and guacd share one container) and data plane logs to the job log,
# so a failed remote session can be read without downloading the artifact
# (issue #107). Neither component logs credentials or tokens (FR-ACC-06,
# section 8.4); guacd at level info logs no parameter values.
print_remote_summary() {
  local pattern='remote:|guacd\[[0-9]+\]: (ERROR|WARNING|INFO)|host key|Host key|VNC|RDP|SSH|telnet'
  local f files=()
  for f in "$out"/docker.*-ray-*.log "$out"/zeroray*.*dataplane*.log; do
    [ -f "$f" ] && files+=("$f")
  done
  [ "${#files[@]}" -gt 0 ] || return 0
  echo "k3d-diagnostics: remote-access lines of the ray, guacd and data plane logs (last ${DIAG_SUMMARY_LINES:-150} per file)"
  for f in "${files[@]}"; do
    echo "----- ${f##*/}"
    # Redact anything that looks like a credential value, as a guard.
    grep -E "$pattern" "$f" | tail -n "${DIAG_SUMMARY_LINES:-150}" |
      sed -E 's/((password|passwd|token|secret)[^=: ]*[=:] *)[^ ,"]+/\1[redacted]/Ig'
  done
}

# print_kernel_summary prints the last kernel crash reports to the job log.
print_kernel_summary() {
  [ -s "$out/kernel-crashes.txt" ] || return 0
  echo "k3d-diagnostics: kernel reports of crashed or killed processes (last 20 lines of kernel-crashes.txt)"
  tail -n 20 "$out/kernel-crashes.txt"
}

if k version >/dev/null 2>&1; then
  collect_cluster
else
  echo "k3d-diagnostics: the cluster does not answer, no pod logs" | tee "$out/cluster-unreachable.txt"
fi
if command -v docker >/dev/null 2>&1 && timeout "$T" docker info >/dev/null 2>&1; then
  collect_docker
fi
collect_kernel
if [ "${DIAG_SUMMARY:-0}" = "1" ]; then
  print_remote_summary
  print_kernel_summary
fi

du -sh "$out" 2>/dev/null || true
exit 0
