#!/usr/bin/env bash
# Issue #408 (runner.sh rolling): a node loses its only data plane replica
# gracefully, as in node maintenance. Cordons the node of a data plane
# replica that does not share its node with the CloudNativePG primary (so
# the step is meant not to move the database primary as well), deletes that
# replica with the normal grace period, uncordons the node 30 s later and
# waits for the data plane to be complete again. While the node is cordoned
# the replacement replica waits as Pending (one replica per node), so the
# node's healthCheckNodePort answers 503 and the load balancer marks the
# node down while the replica still drains. runner.sh uncordons every node
# after the step as well, in case this script is killed.
set -euo pipefail
KUBECTL=${KUBECTL:-kubectl}
NS=${DP_NS:-zeroray-dataplane}

primary_node() { "$KUBECTL" get pods -A -l cnpg.io/instanceRole=primary -o jsonpath='{.items[0].spec.nodeName}'; }

primary=$(primary_node) || { echo "cannot find the CloudNativePG primary" >&2; exit 1; }
[[ -n "$primary" ]] || { echo "no CloudNativePG primary pod" >&2; exit 1; }
line=$("$KUBECTL" -n "$NS" get pods -l app.kubernetes.io/component=dataplane \
  -o jsonpath='{range .items[*]}{.metadata.name} {.spec.nodeName}{"\n"}{end}' |
  awk -v p="$primary" 'NF == 2 && $2 != p {print; exit}')
read -r pod node <<<"$line" || true
[[ -n "${pod:-}" && -n "${node:-}" ]] || { echo "no scheduled data plane replica outside the database primary's node ($primary)" >&2; exit 1; }
echo "stopping $pod on $node (database primary on $primary)"
uncordon() {
  local _
  for _ in 1 2 3; do "$KUBECTL" uncordon "$node" && return 0; sleep 2; done
  echo "could not uncordon $node" >&2
  return 1
}
trap uncordon EXIT
"$KUBECTL" cordon "$node"
now=$(primary_node || true)
[[ "$now" == "$primary" ]] || echo "the database primary moved from $primary to ${now:-unknown} before the replica was deleted"
"$KUBECTL" -n "$NS" delete pod "$pod" --wait=true
sleep 30
trap - EXIT
uncordon
"$KUBECTL" -n "$NS" rollout status deployment/zeroray-dataplane --timeout 10m
