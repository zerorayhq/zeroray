#!/usr/bin/env bash
# Issue #408 (runner.sh rolling): a node loses its only data plane replica
# gracefully, as in node maintenance. Cordons the node of a data plane
# replica that does not share its node with the CloudNativePG primary (so
# the step does not also move the database primary), deletes that replica
# with the normal grace period, uncordons the node 30 s later and waits for
# the data plane to be complete again. While the node is cordoned the
# replacement replica waits as Pending (one replica per node), so the
# node's healthCheckNodePort answers 503 and the load balancer marks the
# node down while the replica still drains.
set -euo pipefail
KUBECTL=${KUBECTL:-kubectl}
NS=${DP_NS:-zeroray-dataplane}

primary=$("$KUBECTL" get pods -A -l cnpg.io/instanceRole=primary -o jsonpath='{.items[0].spec.nodeName}' 2>/dev/null || true)
read -r pod node < <("$KUBECTL" -n "$NS" get pods -l app.kubernetes.io/component=dataplane \
  -o jsonpath='{range .items[*]}{.metadata.name} {.spec.nodeName}{"\n"}{end}' |
  awk -v p="$primary" '$2 != p {print; exit}')
[[ -n "${pod:-}" && -n "${node:-}" ]] || { echo "no data plane replica outside the database primary's node (${primary:-none})" >&2; exit 1; }
echo "stopping $pod on $node (database primary on ${primary:-unknown})"
"$KUBECTL" cordon "$node"
rc=0
"$KUBECTL" -n "$NS" delete pod "$pod" --wait=true || rc=$?
sleep 30
"$KUBECTL" uncordon "$node"
[[ "$rc" == "0" ]] || exit "$rc"
"$KUBECTL" -n "$NS" rollout status deployment/zeroray-dataplane --timeout 10m
