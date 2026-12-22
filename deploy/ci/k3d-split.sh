#!/usr/bin/env bash
# Installs the split topology (ADR-0051, NFR-OPS-03) on two k3d clusters on
# one Docker network and checks it:
#
#   management cluster  zeroray-controlplane wrapper chart (control plane,
#                       PostgreSQL, MinIO, Keycloak), topology management
#   DMZ cluster         MetalLB (L2) and the zeroray-dataplane wrapper
#                       chart, topology dmz: two data plane replicas, each
#                       with its own LoadBalancer address
#
#   deploy/ci/k3d-split.sh                  build images, create both clusters, install, verify
#   KEEP_CLUSTER=1 deploy/ci/k3d-split.sh   leave the clusters running afterwards
#   SKIP_BUILD=1 deploy/ci/k3d-split.sh     reuse existing zeroray/*:ci images
#
# Checks:
#   1. The control plane in the management cluster dials both DMZ replicas at
#      their MetalLB addresses (edge link, NetworkPolicy ipBlocks on both
#      sides), they join with a token from the management cluster and become
#      ready: a replica is ready only with configuration from the control
#      plane.
#   2. NFR-SEC-05: a pod in the DMZ data plane namespace cannot open a
#      connection to any management node address (Kubernetes API, kubelet,
#      the Keycloak load balancer port). A pod in a namespace without
#      policies reaches the Kubernetes API first, so the refusal comes from
#      the NetworkPolicy, not from the Docker network. On the reference
#      environment the zone firewall (section 11) blocks the same traffic
#      a second time.
#
# Needs what deploy/ci/k3d-install.sh needs (it reuses its functions).
set -euo pipefail

# shellcheck source-path=SCRIPTDIR source=k3d-install.sh
source "$(dirname "${BASH_SOURCE[0]}")/k3d-install.sh"

MGMT=${MGMT_CLUSTER:-zeroray-mgmt}
DMZ=${DMZ_CLUSTER:-zeroray-dmz}
NETWORK=${SPLIT_NETWORK:-zeroray-split}
REPLICAS=2
CP_CHART="$ROOT/deploy/helm/zeroray-controlplane"
DP_CHART="$ROOT/deploy/helm/zeroray-dataplane"
# Pinned MetalLB release manifest and its SHA-256 (ADR-0051); the download
# is refused when the checksum differs. Override both together.
METALLB_VERSION=${METALLB_VERSION:-v0.15.3}
METALLB_MANIFEST=${METALLB_MANIFEST:-https://raw.githubusercontent.com/metallb/metallb/$METALLB_VERSION/config/manifests/metallb-native.yaml}
METALLB_MANIFEST_SHA256=${METALLB_MANIFEST_SHA256:-84b4e102f2b65f5d69085f5816c29362b74641873d8ac3de996e5f86a8219176}

# use_cluster <name>: later kubectl calls (also in the functions of
# k3d-install.sh) go to that cluster.
use_cluster() {
  export KUBECONFIG="$WORK/$1.kubeconfig"
  # shellcheck disable=SC2034 # read by the functions of k3d-install.sh
  CLUSTER=$1
}

split_diagnostics() {
  local c
  for c in "$MGMT" "$DMZ"; do
    [[ -s "$WORK/$c.kubeconfig" ]] || continue
    log "diagnostics: cluster $c"
    use_cluster "$c"
    "$KUBECTL" get pods,svc -A -o wide || true
    "$KUBECTL" get events -A --sort-by=.lastTimestamp | tail -n 40 || true
    local ns pod
    for ns in "$CP_NS" "$DP_NS" metallb-system; do
      for pod in $("$KUBECTL" -n "$ns" get pods -o name 2>/dev/null); do
        echo "===== $c $ns $pod"
        "$KUBECTL" -n "$ns" logs "$pod" --all-containers --tail=40 2>&1 || true
      done
    done
  done
}

split_cleanup() {
  local rc=$?
  if (( rc != 0 )); then split_diagnostics; fi
  if [[ -n "${PORT_FORWARD_PID:-}" ]]; then kill "$PORT_FORWARD_PID" 2>/dev/null || true; fi
  if [[ "${KEEP_CLUSTER:-0}" != "1" ]]; then
    "$K3D" cluster delete "$MGMT" >/dev/null 2>&1 || true
    "$K3D" cluster delete "$DMZ" >/dev/null 2>&1 || true
    docker network rm "$NETWORK" >/dev/null 2>&1 || true
  else
    log "clusters kept: KUBECONFIG=$WORK/$MGMT.kubeconfig (management), KUBECONFIG=$WORK/$DMZ.kubeconfig (DMZ)"
  fi
  if [[ -n "${WORK:-}" && "${KEEP_CLUSTER:-0}" != "1" ]]; then rm -rf -- "$WORK"; fi
  exit "$rc"
}

# create_split_cluster <name> [k3d args...]: one server and one agent on the
# shared network, Traefik off; nothing is published on the host.
create_split_cluster() {
  local name=$1; shift
  "$K3D" cluster delete "$name" >/dev/null 2>&1 || true
  log "creating k3d cluster $name on network $NETWORK"
  "$K3D" cluster create "$name" --image "$K3S_IMAGE" --agents 1 --network "$NETWORK" \
    --k3s-arg "--disable=traefik@server:*" "$@" --kubeconfig-update-default=false \
    --wait --timeout "$K3D_CREATE_TIMEOUT" >/dev/null
  "$K3D" kubeconfig get "$name" > "$WORK/$name.kubeconfig"
  chmod 600 "$WORK/$name.kubeconfig"
  KUBECONFIG="$WORK/$name.kubeconfig" "$KUBECTL" wait --for=condition=Ready nodes --all --timeout="$K3D_CREATE_TIMEOUT" >/dev/null
}

# node_ips <cluster>: the cluster's node addresses on the shared network.
node_ips() {
  docker ps --filter "label=k3d.cluster=$1" --format '{{.Names}} {{.Label "k3d.role"}}' \
    | awk '$2 == "server" || $2 == "agent" {print $1}' \
    | xargs -r docker inspect -f "{{(index .NetworkSettings.Networks \"$NETWORK\").IPAddress}}" | sort
}

# pool_addresses: REPLICAS+4 addresses at the top of the shared network's
# IPv4 subnet (Docker hands out addresses from the bottom), one per line.
pool_addresses() {
  local subnet
  subnet=$(docker network inspect "$NETWORK" -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' | tr ' ' '\n' | grep -m1 '\.')
  python3 -c '
import ipaddress, sys
net = ipaddress.ip_network(sys.argv[1])
n = int(sys.argv[2])
top = net.broadcast_address - 1
for i in range(n - 1, -1, -1):
    print(top - i)' "$subnet" "$((REPLICAS + 4))"
}

json_list() { python3 -c 'import json,sys; print(json.dumps(sys.argv[1:]))' "$@"; }

# nested_values: values-k3d.yaml under the wrapper charts' "zeroray:" key.
nested_values() {
  { echo "zeroray:"; sed 's/^/  /' "$VALUES"; } > "$WORK/split-values.yaml"
}

install_metallb() {
  log "MetalLB $METALLB_VERSION in $DMZ"
  curl -fsSL --retry 3 -o "$WORK/metallb.yaml" "$METALLB_MANIFEST" || die "cannot download $METALLB_MANIFEST"
  echo "$METALLB_MANIFEST_SHA256  $WORK/metallb.yaml" | sha256sum -c --quiet - \
    || die "MetalLB manifest checksum mismatch ($METALLB_MANIFEST)"
  import_images "$DMZ" "$WORK/metallb.yaml"
  "$KUBECTL" apply -f "$WORK/metallb.yaml" >/dev/null
  "$KUBECTL" -n metallb-system rollout status deployment/controller --timeout "$TIMEOUT"
  "$KUBECTL" -n metallb-system rollout status daemonset/speaker --timeout "$TIMEOUT"
  # Two pools: the replica addresses are only handed out on request (the
  # annotation of the per-replica Services), so the public Service, which
  # takes any address, cannot take one of them first.
  local fixed_first fixed_last auto_first auto_last
  fixed_first=$(sed -n 1p <<<"$POOL") fixed_last=$(sed -n "${REPLICAS}p" <<<"$POOL")
  auto_first=$(sed -n "$((REPLICAS + 1))p" <<<"$POOL") auto_last=$(tail -n1 <<<"$POOL")
  # The admission webhook may answer a few seconds after the controller is
  # ready.
  local ok=0
  for _ in $(seq 1 30); do
    if "$KUBECTL" apply -f - >/dev/null 2>&1 <<YAML
apiVersion: metallb.io/v1beta1
kind: IPAddressPool
metadata:
  name: zeroray-dmz-replicas
  namespace: metallb-system
spec:
  autoAssign: false
  addresses:
    - $fixed_first-$fixed_last
---
apiVersion: metallb.io/v1beta1
kind: IPAddressPool
metadata:
  name: zeroray-dmz
  namespace: metallb-system
spec:
  addresses:
    - $auto_first-$auto_last
---
apiVersion: metallb.io/v1beta1
kind: L2Advertisement
metadata:
  name: zeroray-dmz
  namespace: metallb-system
spec:
  ipAddressPools:
    - zeroray-dmz-replicas
    - zeroray-dmz
YAML
    then ok=1; break; fi
    sleep 2
  done
  (( ok )) || die "MetalLB address pool not accepted"
  log "MetalLB pools: replicas $fixed_first-$fixed_last, others $auto_first-$auto_last"
}

install_management() {
  use_cluster "$MGMT"
  local targets=() edge_to=() a
  for a in "${REPLICA_ADDRS[@]}"; do targets+=("$a:8443"); edge_to+=("$a/32"); done
  MGMT_ARGS=(-f "$WORK/split-values.yaml"
    --set "zeroray.images.controlplane.tag=$IMAGE_TAG" --set "zeroray.images.dataplane.tag=$IMAGE_TAG"
    --set "zeroray.images.acmeCA.tag=$IMAGE_TAG"
    --set-file "zeroray.keycloak.bundled.realmTemplate=$REALM"
    --set-json "zeroray.controlplane.edgeLink.targets=$(json_list "${targets[@]}")"
    --set-json "zeroray.controlplane.networkPolicy.edgeTo=$(json_list "${edge_to[@]}")")
  "$HELM" template "$RELEASE" "$CP_CHART" --namespace "$RELEASE_NS" --kube-version 1.31.0 "${MGMT_ARGS[@]}" \
    > "$WORK/mgmt-rendered.yaml" || die "helm template of the management release failed"
  # import_images skips zeroray/* images found in the render, so every
  # locally built image the management release uses is listed here (the
  # private ACME CA is on in values-k3d.yaml; TestSplitImportsLocalImages).
  import_images "$MGMT" "$WORK/mgmt-rendered.yaml" "zeroray/controlplane:$IMAGE_TAG" "zeroray/acme-ca:$IMAGE_TAG"
  log "helm install zeroray-controlplane (topology management) in $MGMT"
  "$HELM" upgrade --install "$RELEASE" "$CP_CHART" --namespace "$RELEASE_NS" --create-namespace \
    "${MGMT_ARGS[@]}" --timeout "$TIMEOUT"
  "$KUBECTL" -n "$CP_NS" rollout status statefulset/zeroray-postgresql --timeout "$TIMEOUT"
  "$KUBECTL" -n "$CP_NS" rollout status deployment/zeroray-controlplane --timeout "$TIMEOUT"
}

# join_material: internal CA fingerprint and a data plane join token from
# the management cluster's Admin API (break-glass token), as in
# k3d-install.sh enable_edge.
join_material() {
  use_cluster "$MGMT"
  FINGERPRINT=$("$KUBECTL" -n "$CP_NS" exec deploy/zeroray-controlplane -c controlplane -- \
    /usr/local/bin/controlplane pki trust-bundle -fingerprint)
  [[ "$FINGERPRINT" =~ ^[0-9a-f]{64}$ ]] || die "expected exactly one internal CA fingerprint, got: $FINGERPRINT"
  start_admin_api
  ( umask 077
    admin_api POST /enrollment-tokens '{"kind":"dataplane","description":"k3d-split","expires_in_seconds":86400}' \
      > "$WORK/join-token.json" ) || { cat "$WORK/join-token.json" >&2; die "Admin API refused the data plane join token"; }
  stop_admin_api
  ( umask 077
    python3 -c 'import json,sys; sys.stdout.write(json.load(open(sys.argv[1]))["token"])' "$WORK/join-token.json" > "$WORK/join-token" )
  rm -f "$WORK/join-token.json"
}

install_dmz() {
  use_cluster "$DMZ"
  # The join token Secret must exist before the replicas start; the
  # namespace is created here with Helm's ownership marks so that the
  # release adopts it.
  "$KUBECTL" apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Namespace
metadata:
  name: $DP_NS
  labels:
    app.kubernetes.io/managed-by: Helm
  annotations:
    meta.helm.sh/release-name: $RELEASE
    meta.helm.sh/release-namespace: $RELEASE_NS
YAML
  "$KUBECTL" -n "$DP_NS" create secret generic zeroray-dataplane-join --from-file=token="$WORK/join-token" \
    --dry-run=client -o yaml | "$KUBECTL" apply -f - >/dev/null
  rm -f "$WORK/join-token"
  local edge_from=() a
  for a in $MGMT_NODE_IPS; do edge_from+=("$a/32"); done
  DMZ_ARGS=(-f "$WORK/split-values.yaml"
    --set "zeroray.images.dataplane.tag=$IMAGE_TAG"
    --set "zeroray.dataplane.replicas=$REPLICAS"
    --set zeroray.dataplane.edge.joinTokenSecret=zeroray-dataplane-join
    --set "zeroray.dataplane.edge.joinCAFingerprint=$FINGERPRINT"
    --set-json "zeroray.dataplane.networkPolicy.edgeFrom=$(json_list "${edge_from[@]}")"
    --set-json "zeroray.dataplane.perReplicaService.addresses=$(json_list "${REPLICA_ADDRS[@]}")")
  "$HELM" template "$RELEASE" "$DP_CHART" --namespace "$RELEASE_NS" --kube-version 1.31.0 "${DMZ_ARGS[@]}" \
    > "$WORK/dmz-rendered.yaml" || die "helm template of the DMZ release failed"
  # The control plane image is the probe of check_dmz_isolation.
  import_images "$DMZ" "$WORK/dmz-rendered.yaml" "zeroray/dataplane:$IMAGE_TAG" "zeroray/controlplane:$IMAGE_TAG"
  log "helm install zeroray-dataplane (topology dmz) in $DMZ"
  "$HELM" upgrade --install "$RELEASE" "$DP_CHART" --namespace "$RELEASE_NS" --create-namespace \
    "${DMZ_ARGS[@]}" --timeout "$TIMEOUT"
}

# check_replica_addresses: every per-replica Service has its fixed address.
check_replica_addresses() {
  use_cluster "$DMZ"
  log "check: per-replica load balancer addresses"
  local i got
  for i in $(seq 0 $((REPLICAS - 1))); do
    got=""
    for _ in $(seq 1 30); do
      got=$("$KUBECTL" -n "$DP_NS" get svc "zeroray-dataplane-$i" -o jsonpath='{.status.loadBalancer.ingress[0].ip}')
      [[ -n "$got" ]] && break
      sleep 2
    done
    [[ "$got" == "${REPLICA_ADDRS[$i]}" ]] || die "Service zeroray-dataplane-$i has address '${got}', want ${REPLICA_ADDRS[$i]}"
  done
}

# check_dmz_ready: both replicas ready, which needs configuration from the
# control plane in the other cluster over the edge link.
check_dmz_ready() {
  use_cluster "$DMZ"
  log "check: DMZ data plane replicas joined and ready"
  "$KUBECTL" -n "$DP_NS" rollout status statefulset/zeroray-dataplane --timeout "$TIMEOUT"
  [[ "$(ready_replicas "$DP_NS" statefulset/zeroray-dataplane)" == "$REPLICAS" ]] \
    || die "DMZ data plane does not have $REPLICAS ready replicas"
}

# probe_pod <namespace> <name> <labels yaml> <targets>: runs a restricted
# pod that tries a TCP connection to each host:port and prints
# "REACHABLE <t>" or "blocked <t>". Prints the pod log.
probe_pod() {
  local ns=$1 name=$2 labels=$3 addrs=$4
  "$KUBECTL" -n "$ns" delete pod "$name" --ignore-not-found --wait >/dev/null
  "$KUBECTL" -n "$ns" apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: $name
  labels:
$labels
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: probe
      image: zeroray/controlplane:$IMAGE_TAG
      imagePullPolicy: Never
      command: ["/bin/bash", "-c"]
      args:
        - |
          # K3s enforces NetworkPolicies with its embedded controller, which
          # adds a new pod's rules shortly after the pod starts; the first
          # CI run (PR #349) saw the very first connection of a new probe
          # pod get through. Probe once the rules are in place.
          sleep 15
          for t in $addrs; do
            if timeout 5 bash -c "exec 3<>/dev/tcp/\${t%:*}/\${t##*:}" 2>/dev/null; then
              echo "REACHABLE \$t"
            else
              echo "blocked \$t"
            fi
          done
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
EOF
  local phase=""
  for _ in $(seq 1 90); do
    phase=$("$KUBECTL" -n "$ns" get pod "$name" -o jsonpath='{.status.phase}')
    [[ "$phase" == "Succeeded" || "$phase" == "Failed" ]] && break
    sleep 2
  done
  [[ "$phase" == "Succeeded" ]] || die "probe pod $ns/$name ended in phase '$phase'"
  "$KUBECTL" -n "$ns" logs "$name"
  "$KUBECTL" -n "$ns" delete pod "$name" --wait=false >/dev/null
}

# check_dmz_isolation: NFR-SEC-05 across clusters.
check_dmz_isolation() {
  use_cluster "$DMZ"
  log "check: no connection from the DMZ data plane namespace into the management cluster (NFR-SEC-05)"
  local server addrs="" a p out
  server=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NETWORK\").IPAddress}}" "k3d-$MGMT-server-0")
  # Positive control: from a namespace without NetworkPolicies the
  # management API server answers, so a refusal below is the policy's.
  "$KUBECTL" create namespace zeroray-probe --dry-run=client -o yaml | "$KUBECTL" apply -f - >/dev/null
  "$KUBECTL" label namespace zeroray-probe pod-security.kubernetes.io/enforce=restricted --overwrite >/dev/null
  out=$(probe_pod zeroray-probe control "    app.kubernetes.io/name: zeroray-ci-probe" "$server:6443")
  echo "$out" >&2
  grep -q "^REACHABLE $server:6443$" <<<"$out" || die "control probe cannot reach the management API server at $server:6443; the isolation check would prove nothing"
  "$KUBECTL" delete namespace zeroray-probe --wait=false >/dev/null
  # Kubernetes API (server), kubelet (every node), the Keycloak load
  # balancer port (K3s ServiceLB on every node), the Admin API and
  # PostgreSQL ports.
  for a in $MGMT_NODE_IPS; do
    for p in 10250 8080 443 5432; do addrs="$addrs $a:$p"; done
  done
  addrs="$addrs $server:6443"
  out=$(probe_pod "$DP_NS" netpol-split-probe \
    "    app.kubernetes.io/name: zeroray-ci-probe
    zeroray.io/network-role: dataplane" "$addrs")
  echo "$out" >&2
  ! grep -q '^REACHABLE' <<<"$out" || die "a connection from the DMZ data plane namespace into the management cluster was not blocked"
  [[ "$(grep -c '^blocked' <<<"$out")" == "$(wc -w <<<"$addrs")" ]] || die "probe did not report every target"
}

split_main() {
  WORK=$(mktemp -d)
  trap split_cleanup EXIT
  local start; start=$(date +%s)
  command -v sha256sum >/dev/null || die "sha256sum not found"
  log "chart tests"
  (cd "$ROOT" && ZERORAY_REQUIRE_HELM=1 go test -count=1 -run 'Split|Wrapper' ./deploy/...)
  "$HELM" dependency update "$CP_CHART" >/dev/null
  "$HELM" dependency update "$DP_CHART" >/dev/null
  build_images
  nested_values
  docker network inspect "$NETWORK" >/dev/null 2>&1 || docker network create "$NETWORK" >/dev/null
  create_split_cluster "$MGMT"
  # K3s ServiceLB would claim the LoadBalancer Services before MetalLB.
  create_split_cluster "$DMZ" --k3s-arg "--disable=servicelb@server:*"
  MGMT_NODE_IPS=$(node_ips "$MGMT")
  [[ -n "$MGMT_NODE_IPS" ]] || die "no management node addresses on $NETWORK"
  POOL=$(pool_addresses)
  mapfile -t REPLICA_ADDRS < <(head -n "$REPLICAS" <<<"$POOL")
  log "management nodes: $(echo "$MGMT_NODE_IPS" | tr '\n' ' '); replica addresses: ${REPLICA_ADDRS[*]}"
  use_cluster "$DMZ"
  install_metallb
  install_management
  join_material
  install_dmz
  check_replica_addresses
  check_dmz_ready
  check_dmz_isolation
  log "PASS in $(( $(date +%s) - start ))s"
}

split_main "$@"
