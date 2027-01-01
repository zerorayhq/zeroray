#!/usr/bin/env bash
# The Kubernetes operator on the k3d cluster that deploy/ci/k3d-install.sh
# left running (KEEP_CLUSTER=1): ADR-0085 decision 12 (phase 2, issue #313),
# FR-ADM-08. The "End-to-end on k3d" workflow runs it after the install.
#
#   deploy/ci/k3d-operator.sh              build the operator image, install, check
#   SKIP_BUILD=1 deploy/ci/k3d-operator.sh reuse zeroray/operator:$IMAGE_TAG
#
# Steps:
#   1. Builds zeroray/operator:$IMAGE_TAG and imports it, then, in the order
#      the chart READMEs document: upgrades the release with
#      operator.enabled (the subchart zeroray-operator creates the namespace
#      zeroray-operator), watching team-a and team-b, resync 1m; then puts
#      the Admin API CA into a ConfigMap and creates two API tokens through
#      the Admin API (System Administrator and Policy Administrator, one
#      day) into the token Secrets, which the waiting pods pick up.
#      Requires two ready replicas and a held leader election Lease.
#   2. Applies RayGroups, an AccessPolicy, a ClusterAccessPolicy and two
#      Applications with policyRef, waits for Ready, and checks each in the
#      Admin API: managed_by {tool: kubernetes-operator, id:
#      <instance>-<kube-system UID>/<namespace>/<Kind>/<name>}, the ray group
#      and policy IDs of the references.
#   3. Changes an application through the Admin API and waits until the
#      operator writes the declared state back (drift correction).
#   4. Updates: changes the description of Application web, the document of
#      AccessPolicy engineers and the description of RayGroup web, requires
#      Synced and Ready True with the new observedGeneration and checks each
#      change in the Admin API (issue #313).
#   5. Guards: explicit names that squat on another namespace's or a
#      cluster policy's name (InvalidSpec, nothing written); a
#      ClusterAccessPolicy the namespace is not admitted to (PolicyNotAllowed,
#      nothing written), and withdrawn consent (label removed: the existing
#      application's policy assignment is cleared). Ownership (ADR-0085
#      decision 6, decision 12 item 6): zeroray.io/adopt-id naming an
#      unmarked resource the configuration does not list, and a resource
#      another tool's marker took over (OwnershipConflict; the resource is
#      not written, not marked and not deleted with the custom resource).
#   6. Deletes the custom resources and requires every resource to be gone
#      from the Admin API, except a RayGroup with the deletion policy Retain,
#      which stays without the operator's marker (then removed by the script).
#   7. In-cluster rays (ADR-0085 decision 3.4, issue #314, FR-CON-01): a
#      RayGroup with spec.rays (replicas 2, the ray image imported as
#      zeroray/ray:$IMAGE_TAG, data plane https://tunnel.zeroray.localhost,
#      which the cluster DNS resolves to the data plane Service, and its CA
#      from a ConfigMap) must bring two rays online, each with the host name
#      of its pod, and report them in status.rays; no enrollment token may
#      appear in the RayGroup, the Events of team-a or the operator's log.
#      An Application through it to an echo target in team-a (the tour kit
#      image) and an AccessPolicy for the allowed group carry flow A
#      (deploy/ci/operatorflow): the allowed user opens it, the denied user
#      gets the denied page. Scaling to 1 revokes the ray of ordinal 1 and
#      removes its pod and enrollment key; deleting the custom resources
#      revokes and deletes the last ray and the ray group, and the
#      StatefulSet, its volume claims, its headless Service, the enrollment
#      Secret and the NetworkPolicy go with them. Needs the tour kit image (TOUR_KIT=1).
#      Before the scale-down, the Ingress adapter (ADR-0085 decision 11,
#      issue #315, FR-ADM-09, FR-ACC-02; operator.ingress.enabled): the
#      ZeroRayIngressParameters "zeroray" admit namespaces labelled
#      zeroray.io/ingress-allowed=true (team-a) with the in-cluster ray group
#      as default; a stock Ingress of class zeroray with host
#      <slug>.<base_domain of GET /settings>, the annotation zeroray.io/policy
#      and a named Service port of the echo target becomes an Application
#      controlled by the Ingress, published with the operator's marker, and
#      carries flow A. Ingresses with another host, another path, no policy
#      or in a namespace that is not admitted (team-b) each get a Warning
#      Event with their Rejected reason and publish nothing. Deleting the
#      Ingresses removes the generated Application from the cluster and the
#      Admin API.
#   8. The examples of the operator guide (deploy/kubernetes/operator,
#      issue #316): applies them with the sample values replaced (identity
#      provider, group, base domain, status host name), with an echo target
#      as the Service hello in namespace web-team, and requires the RayGroup
#      with in-cluster rays, both policy kinds, both Applications and the
#      Application generated from the Ingress to be Ready, each with the
#      operator's marker in the Admin API. With OPERATOR_FOR_TOUR=1 they stay
#      installed with the operator for the feature tour (area kubernetes);
#      otherwise they are deleted and must be gone from the Admin API.
#   9. Without OPERATOR_FOR_TOUR=1: switches operator.enabled off again (the
#      CRDs stay) and revokes the two tokens, so the later steps of the job
#      are not affected. After a failure the exit trap does the same
#      best-effort: it deletes the custom resources (and their finalizers if
#      the operator cannot), the operator's resources left in the Admin API
#      and the script's own.
#
#   deploy/ci/k3d-operator.sh down
#     After the feature tour (OPERATOR_FOR_TOUR=1 above): deletes the
#     examples and whatever the tour left in web-team, requires none of the
#     operator's resources to be left in the Admin API, switches the
#     operator off and revokes its two API tokens (found by name), so the
#     backup and restore drill sees the installation as k3d-install.sh left
#     it. With the operator not running it cleans up best-effort instead.
#
# Needs docker, k3d, helm, kubectl, python3 and curl, and the release and
# cluster of k3d-install.sh.
set -euo pipefail

# shellcheck source-path=SCRIPTDIR source=k3d-install.sh
. "$(dirname "${BASH_SOURCE[0]}")/k3d-install.sh"

log() { printf '%s k3d-operator: %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }

OP_NS=zeroray-operator
OP_INSTANCE=ci
TEAM_A=team-a
TEAM_B=team-b
# How long to wait for a condition or an Admin API state (seconds). Drift is
# corrected at the next resync (1m here), so it needs more than that.
OP_WAIT=${OP_WAIT:-240}
TOKEN_IDS=()
# Resources the script created directly in the Admin API (removed by the
# exit trap after a failure).
DIRECT_RG_IDS=()
# In-cluster rays (step 7): the RayGroup, its echo target and the data plane
# CA ConfigMap in team-a.
RAYS_RG=incluster
RAYS_RG_ID=""
RAYS_ECHO=rays-echo
RAYS_CA=zeroray-dataplane-ca
RAYS_SLUG=op-e2e-rays
# Ingress adapter (inside step 7): the ZeroRayIngressParameters that the
# chart's IngressClass zeroray names, the namespace label they admit, the
# second Service of the echo target (named port), the accepted Ingress and
# its slug.
ING_PARAMS=zeroray
ING_LABEL=zeroray.io/ingress-allowed
ING_SVC=ingress-echo
ING_NAME=echo-web
ING_SLUG=op-e2e-ingress
# The examples of the operator guide (step 8): their directory, namespace,
# Service and the sample values that are replaced.
EX_DIR=$ROOT/deploy/kubernetes/operator
EX_NS=web-team
EX_SVC=hello
EX_SAMPLE_IDP=0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a7f
EX_SAMPLE_DOMAIN=access.example.com
# The names of the operator's two API tokens (revoked by name in "down").
TOKEN_NAMES=(k3d-operator-system-administrator k3d-operator-policy-administrator)
# Set once install_operator starts; the exit trap cleans up only then.
OP_STARTED=0
INSTANCE=""

operator_diagnostics() {
  log "diagnostics"
  "$KUBECTL" get applications.zeroray.io,accesspolicies.zeroray.io,raygroups.zeroray.io -A -o yaml 2>&1 | tail -n 400 || true
  "$KUBECTL" get clusteraccesspolicies.zeroray.io -o yaml 2>&1 | tail -n 200 || true
  "$KUBECTL" get ingresses -A -o yaml 2>&1 | tail -n 200 || true
  "$KUBECTL" get ingressclasses,zerorayingressparameters.zeroray.io -o yaml 2>&1 | tail -n 80 || true
  "$KUBECTL" -n "$OP_NS" get pods -o wide || true
  "$KUBECTL" -n "$OP_NS" logs -l app.kubernetes.io/name=zeroray-operator --all-containers --prefix --tail=200 || true
  "$KUBECTL" get events -A --field-selector reportingComponent=zeroray-operator 2>/dev/null | tail -n 60 || true
  "$KUBECTL" -n "$TEAM_A" get statefulsets,services,pods,pvc,networkpolicies -o wide 2>/dev/null || true
  "$KUBECTL" -n "$TEAM_A" logs -l app.kubernetes.io/name=zeroray-ray --all-containers --prefix --tail=80 2>/dev/null || true
}

# revoke_tokens [lenient]: revokes the operator's API tokens; with lenient
# a failure is logged instead of fatal.
revoke_tokens() {
  local id left=()
  for id in "${TOKEN_IDS[@]}"; do
    if ! admin_api DELETE "/api-tokens/$id" >/dev/null; then
      [[ "${1:-}" == lenient ]] || die "cannot revoke API token $id"
      log "cannot revoke API token $id"
      left+=("$id")
    fi
  done
  TOKEN_IDS=("${left[@]}")
}

# find_tokens: the IDs of the operator's API tokens, by their names, into
# TOKEN_IDS (for "down", which runs in another process than the install).
find_tokens() {
  local id
  for id in $(admin_api GET '/api-tokens?limit=200' 2>/dev/null | python3 -c '
import json, sys
names = set(sys.argv[1:])
print("\n".join(t["id"] for t in json.load(sys.stdin)["items"] if t.get("name") in names))' "${TOKEN_NAMES[@]}" 2>/dev/null); do
    TOKEN_IDS+=("$id")
  done
}

# cleanup_operator: after a failure, leaves the installation as
# k3d-install.sh left it as far as possible, so the later steps of the job
# (feature tour, backup and restore drill) run on a clean install. Every
# step is best-effort.
cleanup_operator() {
  (( OP_STARTED )) || return 0
  set +e
  log "cleanup after the failure (best effort)"
  local kinds=(applications.zeroray.io accesspolicies.zeroray.io raygroups.zeroray.io) ns k r id coll
  # Ingresses first: as long as one exists, the operator recreates the
  # Applications it generates from it.
  for ns in "$TEAM_A" "$TEAM_B"; do
    "$KUBECTL" -n "$ns" delete ingresses -l app.kubernetes.io/part-of=k3d-operator --wait=true --timeout=45s >/dev/null 2>&1
  done
  "$KUBECTL" -n "$EX_NS" delete ingresses --all --wait=true --timeout=45s >/dev/null 2>&1
  "$KUBECTL" delete zerorayingressparameters.zeroray.io "$ING_PARAMS" --ignore-not-found >/dev/null 2>&1
  "$KUBECTL" label namespace "$TEAM_A" "$ING_LABEL-" >/dev/null 2>&1
  "$KUBECTL" -n "$TEAM_A" delete service "$ING_SVC" --ignore-not-found >/dev/null 2>&1
  # With the operator running, deleting the objects deletes their resources.
  for ns in "$TEAM_A" "$TEAM_B" "$EX_NS"; do
    for k in "${kinds[@]}"; do
      "$KUBECTL" -n "$ns" delete "$k" --all --wait=true --timeout=45s >/dev/null 2>&1
    done
  done
  "$KUBECTL" delete clusteraccesspolicies.zeroray.io operator-e2e-operations web-operations --ignore-not-found --wait=true --timeout=45s >/dev/null 2>&1
  # Objects still there: the operator is gone or stuck; drop the finalizer.
  for ns in "$TEAM_A" "$TEAM_B" "$EX_NS"; do
    for k in "${kinds[@]}"; do
      for r in $("$KUBECTL" -n "$ns" get "$k" -o name 2>/dev/null); do
        log "removing the finalizer of $r in $ns"
        "$KUBECTL" -n "$ns" patch "$r" --type merge -p '{"metadata":{"finalizers":null}}' >/dev/null 2>&1
      done
    done
  done
  for r in operator-e2e-operations web-operations; do
    if "$KUBECTL" get clusteraccesspolicies.zeroray.io "$r" >/dev/null 2>&1; then
      "$KUBECTL" patch clusteraccesspolicies.zeroray.io "$r" --type merge -p '{"metadata":{"finalizers":null}}' >/dev/null 2>&1
    fi
  done
  "$KUBECTL" label namespace "$TEAM_A" zeroray.io/tenant- >/dev/null 2>&1
  "$KUBECTL" -n "$TEAM_A" delete deployment,service "$RAYS_ECHO" --ignore-not-found >/dev/null 2>&1
  "$KUBECTL" -n "$TEAM_A" delete configmap "$RAYS_CA" --ignore-not-found >/dev/null 2>&1
  # Resources the operator left behind (its marker with this instance). A
  # ray group with rays cannot be deleted: its rays go first.
  if [[ -n "$INSTANCE" ]]; then
    for id in $(admin_api GET "/ray-groups?managed_by_tool=kubernetes-operator&limit=200" 2>/dev/null | python3 -c '
import json, sys
for i in json.load(sys.stdin)["items"]:
    if (i.get("managed_by") or {}).get("id", "").startswith(sys.argv[1] + "/"):
        print(i["id"])' "$INSTANCE" 2>/dev/null); do
      remove_rays "$id" >/dev/null 2>&1
    done
    for coll in applications policies ray-groups; do
      for id in $(admin_api GET "/$coll?managed_by_tool=kubernetes-operator&limit=200" 2>/dev/null | python3 -c '
import json, sys
for i in json.load(sys.stdin)["items"]:
    if (i.get("managed_by") or {}).get("id", "").startswith(sys.argv[1] + "/"):
        print(i["id"])' "$INSTANCE" 2>/dev/null); do
        log "deleting $coll/$id left by the operator"
        admin_delete "/$coll/$id" >/dev/null 2>&1
      done
    done
  fi
  for id in "${DIRECT_RG_IDS[@]}"; do
    admin_delete "/ray-groups/$id" >/dev/null 2>&1
  done
  ( uninstall_operator ) || log "switching the operator off failed"
  "$KUBECTL" delete namespace "$EX_NS" --ignore-not-found --wait=false >/dev/null 2>&1
  (( ${#TOKEN_IDS[@]} )) || find_tokens
  revoke_tokens lenient
}

WORK=$(mktemp -d)
trap 'rc=$?; if (( rc != 0 )); then operator_diagnostics; cleanup_operator; fi; stop_admin_api; rm -rf -- "$WORK"; exit "$rc"' EXIT

"$HELM" status "$RELEASE" --namespace "$RELEASE_NS" >/dev/null 2>&1 \
  || die "no release $RELEASE in $RELEASE_NS; run deploy/ci/k3d-install.sh with KEEP_CLUSTER=1 first"

# json <file> <python expression over d>: prints the value of the expression.
json() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); v=eval(sys.argv[2]); print("" if v is None else v)' "$1" "$2"; }

# cond <kind/name> <namespace|""> <type> <field>: status or reason of a condition.
cond() {
  local ns=()
  [[ -n "$2" ]] && ns=(-n "$2")
  "$KUBECTL" "${ns[@]}" get "$1" -o jsonpath="{.status.conditions[?(@.type==\"$3\")].$4}" 2>/dev/null
}

# wait_cond <kind/name> <namespace|""> <type> <status> [reason]
wait_cond() {
  local i
  for (( i = 0; i < OP_WAIT; i += 3 )); do
    if [[ "$(cond "$1" "$2" "$3" status)" == "$4" && ( -z "${5:-}" || "$(cond "$1" "$2" "$3" reason)" == "$5" ) ]]; then
      return 0
    fi
    sleep 3
  done
  die "$1${2:+ in $2}: condition $3 is $(cond "$1" "$2" "$3" status)/$(cond "$1" "$2" "$3" reason) ($(cond "$1" "$2" "$3" message)), want $4${5:+/$5}"
}

# status_id <kind/name> <namespace|"">
status_id() {
  local ns=()
  [[ -n "$2" ]] && ns=(-n "$2")
  "$KUBECTL" "${ns[@]}" get "$1" -o jsonpath='{.status.id}'
}

# generation <kind/name> <namespace>
generation() { "$KUBECTL" -n "$2" get "$1" -o jsonpath='{.metadata.generation}'; }

# wait_generation <kind/name> <namespace>: Synced and Ready True for the
# object's current metadata.generation (.status.observedGeneration and both
# conditions' observedGeneration).
wait_generation() {
  local gen i t ok
  gen=$(generation "$1" "$2")
  for (( i = 0; i < OP_WAIT; i += 3 )); do
    if [[ "$("$KUBECTL" -n "$2" get "$1" -o jsonpath='{.status.observedGeneration}')" == "$gen" ]]; then
      ok=1
      for t in Synced Ready; do
        [[ "$(cond "$1" "$2" "$t" status)" == True && "$(cond "$1" "$2" "$t" observedGeneration)" == "$gen" ]] || ok=0
      done
      (( ok )) && return 0
    fi
    sleep 3
  done
  die "$1 in $2: not Synced and Ready for generation $gen (Synced $(cond "$1" "$2" Synced status)/$(cond "$1" "$2" Synced reason) at generation $(cond "$1" "$2" Synced observedGeneration): $(cond "$1" "$2" Synced message))"
}

build_operator_image() {
  if [[ "${SKIP_BUILD:-0}" != "1" ]]; then
    log "building zeroray/operator:$IMAGE_TAG"
    docker build -q -f "$ROOT/cmd/operator/Dockerfile" -t "zeroray/operator:$IMAGE_TAG" "$ROOT" >/dev/null
  fi
  # The in-cluster rays of step 7 run the ray image k3d-install.sh built.
  docker image inspect "zeroray/ray:$IMAGE_TAG" >/dev/null 2>&1 \
    || die "no image zeroray/ray:$IMAGE_TAG; run deploy/ci/k3d-install.sh first"
  "$K3D" image import -c "$CLUSTER" --mode "$K3D_IMPORT_MODE" "zeroray/operator:$IMAGE_TAG" "zeroray/ray:$IMAGE_TAG" >/dev/null
}

# create_token <role> <name> <file>: an API token through the Admin API
# (createApiToken, expiry one day), written to a 0600 file.
create_token() {
  local expires; expires=$(date -u -d '+1 day' +%Y-%m-%dT%H:%M:%SZ)
  ( umask 077
    admin_api POST /api-tokens "{\"name\":\"$2\",\"role\":\"$1\",\"expires_at\":\"$expires\"}" > "$WORK/token.json" ) \
    || die "Admin API refused the $1 token: $(cat "$WORK/token.json" 2>/dev/null | head -c 300)"
  ( umask 077; python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["token"], end="")' "$WORK/token.json" > "$3" )
  TOKEN_IDS+=("$(json "$WORK/token.json" 'd["id"]')")
  rm -f "$WORK/token.json"
  [[ -s "$3" ]] || die "no $1 token in the Admin API response"
}

install_operator() {
  log "installing the operator (operator.enabled)"
  OP_STARTED=1
  ( umask 077; "$HELM" get values "$RELEASE" --namespace "$RELEASE_NS" -o yaml > "$WORK/values.yaml" )
  local ns
  for ns in "$TEAM_A" "$TEAM_B" "$EX_NS"; do
    "$KUBECTL" create namespace "$ns" --dry-run=client -o yaml | "$KUBECTL" apply -f - >/dev/null
  done
  # team-a may use the ClusterAccessPolicy below, team-b may not.
  "$KUBECTL" label namespace "$TEAM_A" zeroray.io/tenant=true --overwrite >/dev/null
  "$HELM" upgrade "$RELEASE" "$CHART" --namespace "$RELEASE_NS" -f "$WORK/values.yaml" \
    --set operator.enabled=true --set "operator.instance=$OP_INSTANCE" \
    --set-json "operator.watchNamespaces=[\"$TEAM_A\",\"$TEAM_B\",\"$EX_NS\"]" \
    --set operator.image.repository=zeroray/operator --set "operator.image.tag=$IMAGE_TAG" \
    --set operator.adminApi.ca.configMap=zeroray-admin-ca --set operator.resyncPeriod=1m \
    --set operator.rays.image.repository=zeroray/ray --set "operator.rays.image.tag=$IMAGE_TAG" \
    --set "operator.rays.dataPlaneURL=https://$TUNNEL_HOST" --set operator.rays.pollInterval=5s \
    --set operator.ingress.enabled=true \
    --set-json "operator.rays.networkPolicy.dataPlane={\"ports\":[443,10443],\"to\":[{\"namespaceSelector\":{\"matchLabels\":{\"kubernetes.io/metadata.name\":\"$DP_NS\"}}}]}" \
    --timeout "$TIMEOUT" >/dev/null
  rm -f "$WORK/values.yaml"
  # The Admin API's self-signed certificate (controlplane.tls.selfSigned).
  "$KUBECTL" -n "$CP_NS" get secret zeroray-controlplane-api-tls -o jsonpath='{.data.tls\.crt}' | base64 -d > "$WORK/admin-ca.crt"
  "$KUBECTL" -n "$OP_NS" create configmap zeroray-admin-ca --from-file=ca.crt="$WORK/admin-ca.crt" \
    --dry-run=client -o yaml | "$KUBECTL" apply -f - >/dev/null
  create_token "System Administrator" "${TOKEN_NAMES[0]}" "$WORK/system-token"
  create_token "Policy Administrator" "${TOKEN_NAMES[1]}" "$WORK/policy-token"
  "$KUBECTL" -n "$OP_NS" create secret generic zeroray-operator-system-administrator --from-file=token="$WORK/system-token" \
    --dry-run=client -o yaml | "$KUBECTL" apply -f - >/dev/null
  "$KUBECTL" -n "$OP_NS" create secret generic zeroray-operator-policy-administrator --from-file=token="$WORK/policy-token" \
    --dry-run=client -o yaml | "$KUBECTL" apply -f - >/dev/null
  rm -f "$WORK/system-token" "$WORK/policy-token"
  "$KUBECTL" -n "$OP_NS" rollout status deployment/zeroray-operator --timeout "$TIMEOUT"
  [[ "$(ready_replicas "$OP_NS" deployment/zeroray-operator)" == "2" ]] || die "the operator does not have 2 ready replicas"
  local holder="" i
  for (( i = 0; i < 60; i += 2 )); do
    holder=$("$KUBECTL" -n "$OP_NS" get lease zeroray-operator -o jsonpath='{.spec.holderIdentity}' 2>/dev/null || true)
    [[ -n "$holder" ]] && break
    sleep 2
  done
  [[ -n "$holder" ]] || die "no replica holds the leader election Lease zeroray-operator"
  log "operator ready, leader $holder"
  # The instance name the operator completes with the kube-system UID
  # (ADR-0085 owner decision 3, amendments item 9.3).
  INSTANCE="$OP_INSTANCE-$("$KUBECTL" get namespace kube-system -o jsonpath='{.metadata.uid}')"
}

apply_resources() {
  local idp
  idp=$(admin_api GET /identity-providers | python3 -c 'import json,sys; print(json.load(sys.stdin)["items"][0]["id"])') \
    || die "no identity provider for the policy documents"
  log "applying the custom resources"
  "$KUBECTL" apply -f - >/dev/null <<EOF
apiVersion: zeroray.io/v1alpha1
kind: RayGroup
metadata: {name: web, namespace: $TEAM_A}
spec: {description: Rays of team-a (k3d operator check).}
---
apiVersion: zeroray.io/v1alpha1
kind: RayGroup
metadata: {name: web, namespace: $TEAM_B}
spec: {description: Rays of team-b (k3d operator check).}
---
apiVersion: zeroray.io/v1alpha1
kind: RayGroup
metadata:
  name: retained
  namespace: $TEAM_B
  annotations: {zeroray.io/deletion-policy: Retain}
spec: {description: Kept in ZeroRay when its custom resource is deleted.}
---
apiVersion: zeroray.io/v1alpha1
kind: AccessPolicy
metadata: {name: engineers, namespace: $TEAM_A}
spec:
  kind: policy
  description: Engineers of team A.
  document:
    schema: zeroray.policy/v1
    root: {rule: group, idp: $idp, in: [grp-team-a]}
---
apiVersion: zeroray.io/v1alpha1
kind: ClusterAccessPolicy
metadata: {name: operator-e2e-operations}
spec:
  kind: policy
  allowedNamespaces:
    matchLabels: {zeroray.io/tenant: "true"}
  document:
    schema: zeroray.policy/v1
    root: {rule: group, idp: $idp, in: [grp-ops]}
---
apiVersion: zeroray.io/v1alpha1
kind: Application
metadata: {name: web, namespace: $TEAM_A}
spec:
  name: Operator check web
  description: declared
  slug: op-e2e-web
  protocol: http
  target: {host: web.$TEAM_A.svc.cluster.local, port: 8080}
  rayGroupRef: {name: web}
  policyRef: {name: engineers}
---
apiVersion: zeroray.io/v1alpha1
kind: Application
metadata: {name: ops, namespace: $TEAM_A}
spec:
  name: Operator check ops
  slug: op-e2e-ops
  protocol: http
  target: {host: ops.$TEAM_A.svc.cluster.local, port: 8080}
  rayGroupRef: {name: web}
  policyRef: {kind: ClusterAccessPolicy, name: operator-e2e-operations}
EOF
  wait_cond raygroup.zeroray.io/web "$TEAM_A" Ready True Ready
  wait_cond raygroup.zeroray.io/web "$TEAM_B" Ready True Ready
  wait_cond raygroup.zeroray.io/retained "$TEAM_B" Ready True Ready
  wait_cond accesspolicy.zeroray.io/engineers "$TEAM_A" Ready True Ready
  wait_cond clusteraccesspolicy.zeroray.io/operator-e2e-operations "" Ready True Ready
  wait_cond application.zeroray.io/web "$TEAM_A" Synced True Synced
  wait_cond application.zeroray.io/web "$TEAM_A" Ready True Ready
  wait_cond application.zeroray.io/ops "$TEAM_A" Ready True Ready
}

# check_api <collection> <id> <namespace|""> <Kind> <name>: the resource
# exists with the operator's marker; writes it to $WORK/res.json.
check_api() {
  admin_api GET "/$1/$2" > "$WORK/res.json" || die "Admin API: $1/$2 not found"
  # A cluster-scoped kind has an empty namespace part (decision 6).
  local want="$INSTANCE/$3/$4/$5" tool id
  tool=$(json "$WORK/res.json" '(d.get("managed_by") or {}).get("tool")')
  id=$(json "$WORK/res.json" '(d.get("managed_by") or {}).get("id")')
  [[ "$tool" == kubernetes-operator ]] || die "$1/$2: managed_by.tool is \"$tool\", want kubernetes-operator"
  [[ "$id" == "$want" ]] || die "$1/$2: managed_by.id is \"$id\", want \"$want\""
}

check_resources() {
  log "checking the resources in the Admin API"
  RG_A=$(status_id raygroup.zeroray.io/web "$TEAM_A"); RG_B=$(status_id raygroup.zeroray.io/web "$TEAM_B")
  RG_RETAINED=$(status_id raygroup.zeroray.io/retained "$TEAM_B")
  POL=$(status_id accesspolicy.zeroray.io/engineers "$TEAM_A"); CPOL=$(status_id clusteraccesspolicy.zeroray.io/operator-e2e-operations "")
  APP_WEB=$(status_id application.zeroray.io/web "$TEAM_A"); APP_OPS=$(status_id application.zeroray.io/ops "$TEAM_A")
  check_api ray-groups "$RG_A" "$TEAM_A" RayGroup web
  [[ "$(json "$WORK/res.json" 'd["name"]')" == "$TEAM_A/web" ]] || die "ray group $RG_A: name $(json "$WORK/res.json" 'd["name"]'), want the default $TEAM_A/web"
  check_api ray-groups "$RG_B" "$TEAM_B" RayGroup web
  check_api ray-groups "$RG_RETAINED" "$TEAM_B" RayGroup retained
  check_api policies "$POL" "$TEAM_A" AccessPolicy engineers
  [[ "$(json "$WORK/res.json" 'd["name"]')" == "$TEAM_A/engineers" ]] || die "policy $POL: name is not the default $TEAM_A/engineers"
  check_api policies "$CPOL" "" ClusterAccessPolicy operator-e2e-operations
  check_api applications "$APP_OPS" "$TEAM_A" Application ops
  [[ "$(json "$WORK/res.json" 'd["policy_id"]')" == "$CPOL" ]] || die "application ops: policy_id is not the ClusterAccessPolicy $CPOL"
  check_api applications "$APP_WEB" "$TEAM_A" Application web
  [[ "$(json "$WORK/res.json" 'd["ray_group_id"]')" == "$RG_A" ]] || die "application web: ray_group_id is not $RG_A"
  [[ "$(json "$WORK/res.json" 'd["policy_id"]')" == "$POL" ]] || die "application web: policy_id is not the AccessPolicy $POL"
  [[ "$(json "$WORK/res.json" 'd["description"]')" == declared ]] || die "application web: description is not the declared one"
  [[ "$(admin_api GET "/applications?managed_by_tool=kubernetes-operator&managed_by_id=$(python3 -c 'import sys,urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$INSTANCE/$TEAM_A/Application/web")" \
    | python3 -c 'import json,sys; print(",".join(i["id"] for i in json.load(sys.stdin)["items"]))')" == "$APP_WEB" ]] \
    || die "the managed_by filters do not find exactly application web"
}

check_drift() {
  log "drift: changing application web through the Admin API"
  admin_api GET "/applications/$APP_WEB" > "$WORK/res.json"
  admin_api PATCH "/applications/$APP_WEB" '{"description":"changed outside the cluster"}' application/merge-patch+json \
    "$(json "$WORK/res.json" 'd["etag"]')" >/dev/null || die "Admin API refused the drift change"
  local i
  for (( i = 0; i < OP_WAIT; i += 5 )); do
    admin_api GET "/applications/$APP_WEB" > "$WORK/res.json"
    if [[ "$(json "$WORK/res.json" 'd["description"]')" == declared ]]; then
      log "drift corrected after about ${i}s"
      return 0
    fi
    sleep 5
  done
  die "the operator did not correct the drift of application web within ${OP_WAIT}s"
}

check_guards() {
  log "guards: name squatting and policies the namespace may not use"
  local before
  before=$(admin_api GET '/policies?limit=200' | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["items"]))')
  "$KUBECTL" apply -f - >/dev/null <<EOF
apiVersion: zeroray.io/v1alpha1
kind: AccessPolicy
metadata: {name: squat-other-namespace, namespace: $TEAM_A}
spec:
  name: $TEAM_B/web
  kind: policy
  document: {schema: zeroray.policy/v1, root: {rule: group, idp: 0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a7f, in: [x]}}
---
apiVersion: zeroray.io/v1alpha1
kind: AccessPolicy
metadata: {name: squat-cluster-name, namespace: $TEAM_A}
spec:
  name: operator-e2e-operations
  kind: policy
  document: {schema: zeroray.policy/v1, root: {rule: group, idp: 0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a7f, in: [x]}}
---
apiVersion: zeroray.io/v1alpha1
kind: Application
metadata: {name: ops, namespace: $TEAM_B}
spec:
  name: Operator check ops (team-b)
  slug: op-e2e-ops-b
  protocol: http
  target: {host: ops.$TEAM_B.svc.cluster.local, port: 8080}
  rayGroupRef: {name: web}
  policyRef: {kind: ClusterAccessPolicy, name: operator-e2e-operations}
EOF
  wait_cond accesspolicy.zeroray.io/squat-other-namespace "$TEAM_A" Synced False InvalidSpec
  wait_cond accesspolicy.zeroray.io/squat-cluster-name "$TEAM_A" Synced False InvalidSpec
  wait_cond application.zeroray.io/ops "$TEAM_B" Synced False PolicyNotAllowed
  [[ -z "$(status_id accesspolicy.zeroray.io/squat-other-namespace "$TEAM_A")$(status_id accesspolicy.zeroray.io/squat-cluster-name "$TEAM_A")" ]] \
    || die "a squatting AccessPolicy got a resource ID"
  [[ "$(admin_api GET '/policies?limit=200' | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["items"]))')" == "$before" ]] \
    || die "the squatting AccessPolicies wrote a policy"
  admin_api GET '/applications?limit=200' | python3 -c '
import json, sys
if any(a["slug"] == "op-e2e-ops-b" and a.get("policy_id") for a in json.load(sys.stdin)["items"]):
    sys.exit(1)' || die "team-b got the ClusterAccessPolicy assigned without being admitted"

  log "guards: withdrawn consent clears the existing assignment"
  "$KUBECTL" label namespace "$TEAM_A" zeroray.io/tenant- >/dev/null
  wait_cond application.zeroray.io/ops "$TEAM_A" Synced False PolicyNotAllowed
  admin_api GET "/applications/$APP_OPS" > "$WORK/res.json"
  [[ -z "$(json "$WORK/res.json" 'd.get("policy_id")')" ]] || die "application ops keeps the ClusterAccessPolicy after team-a lost its consent"
  "$KUBECTL" delete -n "$TEAM_A" accesspolicies.zeroray.io squat-other-namespace squat-cluster-name --wait=true --timeout=60s >/dev/null
}

check_updates() {
  log "updates: application web, policy engineers and ray group web of $TEAM_A"
  local g_app g_pol g_rg
  g_app=$(generation application.zeroray.io/web "$TEAM_A")
  g_pol=$(generation accesspolicy.zeroray.io/engineers "$TEAM_A")
  g_rg=$(generation raygroup.zeroray.io/web "$TEAM_A")
  "$KUBECTL" -n "$TEAM_A" patch application.zeroray.io/web --type merge \
    -p '{"spec":{"description":"updated in the cluster"}}' >/dev/null
  "$KUBECTL" -n "$TEAM_A" patch accesspolicy.zeroray.io/engineers --type merge \
    -p '{"spec":{"document":{"root":{"in":["grp-team-a","grp-team-a-leads"]}}}}' >/dev/null
  "$KUBECTL" -n "$TEAM_A" patch raygroup.zeroray.io/web --type merge \
    -p '{"spec":{"description":"Rays of team-a, updated (k3d operator check)."}}' >/dev/null
  (( $(generation application.zeroray.io/web "$TEAM_A") > g_app )) || die "application web: the patch did not change the generation"
  (( $(generation accesspolicy.zeroray.io/engineers "$TEAM_A") > g_pol )) || die "policy engineers: the patch did not change the generation"
  (( $(generation raygroup.zeroray.io/web "$TEAM_A") > g_rg )) || die "ray group web: the patch did not change the generation"
  wait_generation application.zeroray.io/web "$TEAM_A"
  wait_generation accesspolicy.zeroray.io/engineers "$TEAM_A"
  wait_generation raygroup.zeroray.io/web "$TEAM_A"
  check_api applications "$APP_WEB" "$TEAM_A" Application web
  [[ "$(json "$WORK/res.json" 'd["description"]')" == "updated in the cluster" ]] \
    || die "application web: description is \"$(json "$WORK/res.json" 'd["description"]')\", not the updated one"
  [[ "$(json "$WORK/res.json" 'd["policy_id"]')" == "$POL" ]] || die "application web lost its policy $POL with the update"
  check_api policies "$POL" "$TEAM_A" AccessPolicy engineers
  [[ "$(json "$WORK/res.json" '",".join(sorted(d["document"]["root"]["in"]))')" == "grp-team-a,grp-team-a-leads" ]] \
    || die "policy engineers: document groups are $(json "$WORK/res.json" 'd["document"]["root"]["in"]'), not the updated ones"
  check_api ray-groups "$RG_A" "$TEAM_A" RayGroup web
  [[ "$(json "$WORK/res.json" 'd["description"]')" == "Rays of team-a, updated (k3d operator check)." ]] \
    || die "ray group web: description is not the updated one"
  log "updates written, observedGeneration current"
}

# check_unchanged_rg <id> <description> <marker tool|"">: the ray group
# exists with this description and marker tool (empty: no marker).
check_unchanged_rg() {
  admin_api GET "/ray-groups/$1" > "$WORK/res.json" || die "ray group $1 is gone"
  [[ "$(json "$WORK/res.json" 'd.get("description")')" == "$2" ]] \
    || die "ray group $1: description is \"$(json "$WORK/res.json" 'd.get("description")')\", want \"$2\" (written despite the conflict)"
  [[ "$(json "$WORK/res.json" '(d.get("managed_by") or {}).get("tool")')" == "$3" ]] \
    || die "ray group $1: marker is $(json "$WORK/res.json" 'd.get("managed_by")'), want tool \"$3\""
}

# admin_delete <path>: DELETE with If-Match from a fresh GET, as the Admin API
# requires for applications, policies and ray groups (428 without it).
admin_delete() {
  local etag
  etag=$(admin_api GET "$1" | python3 -c 'import json,sys; print(json.load(sys.stdin)["etag"])') || return 1
  [[ -n "$etag" ]] || return 1
  # No body: admin_api adds If-Match only together with a body.
  curl -sS --fail-with-body --max-time "${ADMIN_API_MAX_TIME:-30}" --cacert "$WORK/controlplane-ca.crt" \
    -H "@$WORK/admin-auth.header" -H "If-Match: $etag" -X DELETE \
    "https://localhost:$ADMIN_LOCAL_PORT/api/admin/v1$1"
}

check_ownership() {
  log "ownership: zeroray.io/adopt-id naming an unmarked resource that the configuration does not list"
  local direct handover
  admin_api POST /ray-groups '{"name":"k3d-operator-unmarked","description":"Created directly (k3d operator check)."}' > "$WORK/res.json" \
    || die "Admin API refused the unmarked ray group: $(head -c 300 "$WORK/res.json")"
  direct=$(json "$WORK/res.json" 'd["id"]')
  DIRECT_RG_IDS+=("$direct")
  "$KUBECTL" apply -f - >/dev/null <<EOF
apiVersion: zeroray.io/v1alpha1
kind: RayGroup
metadata:
  name: adopt-unlisted
  namespace: $TEAM_B
  annotations: {zeroray.io/adopt-id: "$direct"}
spec: {description: Must not be written.}
EOF
  wait_cond raygroup.zeroray.io/adopt-unlisted "$TEAM_B" Synced False OwnershipConflict
  [[ -z "$(status_id raygroup.zeroray.io/adopt-unlisted "$TEAM_B")" ]] || die "ray group adopt-unlisted recorded a resource ID"
  check_unchanged_rg "$direct" "Created directly (k3d operator check)." ""
  "$KUBECTL" -n "$TEAM_B" delete raygroup.zeroray.io/adopt-unlisted --wait=true --timeout=60s >/dev/null
  check_unchanged_rg "$direct" "Created directly (k3d operator check)." ""
  admin_delete "/ray-groups/$direct" >/dev/null || die "cannot remove the unmarked ray group $direct"

  log "ownership: a resource that another tool's marker took over"
  "$KUBECTL" apply -f - >/dev/null <<EOF
apiVersion: zeroray.io/v1alpha1
kind: RayGroup
metadata: {name: handover, namespace: $TEAM_B}
spec: {description: Handed over (k3d operator check).}
EOF
  wait_cond raygroup.zeroray.io/handover "$TEAM_B" Ready True Ready
  handover=$(status_id raygroup.zeroray.io/handover "$TEAM_B")
  check_api ray-groups "$handover" "$TEAM_B" RayGroup handover
  admin_api PATCH "/ray-groups/$handover" '{"managed_by":{"tool":"k3d-check","id":"elsewhere/handover"}}' \
    application/merge-patch+json "$(json "$WORK/res.json" 'd["etag"]')" >/dev/null || die "Admin API refused the marker change"
  DIRECT_RG_IDS+=("$handover")
  "$KUBECTL" -n "$TEAM_B" patch raygroup.zeroray.io/handover --type merge \
    -p '{"spec":{"description":"Must not be written."}}' >/dev/null
  wait_cond raygroup.zeroray.io/handover "$TEAM_B" Synced False OwnershipConflict
  check_unchanged_rg "$handover" "Handed over (k3d operator check)." k3d-check
  # Deleting the custom resource releases the resource instead of deleting it.
  "$KUBECTL" -n "$TEAM_B" delete raygroup.zeroray.io/handover --wait=true --timeout=60s >/dev/null
  check_unchanged_rg "$handover" "Handed over (k3d operator check)." k3d-check
  admin_delete "/ray-groups/$handover" >/dev/null || die "cannot remove the handed-over ray group $handover"
  DIRECT_RG_IDS=()
  log "ownership conflicts reported; nothing written, marked or deleted"
}

# gone <collection> <id>: the Admin API answers 404.
gone() {
  local code
  code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 30 --cacert "$WORK/controlplane-ca.crt" \
    -H "@$WORK/admin-auth.header" "https://localhost:$ADMIN_LOCAL_PORT/api/admin/v1/$1/$2")
  [[ "$code" == 404 ]]
}

check_delete() {
  log "deleting the custom resources"
  "$KUBECTL" delete applications.zeroray.io --all -n "$TEAM_A" --wait=true --timeout=180s >/dev/null
  "$KUBECTL" delete applications.zeroray.io --all -n "$TEAM_B" --wait=true --timeout=180s >/dev/null
  "$KUBECTL" delete accesspolicies.zeroray.io,raygroups.zeroray.io --all -n "$TEAM_A" --wait=true --timeout=180s >/dev/null
  "$KUBECTL" delete accesspolicies.zeroray.io,raygroups.zeroray.io --all -n "$TEAM_B" --wait=true --timeout=180s >/dev/null
  "$KUBECTL" delete clusteraccesspolicies.zeroray.io operator-e2e-operations --wait=true --timeout=180s >/dev/null
  local pair
  for pair in "applications $APP_WEB" "applications $APP_OPS" "ray-groups $RG_A" "ray-groups $RG_B" "policies $POL" "policies $CPOL"; do
    # shellcheck disable=SC2086 # two words on purpose
    gone $pair || die "Admin API still has $pair after its custom resource was deleted"
  done
  admin_api GET '/applications?limit=200' | python3 -c '
import json, sys
if any(a["slug"] == "op-e2e-ops-b" for a in json.load(sys.stdin)["items"]):
    sys.exit(1)' || die "an application op-e2e-ops-b is left in the Admin API"
  admin_api GET "/ray-groups/$RG_RETAINED" > "$WORK/res.json" || die "the ray group with deletion policy Retain was deleted"
  [[ -z "$(json "$WORK/res.json" 'd.get("managed_by")')" ]] || die "the retained ray group still carries a marker"
  admin_delete "/ray-groups/$RG_RETAINED" >/dev/null || die "cannot remove the retained ray group"
  log "deleted: nothing of the operator's resources is left; the retained ray group stayed without a marker"
}

# remove_rays <ray group ID>: revokes and deletes every ray of the group
# (cleanup after a failure; the operator does this itself).
remove_rays() {
  local id
  for id in $(admin_api GET "/rays?ray_group_id=$1&limit=200" | python3 -c 'import json,sys; print("\n".join(i["id"] for i in json.load(sys.stdin)["items"]))'); do
    admin_api POST "/rays/$id:revoke" '{"reason":"k3d-operator cleanup"}' >/dev/null 2>&1 || true
    admin_delete "/rays/$id" >/dev/null 2>&1 || true
  done
}

# ray_records <file>: writes status.rays of the RayGroup as JSON.
ray_records() {
  "$KUBECTL" -n "$TEAM_A" get "raygroup.zeroray.io/$RAYS_RG" -o json \
    | python3 -c 'import json,sys; print(json.dumps((json.load(sys.stdin).get("status") or {}).get("rays") or []))' > "$1"
}

# ray_of <ordinal>: the ray ID that status.rays records for the ordinal.
ray_of() {
  ray_records "$WORK/records.json"
  python3 -c 'import json,sys; print(next((r.get("rayID", "") for r in json.load(open(sys.argv[1])) if r.get("ordinal") == int(sys.argv[2])), ""))' \
    "$WORK/records.json" "$1"
}

# wait_rays_online <count>: status.rays lists exactly the ordinals 0 to
# count-1, each online with a ray ID, and the Admin API has exactly these
# unrevoked rays in the group, online, each with its pod's name as host name.
wait_rays_online() {
  local i
  for (( i = 0; i < OP_WAIT; i += 5 )); do
    ray_records "$WORK/records.json"
    admin_api GET "/rays?ray_group_id=$RAYS_RG_ID&limit=200" > "$WORK/rays.json" || true
    if python3 - "$WORK/records.json" "$WORK/rays.json" "$1" "$RAYS_RG" <<'PY'
import json, sys
records = json.load(open(sys.argv[1]))
try:
    items = json.load(open(sys.argv[2])).get("items", [])
except ValueError:
    sys.exit(1)
rays = {r["id"]: r for r in items if not r.get("revoked_at")}
n, rg = int(sys.argv[3]), sys.argv[4]
ok = sorted(r.get("ordinal") for r in records) == list(range(n)) and len(rays) == n
for r in records:
    ray = rays.get(r.get("rayID", ""))
    ok = ok and r.get("state") == "online" and ray is not None and ray.get("state") == "online" \
        and ray.get("hostname") == f"{rg}-ray-{r['ordinal']}"
sys.exit(0 if ok else 1)
PY
    then
      return 0
    fi
    sleep 5
  done
  log "status.rays: $(cat "$WORK/records.json")"
  log "Admin API rays: $(python3 -c 'import json,sys; print([(r["id"], r.get("hostname"), r.get("state")) for r in json.load(open(sys.argv[1])).get("items", [])])' "$WORK/rays.json" 2>/dev/null)"
  die "RayGroup $RAYS_RG: not exactly $1 in-cluster rays online within ${OP_WAIT}s"
}

# no_token_leak: no enrollment token value appears in the RayGroup, the
# Events of team-a or the operator's log. Run while tokens are still in the
# enrollment Secret; the values are compared here and never printed. The
# public <pod>.ca-fingerprints keys of a pinned group (ADR-0094) are not
# tokens and are left out.
no_token_leak() {
  "$KUBECTL" -n "$TEAM_A" get "raygroup.zeroray.io/$RAYS_RG" -o yaml > "$WORK/leak.txt"
  "$KUBECTL" -n "$TEAM_A" get events -o yaml >> "$WORK/leak.txt"
  "$KUBECTL" -n "$OP_NS" logs -l app.kubernetes.io/name=zeroray-operator --all-containers --tail=-1 >> "$WORK/leak.txt" 2>/dev/null || true
  "$KUBECTL" -n "$TEAM_A" get secret "$RAYS_RG-ray-enrollment" -o json > "$WORK/enrollment.json" 2>/dev/null || echo '{}' > "$WORK/enrollment.json"
  if ! python3 - "$WORK/enrollment.json" "$WORK/leak.txt" <<'PY'
import base64, json, sys
data = json.load(open(sys.argv[1])).get("data") or {}
text = open(sys.argv[2], errors="replace").read()
values = [base64.b64decode(v).decode(errors="replace").strip() for k, v in data.items() if not k.endswith(".ca-fingerprints")]
sys.exit(1 if any(v and v in text for v in values) else 0)
PY
  then
    rm -f "$WORK/enrollment.json" "$WORK/leak.txt"
    die "an enrollment token appears in the RayGroup, an Event or the operator's log"
  fi
  rm -f "$WORK/enrollment.json" "$WORK/leak.txt"
}

# wait_k8s_gone <kind/name>: the object in team-a is gone within 120 s
# (kubectl wait --for=delete fails on some versions when it never existed).
wait_k8s_gone() {
  local i
  for (( i = 0; i < 120; i += 3 )); do
    [[ -z "$("$KUBECTL" -n "$TEAM_A" get "$1" --ignore-not-found -o name 2>/dev/null)" ]] && return 0
    sleep 3
  done
  return 1
}

# ingress_object <namespace> <name> <host> <path> [policy]: an Ingress of
# class zeroray with one rule to the named port of the echo Service.
ingress_object() {
  cat <<EOF
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: $2
  namespace: $1
  labels: {app.kubernetes.io/part-of: k3d-operator}
  annotations: {${5:+zeroray.io/policy: $5, }zeroray.io/description: Published by the Ingress adapter (k3d operator check).}
spec:
  ingressClassName: zeroray
  rules:
    - host: $3
      http:
        paths:
          - path: $4
            pathType: Prefix
            backend: {service: {name: $ING_SVC, port: {name: http}}}
---
EOF
}

# app_with_slug <slug>: prints the IDs of the Admin API applications with
# this slug, or nothing; fails when the Admin API cannot be read. The list
# has no slug filter, so every page is read.
app_with_slug() {
  local cursor="" ids="" page
  while :; do
    page=$(admin_api GET "/applications?limit=200${cursor:+&cursor=$cursor}") || return 1
    ids+=$(python3 -c '
import json, sys
print(",".join(a["id"] for a in json.loads(sys.argv[2])["items"] if a["slug"] == sys.argv[1]), end="")' "$1" "$page") || return 1
    cursor=$(python3 -c '
import json, sys, urllib.parse
print(urllib.parse.quote(json.loads(sys.argv[1]).get("next_cursor") or "", safe=""))' "$page") || return 1
    [[ -n "$cursor" ]] || break
  done
  printf '%s\n' "$ids"
}

# wait_rejected <namespace> <ingress> <reason>: a Warning Event with this
# reason regards the Ingress, which has no generated Application and no
# status address.
wait_rejected() {
  local i reasons=""
  for (( i = 0; i < OP_WAIT; i += 3 )); do
    reasons=$("$KUBECTL" -n "$1" get events --field-selector "involvedObject.kind=Ingress,involvedObject.name=$2,type=Warning" \
      -o jsonpath='{range .items[*]}{.reason}{"\n"}{end}' 2>/dev/null || true)
    grep -qx "$3" <<<"$reasons" && break
    sleep 3
  done
  grep -qx "$3" <<<"$reasons" || die "Ingress $2 in $1: no Warning Event $3 within ${OP_WAIT}s (reasons: ${reasons//$'\n'/ })"
  local generated
  generated=$("$KUBECTL" -n "$1" get applications.zeroray.io -l "zeroray.io/ingress=$2" -o name) \
    || die "Ingress $2 in $1: listing its generated Applications failed"
  [[ -z "$generated" ]] || die "Ingress $2 in $1 was rejected ($3) but has a generated Application: $generated"
  [[ -z "$("$KUBECTL" -n "$1" get ingress "$2" -o jsonpath='{.status.loadBalancer.ingress}')" ]] \
    || die "Ingress $2 in $1 was rejected ($3) but reports an address"
  log "ingress: $2 in $1 rejected with $3"
}

# ingress_hostname <name>: the first status address of the Ingress in team-a.
ingress_hostname() {
  "$KUBECTL" -n "$TEAM_A" get ingress "$1" -o jsonpath='{.status.loadBalancer.ingress[0].hostname}'
}

# check_ingress: the Ingress adapter (ADR-0085 decision 11, issue #315,
# FR-ADM-09, FR-ACC-02) on the in-cluster rays of step 7: the accepted
# Ingress carries flow A, the rejected ones publish nothing.
check_ingress() {
  local base host app gen i slug ids
  base=$(admin_api GET /settings | python3 -c 'import json,sys; print((json.load(sys.stdin).get("base_domain") or "").rstrip(".").lower())') \
    || die "cannot read the settings"
  [[ -n "$base" ]] || die "the settings have no base_domain, which the Ingress adapter needs"
  host="$ING_SLUG.$base"
  gen="$ING_NAME-$ING_SLUG"
  log "ingress: IngressClass zeroray, Ingress $ING_NAME with host $host"
  [[ "$("$KUBECTL" get ingressclass zeroray -o jsonpath='{.spec.controller}')" == zeroray.io/ingress-controller ]] \
    || die "the chart did not create the IngressClass zeroray of the controller zeroray.io/ingress-controller"
  "$KUBECTL" label namespace "$TEAM_A" "$ING_LABEL=true" --overwrite >/dev/null
  {
    cat <<EOF
apiVersion: zeroray.io/v1alpha1
kind: ZeroRayIngressParameters
metadata: {name: $ING_PARAMS}
spec:
  allowedNamespaces:
    matchLabels: {$ING_LABEL: "true"}
  defaultRayGroupRef: {name: $RAYS_RG}
  statusHostname: $TUNNEL_HOST
---
apiVersion: v1
kind: Service
metadata: {name: $ING_SVC, namespace: $TEAM_A}
spec:
  selector: {app: $RAYS_ECHO}
  ports: [{name: http, port: 80, targetPort: 8080}]
---
EOF
    ingress_object "$TEAM_A" "$ING_NAME" "$host" / rays-users
  } | "$KUBECTL" apply -f - >/dev/null

  for (( i = 0; i < OP_WAIT; i += 3 )); do
    [[ -n "$("$KUBECTL" -n "$TEAM_A" get "application.zeroray.io/$gen" --ignore-not-found -o name 2>/dev/null)" ]] && break
    sleep 3
  done
  wait_cond "application.zeroray.io/$gen" "$TEAM_A" Ready True Ready
  [[ "$("$KUBECTL" -n "$TEAM_A" get "application.zeroray.io/$gen" -o jsonpath='{.metadata.ownerReferences[?(@.controller==true)].kind}/{.metadata.ownerReferences[?(@.controller==true)].name}')" == "Ingress/$ING_NAME" ]] \
    || die "Application $gen is not controlled by Ingress $ING_NAME"
  app=$(status_id "application.zeroray.io/$gen" "$TEAM_A")
  check_api applications "$app" "$TEAM_A" Application "$gen"
  [[ "$(json "$WORK/res.json" 'd["slug"]')" == "$ING_SLUG" ]] || die "application $gen: slug is not $ING_SLUG"
  [[ "$(json "$WORK/res.json" 'd["ray_group_id"]')" == "$RAYS_RG_ID" ]] || die "application $gen: ray_group_id is not the default ray group $RAYS_RG_ID"
  [[ "$(json "$WORK/res.json" 'd["policy_id"]')" == "$(status_id accesspolicy.zeroray.io/rays-users "$TEAM_A")" ]] \
    || die "application $gen: policy_id is not the AccessPolicy rays-users of zeroray.io/policy"
  [[ "$(json "$WORK/res.json" 'd["target"]["host"]'):$(json "$WORK/res.json" 'd["target"]["port"]')" == "$ING_SVC.$TEAM_A.svc.cluster.local:80" ]] \
    || die "application $gen: target is not the named port of Service $ING_SVC"
  for (( i = 0; i < OP_WAIT; i += 3 )); do
    [[ "$(ingress_hostname "$ING_NAME")" == "$TUNNEL_HOST" ]] && break
    sleep 3
  done
  [[ "$(ingress_hostname "$ING_NAME")" == "$TUNNEL_HOST" ]] || die "Ingress $ING_NAME does not report the statusHostname $TUNNEL_HOST"
  log "ingress: flow A through application $gen (deploy/ci/operatorflow)"
  # shellcheck disable=SC1090 # the settings file k3d-install.sh wrote
  ( set -a; . "$E2E_ENV_FILE"; set +a
    cd "$ROOT" && go run ./deploy/ci/operatorflow -app "$app" -slug "$ING_SLUG" -expect "ZeroRay tour kit echo" ) \
    || die "flow A through the Ingress $ING_NAME failed"

  log "ingress: guards (another host, another path, no policy, a namespace that is not admitted)"
  {
    ingress_object "$TEAM_A" other-host "op-e2e-ing-host.not-$base" / rays-users
    ingress_object "$TEAM_A" other-path "op-e2e-ing-path.$base" /api rays-users
    ingress_object "$TEAM_A" no-policy "op-e2e-ing-nopol.$base" /
    ingress_object "$TEAM_B" not-admitted "op-e2e-ing-ns.$base" / rays-users
  } | "$KUBECTL" apply -f - >/dev/null
  wait_rejected "$TEAM_A" other-host RejectedHost
  wait_rejected "$TEAM_A" other-path RejectedPath
  wait_rejected "$TEAM_A" no-policy RejectedPolicy
  wait_rejected "$TEAM_B" not-admitted RejectedNamespace
  for slug in op-e2e-ing-host op-e2e-ing-path op-e2e-ing-nopol op-e2e-ing-ns; do
    ids=$(app_with_slug "$slug") || die "Admin API: listing applications failed"
    [[ -z "$ids" ]] || die "a rejected Ingress published application $slug ($ids)"
  done

  log "ingress: deleting the Ingresses"
  "$KUBECTL" -n "$TEAM_A" delete ingresses -l app.kubernetes.io/part-of=k3d-operator --wait=true --timeout=60s >/dev/null
  "$KUBECTL" -n "$TEAM_B" delete ingresses -l app.kubernetes.io/part-of=k3d-operator --wait=true --timeout=60s >/dev/null
  # Garbage collection deletes the generated Application; its finalizer
  # deletes the application in the Admin API first.
  wait_k8s_gone "application.zeroray.io/$gen" || die "Application $gen is still there after its Ingress was deleted"
  for (( i = 0; i < OP_WAIT; i += 3 )); do
    gone applications "$app" && break
    sleep 3
  done
  gone applications "$app" || die "application $app is still in the Admin API after its Ingress was deleted"
  "$KUBECTL" delete zerorayingressparameters.zeroray.io "$ING_PARAMS" >/dev/null
  "$KUBECTL" -n "$TEAM_A" delete service "$ING_SVC" >/dev/null
  "$KUBECTL" label namespace "$TEAM_A" "$ING_LABEL-" >/dev/null
  log "ingress: published through the in-cluster rays; the rejected Ingresses published nothing; nothing left"
}

check_in_cluster_rays() {
  if [[ "${TOUR_KIT:-1}" != "1" ]]; then
    log "in-cluster rays: skipped, the echo target needs the tour kit image (TOUR_KIT=1)"
    return 0
  fi
  [[ -n "${E2E_ENV_FILE:-}" && -s "$E2E_ENV_FILE" ]] || die "flow A needs E2E_ENV_FILE from deploy/ci/k3d-install.sh"
  log "in-cluster rays: RayGroup $RAYS_RG with spec.rays (replicas 2)"
  if [[ -z "$("$KUBECTL" -n kube-system get configmap coredns-custom -o jsonpath='{.data.zeroray-tunnel\.override}' 2>/dev/null)" ]]; then
    configure_cluster_dns
  fi
  local idp group
  idp=$(admin_api GET /identity-providers | python3 -c 'import json,sys; print(json.load(sys.stdin)["items"][0]["id"])') \
    || die "no identity provider for the policy document"
  group=$(sed -n 's/^ZERORAY_E2E_ALLOWED_GROUP=//p' "$E2E_ENV_FILE" | tail -n 1)
  group=${group:-engineering}
  export_dataplane_ca "$WORK/dataplane-ca.crt"
  "$KUBECTL" -n "$TEAM_A" create configmap "$RAYS_CA" --from-file=ca.crt="$WORK/dataplane-ca.crt" \
    --dry-run=client -o yaml | "$KUBECTL" apply -f - >/dev/null
  "$KUBECTL" apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: $RAYS_ECHO, namespace: $TEAM_A, labels: {app: $RAYS_ECHO}}
spec:
  replicas: 1
  selector: {matchLabels: {app: $RAYS_ECHO}}
  template:
    metadata: {labels: {app: $RAYS_ECHO}}
    spec:
      securityContext: {runAsNonRoot: true, runAsUser: 65532, seccompProfile: {type: RuntimeDefault}}
      containers:
        - name: echo
          image: zeroray/tourkit:$IMAGE_TAG
          imagePullPolicy: Never
          args: ["echo", "-http", ":8080", "-https", ""]
          ports: [{containerPort: 8080}]
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ["ALL"]}}
---
apiVersion: v1
kind: Service
metadata: {name: $RAYS_ECHO, namespace: $TEAM_A}
spec:
  selector: {app: $RAYS_ECHO}
  ports: [{port: 8080, targetPort: 8080}]
---
apiVersion: zeroray.io/v1alpha1
kind: RayGroup
metadata: {name: $RAYS_RG, namespace: $TEAM_A}
spec:
  description: In-cluster rays of team-a (k3d operator check).
  rays:
    replicas: 2
    imagePullPolicy: Never
    dataPlaneCA: {configMapKeyRef: {name: $RAYS_CA, key: ca.crt}}
    resources:
      requests: {cpu: 20m, memory: 64Mi}
---
apiVersion: zeroray.io/v1alpha1
kind: AccessPolicy
metadata: {name: rays-users, namespace: $TEAM_A}
spec:
  kind: policy
  description: Users of the echo target behind the in-cluster rays.
  document:
    schema: zeroray.policy/v1
    root: {rule: group, idp: $idp, in: [$group]}
---
apiVersion: zeroray.io/v1alpha1
kind: Application
metadata: {name: rays-echo, namespace: $TEAM_A}
spec:
  name: Operator check in-cluster rays
  slug: $RAYS_SLUG
  protocol: http
  target: {host: $RAYS_ECHO.$TEAM_A.svc.cluster.local, port: 8080}
  rayGroupRef: {name: $RAYS_RG}
  policyRef: {name: rays-users}
EOF
  "$KUBECTL" -n "$TEAM_A" rollout status "deployment/$RAYS_ECHO" --timeout "$TIMEOUT" >/dev/null \
    || die "the echo target did not start"
  wait_cond "raygroup.zeroray.io/$RAYS_RG" "$TEAM_A" Synced True Synced
  RAYS_RG_ID=$(status_id "raygroup.zeroray.io/$RAYS_RG" "$TEAM_A")
  check_api ray-groups "$RAYS_RG_ID" "$TEAM_A" RayGroup "$RAYS_RG"
  local obj
  for obj in "statefulset/$RAYS_RG-ray" "service/$RAYS_RG-ray" "secret/$RAYS_RG-ray-enrollment" "networkpolicy/$RAYS_RG-ray"; do
    [[ "$("$KUBECTL" -n "$TEAM_A" get "$obj" -o jsonpath='{.metadata.ownerReferences[0].kind}' 2>/dev/null)" == RayGroup ]] \
      || die "$obj in $TEAM_A is missing or not owned by the RayGroup"
  done
  wait_rays_online 2
  wait_cond "raygroup.zeroray.io/$RAYS_RG" "$TEAM_A" Ready True Ready
  log "in-cluster rays: two rays online, their host names are the pod names"
  # Used tokens are gone: every token key of the enrollment Secret is empty
  # (<pod>, and <pod>.token once the group is pinned to its token's CA
  # fingerprints, whose public <pod>.ca-fingerprints keys stay; ADR-0094),
  # no other key exists, and the group has no active enrollment token left.
  local bad
  bad=$("$KUBECTL" -n "$TEAM_A" get secret "$RAYS_RG-ray-enrollment" -o json | python3 -c '
import json, re, sys
pod = re.escape(sys.argv[1]) + r"-ray-[0-9]+"
for k, v in sorted((json.load(sys.stdin).get("data") or {}).items()):
    if re.fullmatch(pod + r"\.ca-fingerprints", k):
        continue
    if not re.fullmatch(pod + r"(\.token)?", k):
        print("unexpected key " + k)
    elif v:
        print("token in " + k)' "$RAYS_RG") || die "cannot read the enrollment Secret"
  [[ -z "$bad" ]] || die "the enrollment Secret still holds a token after both rays enrolled: ${bad//$'\n'/, }"
  [[ -z "$(admin_api GET "/enrollment-tokens?ray_group_id=$RAYS_RG_ID&state=active&limit=200" | python3 -c '
import json, sys
print(",".join(t["id"] for t in json.load(sys.stdin)["items"]))')" ]] \
    || die "active enrollment tokens are left for ray group $RAYS_RG_ID after both rays enrolled"
  no_token_leak

  wait_cond application.zeroray.io/rays-echo "$TEAM_A" Ready True Ready
  local app; app=$(status_id application.zeroray.io/rays-echo "$TEAM_A")
  check_api applications "$app" "$TEAM_A" Application rays-echo
  [[ "$(json "$WORK/res.json" 'd["ray_group_id"]')" == "$RAYS_RG_ID" ]] || die "application rays-echo: ray_group_id is not $RAYS_RG_ID"
  log "in-cluster rays: flow A through application rays-echo (deploy/ci/operatorflow)"
  # shellcheck disable=SC1090 # the settings file k3d-install.sh wrote
  ( set -a; . "$E2E_ENV_FILE"; set +a
    # The application does not inject identity headers, so the default
    # expectation (X-Zeroray-User) cannot appear: look for the echo title.
    cd "$ROOT" && go run ./deploy/ci/operatorflow -app "$app" -slug "$RAYS_SLUG" -expect "ZeroRay tour kit echo" ) \
    || die "flow A through the in-cluster rays failed"

  check_ingress

  log "in-cluster rays: scaling to 1"
  local removed i state
  removed=$(ray_of 1)
  [[ -n "$removed" ]] || die "status.rays records no ray for ordinal 1"
  "$KUBECTL" -n "$TEAM_A" patch "raygroup.zeroray.io/$RAYS_RG" --type merge -p '{"spec":{"rays":{"replicas":1}}}' >/dev/null
  wait_rays_online 1
  for (( i = 0; i < OP_WAIT; i += 3 )); do
    if gone rays "$removed"; then state=deleted; break; fi
    state=$(admin_api GET "/rays/$removed" | python3 -c 'import json,sys; d=json.load(sys.stdin); print("revoked" if d.get("revoked_at") else d.get("state"))' 2>/dev/null || true)
    [[ "$state" == revoked ]] && break
    sleep 3
  done
  [[ "$state" == deleted || "$state" == revoked ]] || die "ray $removed of ordinal 1 is $state after the scale-down, want revoked or deleted"
  wait_k8s_gone "pod/$RAYS_RG-ray-1" || die "pod $RAYS_RG-ray-1 is still there after the scale-down"
  # Only ordinal 0's keys are left: <pod>, plus <pod>.token and
  # <pod>.ca-fingerprints once the group is pinned (ADR-0094), all or none.
  local keys
  keys=$("$KUBECTL" -n "$TEAM_A" get secret "$RAYS_RG-ray-enrollment" -o json \
    | python3 -c 'import json,sys; print(",".join(sorted((json.load(sys.stdin).get("data") or {}).keys())))') \
    || die "cannot read the enrollment Secret"
  case "$keys" in
    "$RAYS_RG-ray-0" | "$RAYS_RG-ray-0,$RAYS_RG-ray-0.ca-fingerprints,$RAYS_RG-ray-0.token") ;;
    *) die "the enrollment Secret keeps the key of a removed ordinal or lacks one of ordinal 0 (keys: ${keys:-none})" ;;
  esac
  log "in-cluster rays: ray $removed of ordinal 1 $state, one ray online"

  log "in-cluster rays: deleting the custom resources"
  local last; last=$(ray_of 0)
  "$KUBECTL" -n "$TEAM_A" delete application.zeroray.io/rays-echo --wait=true --timeout=180s >/dev/null
  "$KUBECTL" -n "$TEAM_A" delete accesspolicy.zeroray.io/rays-users "raygroup.zeroray.io/$RAYS_RG" --wait=true --timeout=180s >/dev/null
  gone applications "$app" || die "application $app is still in the Admin API after its Application was deleted"
  gone ray-groups "$RAYS_RG_ID" || die "ray group $RAYS_RG_ID is still in the Admin API after its RayGroup was deleted"
  gone rays "$last" || die "ray $last is still in the Admin API after its RayGroup was deleted"
  for obj in "statefulset/$RAYS_RG-ray" "service/$RAYS_RG-ray" "secret/$RAYS_RG-ray-enrollment" "networkpolicy/$RAYS_RG-ray" "pvc/state-$RAYS_RG-ray-0" "pvc/state-$RAYS_RG-ray-1"; do
    wait_k8s_gone "$obj" || die "$obj in $TEAM_A is still there after its RayGroup was deleted"
  done
  "$KUBECTL" -n "$TEAM_A" delete deployment,service "$RAYS_ECHO" --wait=true --timeout=120s >/dev/null
  "$KUBECTL" -n "$TEAM_A" delete configmap "$RAYS_CA" >/dev/null
  RAYS_RG_ID=""
  log "in-cluster rays: every ray revoked and deleted, the ray group gone, nothing left in $TEAM_A"
}

# render_examples <dir>: the examples of deploy/kubernetes/operator with
# the sample values replaced by those of this installation: the identity
# provider, the allowed group of the e2e settings and the base domain
# (whose tunnel host is the statusHostname). Prints nothing secret.
render_examples() {
  local idp group base
  idp=$(admin_api GET /identity-providers | python3 -c 'import json,sys; print(json.load(sys.stdin)["items"][0]["id"])') \
    || die "no identity provider for the example policies"
  group=$(sed -n 's/^ZERORAY_E2E_ALLOWED_GROUP=//p' "$E2E_ENV_FILE" | tail -n 1)
  group=${group:-engineering}
  base=$(admin_api GET /settings | python3 -c 'import json,sys; print((json.load(sys.stdin).get("base_domain") or "").rstrip(".").lower())') \
    || die "cannot read the settings"
  [[ -n "$base" ]] || die "the settings have no base_domain, which the Ingress example needs"
  mkdir -p "$1"
  python3 - "$EX_DIR" "$1" "$EX_SAMPLE_IDP" "$idp" "$EX_SAMPLE_DOMAIN" "$base" "$group" <<'PY2'
import pathlib, re, sys
src, dst, sample_idp, idp, sample_domain, base, group = sys.argv[1:]
files = sorted(pathlib.Path(src).glob("*.yaml"))
if not files:
    sys.exit("no examples in " + src)
for f in files:
    text = f.read_text().replace(sample_idp, idp).replace(sample_domain, base)
    # Only the allowed group of the policy document (a list item), not the
    # group's name in descriptions or comments.
    text = re.sub(r"(?m)^(\s*- )engineering$", r"\g<1>" + group, text)
    (pathlib.Path(dst) / f.name).write_text(text)
PY2
  EX_BASE=$base
}

# check_examples: step 8, the examples of the operator guide.
check_examples() {
  if [[ "${TOUR_KIT:-1}" != "1" ]]; then
    log "examples: skipped, the Service hello needs the tour kit image (TOUR_KIT=1)"
    return 0
  fi
  log "examples: applying deploy/kubernetes/operator in $EX_NS"
  render_examples "$WORK/examples"
  local d=$WORK/examples
  "$KUBECTL" apply -f "$d/namespace.yaml" >/dev/null
  export_dataplane_ca "$WORK/dataplane-ca.crt"
  "$KUBECTL" -n "$EX_NS" create configmap "$RAYS_CA" --from-file=ca.crt="$WORK/dataplane-ca.crt" \
    --dry-run=client -o yaml | "$KUBECTL" apply -f - >/dev/null
  # The Service hello of the examples: the tour kit's echo target, with the
  # port named http (the Ingress example names it).
  "$KUBECTL" apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: $EX_SVC, namespace: $EX_NS, labels: {app: $EX_SVC}}
spec:
  replicas: 1
  selector: {matchLabels: {app: $EX_SVC}}
  template:
    metadata: {labels: {app: $EX_SVC}}
    spec:
      securityContext: {runAsNonRoot: true, runAsUser: 65532, seccompProfile: {type: RuntimeDefault}}
      containers:
        - name: echo
          image: zeroray/tourkit:$IMAGE_TAG
          imagePullPolicy: Never
          args: ["echo", "-http", ":8080", "-https", ""]
          ports: [{name: http, containerPort: 8080}]
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ["ALL"]}}
---
apiVersion: v1
kind: Service
metadata: {name: $EX_SVC, namespace: $EX_NS}
spec:
  selector: {app: $EX_SVC}
  ports: [{name: http, port: 8080, targetPort: 8080}]
EOF
  "$KUBECTL" apply -f "$d/raygroup.yaml" -f "$d/accesspolicy.yaml" -f "$d/clusteraccesspolicy.yaml" >/dev/null
  "$KUBECTL" apply -f "$d/application.yaml" -f "$d/application-operations.yaml" >/dev/null
  "$KUBECTL" apply -f "$d/zerorayingressparameters.yaml" -f "$d/ingress.yaml" >/dev/null
  "$KUBECTL" -n "$EX_NS" rollout status "deployment/$EX_SVC" --timeout "$TIMEOUT" >/dev/null || die "the Service hello of the examples did not start"
  wait_cond raygroup.zeroray.io/web "$EX_NS" Ready True Ready
  wait_cond accesspolicy.zeroray.io/engineering "$EX_NS" Ready True Ready
  wait_cond clusteraccesspolicy.zeroray.io/web-operations "" Ready True Ready
  wait_cond application.zeroray.io/hello "$EX_NS" Ready True Ready
  wait_cond application.zeroray.io/hello-ops "$EX_NS" Ready True Ready
  local gen=hello-hello-ingress i id
  for (( i = 0; i < OP_WAIT; i += 3 )); do
    [[ -n "$("$KUBECTL" -n "$EX_NS" get "application.zeroray.io/$gen" --ignore-not-found -o name 2>/dev/null)" ]] && break
    sleep 3
  done
  wait_cond "application.zeroray.io/$gen" "$EX_NS" Ready True Ready
  check_api ray-groups "$(status_id raygroup.zeroray.io/web "$EX_NS")" "$EX_NS" RayGroup web
  [[ "$(json "$WORK/res.json" 'd["name"]')" == "$EX_NS/web" ]] || die "example ray group: name is not the default $EX_NS/web"
  check_api policies "$(status_id accesspolicy.zeroray.io/engineering "$EX_NS")" "$EX_NS" AccessPolicy engineering
  check_api policies "$(status_id clusteraccesspolicy.zeroray.io/web-operations "")" "" ClusterAccessPolicy web-operations
  check_api applications "$(status_id application.zeroray.io/hello-ops "$EX_NS")" "$EX_NS" Application hello-ops
  [[ "$(json "$WORK/res.json" 'd["policy_id"]')" == "$(status_id clusteraccesspolicy.zeroray.io/web-operations "")" ]] \
    || die "example application hello-ops: policy_id is not the ClusterAccessPolicy web-operations"
  id=$(status_id application.zeroray.io/hello "$EX_NS")
  check_api applications "$id" "$EX_NS" Application hello
  [[ "$(json "$WORK/res.json" 'd["hostname"]')" == "hello.$EX_BASE" ]] || die "example application hello: hostname is not hello.$EX_BASE"
  check_api applications "$(status_id "application.zeroray.io/$gen" "$EX_NS")" "$EX_NS" Application "$gen"
  [[ "$(json "$WORK/res.json" 'd["hostname"]')" == "hello-ingress.$EX_BASE" ]] || die "the example Ingress did not publish hello-ingress.$EX_BASE"
  log "examples: every custom resource Ready with the operator's marker; the Ingress published hello-ingress.$EX_BASE"
  log "examples: flow A through application hello (deploy/ci/operatorflow)"
  # shellcheck disable=SC1090 # the settings file k3d-install.sh wrote
  ( set -a; . "$E2E_ENV_FILE"; set +a
    cd "$ROOT" && go run ./deploy/ci/operatorflow -app "$id" -slug hello -expect "ZeroRay tour kit echo" ) \
    || die "flow A through the example application hello failed"
  if [[ "${OPERATOR_FOR_TOUR:-0}" == "1" ]]; then
    log "examples: left installed for the feature tour (deploy/ci/k3d-operator.sh down removes them)"
    return 0
  fi
  delete_examples
}

# delete_examples: deletes the examples (and whatever the feature tour
# left in their namespace) while the operator runs, and requires none of
# the operator's resources of the namespace or of the ClusterAccessPolicy
# to be left in the Admin API.
delete_examples() {
  log "examples: deleting them"
  "$KUBECTL" -n "$EX_NS" delete ingresses --all --wait=true --timeout=120s >/dev/null
  "$KUBECTL" delete zerorayingressparameters.zeroray.io "$ING_PARAMS" --ignore-not-found >/dev/null
  "$KUBECTL" -n "$EX_NS" delete applications.zeroray.io --all --wait=true --timeout=180s >/dev/null
  "$KUBECTL" -n "$EX_NS" delete accesspolicies.zeroray.io,raygroups.zeroray.io --all --wait=true --timeout=180s >/dev/null
  "$KUBECTL" delete clusteraccesspolicies.zeroray.io web-operations --ignore-not-found --wait=true --timeout=180s >/dev/null
  local coll left
  for coll in applications policies ray-groups; do
    left=$(admin_api GET "/$coll?managed_by_tool=kubernetes-operator&limit=200" | python3 -c '
import json, sys
prefixes = (sys.argv[1] + "/" + sys.argv[2] + "/", sys.argv[1] + "//")
print(",".join(i["id"] for i in json.load(sys.stdin)["items"] if (i.get("managed_by") or {}).get("id", "").startswith(prefixes)))' "$INSTANCE" "$EX_NS") \
      || die "Admin API: listing $coll failed"
    [[ -z "$left" ]] || die "Admin API still has $coll $left of the examples after their custom resources were deleted"
  done
  "$KUBECTL" -n "$EX_NS" delete deployment,service "$EX_SVC" --ignore-not-found --wait=true --timeout=120s >/dev/null
  "$KUBECTL" -n "$EX_NS" delete configmap "$RAYS_CA" --ignore-not-found >/dev/null
  log "examples: deleted, nothing of them left in the Admin API"
}

# uninstall_operator: switches the subchart off again (main_operator then
# revokes the two API tokens with revoke_tokens), so that the later steps of
# the job (feature tour, backup and restore drill) see the installation as
# k3d-install.sh left it. The CRDs and the operator namespace stay
# (helm.sh/resource-policy: keep).
uninstall_operator() {
  log "switching the operator off"
  ( umask 077; "$HELM" get values "$RELEASE" --namespace "$RELEASE_NS" -o yaml > "$WORK/values.yaml" )
  "$HELM" upgrade "$RELEASE" "$CHART" --namespace "$RELEASE_NS" -f "$WORK/values.yaml" \
    --set operator.enabled=false --timeout "$TIMEOUT" >/dev/null
  rm -f "$WORK/values.yaml"
  "$KUBECTL" -n "$OP_NS" wait pod -l app.kubernetes.io/name=zeroray-operator --for=delete --timeout=120s >/dev/null 2>&1 || true
  "$KUBECTL" get crd applications.zeroray.io >/dev/null || die "the CRDs were deleted with the operator (helm.sh/resource-policy: keep)"
}

main_operator() {
  build_operator_image
  start_admin_api
  install_operator
  apply_resources
  check_resources
  check_drift
  check_updates
  check_guards
  check_ownership
  check_delete
  check_in_cluster_rays
  check_examples
  if [[ "${OPERATOR_FOR_TOUR:-0}" == "1" ]]; then
    OP_STARTED=0
    stop_admin_api
    log "PASS (the operator and the examples stay for the feature tour)"
    return 0
  fi
  uninstall_operator
  "$KUBECTL" delete namespace "$EX_NS" --ignore-not-found --wait=false >/dev/null
  revoke_tokens
  OP_STARTED=0
  stop_admin_api
  log "PASS"
}

# main_down: after the feature tour (deploy/ci/k3d-operator.sh down).
main_down() {
  start_admin_api
  OP_STARTED=1
  INSTANCE="$OP_INSTANCE-$("$KUBECTL" get namespace kube-system -o jsonpath='{.metadata.uid}')"
  find_tokens
  if [[ "$(ready_replicas "$OP_NS" deployment/zeroray-operator 2>/dev/null || true)" =~ ^[1-9] ]]; then
    delete_examples
    uninstall_operator
    "$KUBECTL" delete namespace "$EX_NS" --ignore-not-found --wait=false >/dev/null
    revoke_tokens
  else
    log "the operator is not running; cleaning up best-effort"
    cleanup_operator
  fi
  OP_STARTED=0
  stop_admin_api
  log "PASS (operator off)"
}

case "${1:-}" in
  "") main_operator ;;
  down) main_down ;;
  *) die "usage: $0 [down]" ;;
esac
