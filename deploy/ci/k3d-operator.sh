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
#   7. Switches operator.enabled off again (the CRDs stay) and revokes the
#      two tokens, so the later steps of the job are not affected. After a
#      failure the exit trap does the same best-effort: it deletes the
#      custom resources (and their finalizers if the operator cannot), the
#      operator's resources left in the Admin API and the script's own.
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
# Set once install_operator starts; the exit trap cleans up only then.
OP_STARTED=0
INSTANCE=""

operator_diagnostics() {
  log "diagnostics"
  "$KUBECTL" get applications.zeroray.io,accesspolicies.zeroray.io,raygroups.zeroray.io -A -o yaml 2>&1 | tail -n 400 || true
  "$KUBECTL" get clusteraccesspolicies.zeroray.io -o yaml 2>&1 | tail -n 200 || true
  "$KUBECTL" -n "$OP_NS" get pods -o wide || true
  "$KUBECTL" -n "$OP_NS" logs -l app.kubernetes.io/name=zeroray-operator --all-containers --prefix --tail=200 || true
  "$KUBECTL" get events -A --field-selector reportingComponent=zeroray-operator 2>/dev/null | tail -n 60 || true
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

# cleanup_operator: after a failure, leaves the installation as
# k3d-install.sh left it as far as possible, so the later steps of the job
# (feature tour, backup and restore drill) run on a clean install. Every
# step is best-effort.
cleanup_operator() {
  (( OP_STARTED )) || return 0
  set +e
  log "cleanup after the failure (best effort)"
  local kinds=(applications.zeroray.io accesspolicies.zeroray.io raygroups.zeroray.io) ns k r id coll
  # With the operator running, deleting the objects deletes their resources.
  for ns in "$TEAM_A" "$TEAM_B"; do
    for k in "${kinds[@]}"; do
      "$KUBECTL" -n "$ns" delete "$k" --all --wait=true --timeout=45s >/dev/null 2>&1
    done
  done
  "$KUBECTL" delete clusteraccesspolicies.zeroray.io operator-e2e-operations --ignore-not-found --wait=true --timeout=45s >/dev/null 2>&1
  # Objects still there: the operator is gone or stuck; drop the finalizer.
  for ns in "$TEAM_A" "$TEAM_B"; do
    for k in "${kinds[@]}"; do
      for r in $("$KUBECTL" -n "$ns" get "$k" -o name 2>/dev/null); do
        log "removing the finalizer of $r in $ns"
        "$KUBECTL" -n "$ns" patch "$r" --type merge -p '{"metadata":{"finalizers":null}}' >/dev/null 2>&1
      done
    done
  done
  if "$KUBECTL" get clusteraccesspolicies.zeroray.io operator-e2e-operations >/dev/null 2>&1; then
    "$KUBECTL" patch clusteraccesspolicies.zeroray.io operator-e2e-operations --type merge -p '{"metadata":{"finalizers":null}}' >/dev/null 2>&1
  fi
  "$KUBECTL" label namespace "$TEAM_A" zeroray.io/tenant- >/dev/null 2>&1
  # Resources the operator left behind (its marker with this instance).
  if [[ -n "$INSTANCE" ]]; then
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
  "$K3D" image import -c "$CLUSTER" --mode "$K3D_IMPORT_MODE" "zeroray/operator:$IMAGE_TAG" >/dev/null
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
  for ns in "$TEAM_A" "$TEAM_B"; do
    "$KUBECTL" create namespace "$ns" --dry-run=client -o yaml | "$KUBECTL" apply -f - >/dev/null
  done
  # team-a may use the ClusterAccessPolicy below, team-b may not.
  "$KUBECTL" label namespace "$TEAM_A" zeroray.io/tenant=true --overwrite >/dev/null
  "$HELM" upgrade "$RELEASE" "$CHART" --namespace "$RELEASE_NS" -f "$WORK/values.yaml" \
    --set operator.enabled=true --set "operator.instance=$OP_INSTANCE" \
    --set-json "operator.watchNamespaces=[\"$TEAM_A\",\"$TEAM_B\"]" \
    --set operator.image.repository=zeroray/operator --set "operator.image.tag=$IMAGE_TAG" \
    --set operator.adminApi.ca.configMap=zeroray-admin-ca --set operator.resyncPeriod=1m \
    --timeout "$TIMEOUT" >/dev/null
  rm -f "$WORK/values.yaml"
  # The Admin API's self-signed certificate (controlplane.tls.selfSigned).
  "$KUBECTL" -n "$CP_NS" get secret zeroray-controlplane-api-tls -o jsonpath='{.data.tls\.crt}' | base64 -d > "$WORK/admin-ca.crt"
  "$KUBECTL" -n "$OP_NS" create configmap zeroray-admin-ca --from-file=ca.crt="$WORK/admin-ca.crt" \
    --dry-run=client -o yaml | "$KUBECTL" apply -f - >/dev/null
  create_token "System Administrator" k3d-operator-system-administrator "$WORK/system-token"
  create_token "Policy Administrator" k3d-operator-policy-administrator "$WORK/policy-token"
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
  uninstall_operator
  revoke_tokens
  OP_STARTED=0
  stop_admin_api
  log "PASS"
}

main_operator "$@"
