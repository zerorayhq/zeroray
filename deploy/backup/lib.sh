# Shared by backup.sh and restore.sh (ADR-0055).
# shellcheck shell=bash disable=SC2034
CP_NS=${CP_NS:-zeroray-controlplane}
DP_NS=${DP_NS:-zeroray-dataplane}
CP_DEPLOY=${CP_DEPLOY:-zeroray-controlplane}
TOKEN_PVC=${TOKEN_PVC:-zeroray-controlplane-token}
TOKEN_DIR=/var/lib/zeroray/softhsm/tokens
DB_NAME=${DB_NAME:-zeroray}
GENERATED_SECRET=${GENERATED_SECRET:-zeroray-generated}
JOIN_SECRET=${JOIN_SECRET:-zeroray-dataplane-join}
# Private ACME CA (ADR-0056): token, certificates and database on one volume.
ACME_DEPLOY=${ACME_DEPLOY:-zeroray-acme-ca}
ACME_PVC=${ACME_PVC:-zeroray-acme-ca}
ACME_DIR=/home/step
ACME_PODS="app.kubernetes.io/component=acme-ca,app.kubernetes.io/instance=${RELEASE:-zeroray}"
# Bundled MinIO (objectStorage.bundled): the encrypted session recordings.
MINIO_STS=${MINIO_STS:-zeroray-minio}
MINIO_PVC=${MINIO_PVC:-data-zeroray-minio-0}
MINIO_PODS="app.kubernetes.io/component=minio,app.kubernetes.io/instance=${RELEASE:-zeroray}"
# Bundled Keycloak with keycloak.bundled.persistence: users, credentials
# (second factors) and realm changes in its H2 database.
IDP_NS=${IDP_NS:-zeroray-idp}
KEYCLOAK_DEPLOY=${KEYCLOAK_DEPLOY:-zeroray-keycloak}
KEYCLOAK_PODS="app.kubernetes.io/component=keycloak,app.kubernetes.io/instance=${RELEASE:-zeroray}"
# Mount path of a volume in the short-lived volume pods.
VOLUME_DIR=/volume

bk_log() { printf '%s %s: %s\n' "$(date -u +%H:%M:%S)" "$(basename "$0")" "$*" >&2; }
bk_die() { bk_log "FAIL: $*"; exit 1; }

# kube: kubectl, with KUBE_CONTEXT when set.
kube() {
  if [[ -n "${KUBE_CONTEXT:-}" ]]; then
    "${KUBECTL:-kubectl}" --context "$KUBE_CONTEXT" "$@"
  else
    "${KUBECTL:-kubectl}" "$@"
  fi
}

# kube_dp: kube for the data plane namespace, in DP_KUBE_CONTEXT when set.
# In the split topology (ADR-0051) the data plane runs in the DMZ cluster,
# so DP_KUBE_CONTEXT names that cluster and KUBE_CONTEXT the management one.
kube_dp() {
  KUBE_CONTEXT=${DP_KUBE_CONTEXT:-${KUBE_CONTEXT:-}} kube "$@"
}

# kube_role <cp|dp|idp> ...: kube for the namespace of that component.
kube_role() {
  local role=$1
  shift
  case "$role" in
    dp) kube_dp "$@" ;;
    *) kube "$@" ;;
  esac
}

# role_ns <cp|dp|idp>: the namespace of that component in this installation.
role_ns() {
  case "$1" in
    cp) echo "$CP_NS" ;;
    dp) echo "$DP_NS" ;;
    idp) echo "$IDP_NS" ;;
    *) return 1 ;;
  esac
}

# db_target: "<pod> <container>" of the database primary: the
# CloudNativePG primary when the cluster exists, otherwise the bundled
# PostgreSQL. An external database is backed up with its own tools.
db_target() {
  local pod
  pod=$(kube -n "$CP_NS" get pods -l cnpg.io/cluster=zeroray-pg,cnpg.io/instanceRole=primary \
    -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null | head -n1)
  if [[ -n "$pod" ]]; then echo "$pod postgres"; return; fi
  pod=$(kube -n "$CP_NS" get pods -l app.kubernetes.io/component=postgresql \
    -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null | head -n1)
  [[ -n "$pod" ]] || bk_die "no database pod in $CP_NS (CloudNativePG primary or bundled PostgreSQL); back up an external database with its own tools"
  echo "$pod postgresql"
}

# volume_pod <pod> <pvc> <mount path> <image> <uid> [namespace [pull secrets]]:
# starts a short-lived pod from the control plane image (its zeroray-tools
# keeps the pod alive and archives or extracts the volume, ADR-0086) (restricted Pod Security level) that mounts the
# volume, and waits until it runs. The caller removes it (volume_pod_delete)
# on every exit, because it holds a ReadWriteOnce volume. The namespace
# defaults to the control plane's; pull secrets are space-separated Secret
# names in that namespace (the chart gives every pod the same list).
volume_pod() {
  local pod=$1 pvc=$2 path=$3 image=$4 uid=$5 ns=${6:-$CP_NS} pull="" s
  for s in ${7:-}; do pull+="    - name: $s"$'\n'; done
  [[ -z "$pull" ]] || pull="  imagePullSecrets:"$'\n'"${pull%$'\n'}"
  kube -n "$ns" delete pod "$pod" --ignore-not-found --wait >/dev/null
  kube -n "$ns" apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: $pod
  labels:
    app.kubernetes.io/name: $pod
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
$pull
  securityContext:
    runAsNonRoot: true
    runAsUser: $uid
    runAsGroup: $uid
    fsGroup: $uid
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: volume
      image: $image
      imagePullPolicy: IfNotPresent
      command: ["/usr/local/bin/zeroray-tools", "sleep", "600"]
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
      volumeMounts:
        - name: data
          mountPath: $path
  volumes:
    - name: data
      persistentVolumeClaim:
        claimName: $pvc
YAML
  kube -n "$ns" wait --for=condition=Ready "pod/$pod" --timeout=180s >/dev/null || bk_die "pod $pod did not start"
}
# volume_pod_delete <pod> [namespace]
volume_pod_delete() { kube -n "${2:-$CP_NS}" delete pod "$1" --ignore-not-found --wait=false >/dev/null 2>&1 || true; }

# stop_workload <namespace> <kind/name> <pod selector>: scales a workload to
# 0 and waits until its pods are gone, so its volume can be copied cold.
stop_workload() {
  kube -n "$1" scale "$2" --replicas=0 >/dev/null
  kube -n "$1" wait --for=delete pod -l "$3" --timeout=120s >/dev/null 2>&1 \
    || [[ -z "$(kube -n "$1" get pods -l "$3" -o name)" ]] \
    || bk_die "$2 still has pods after 120 s"
}

# exists <namespace> <kind/name>: succeeds when the object exists, fails
# when it does not, and stops the script on any other error (an API error
# must not make a backup quietly leave out recordings or users).
exists() {
  local out
  out=$(kube -n "$1" get "$2" --ignore-not-found -o name) || bk_die "cannot read $2 in $1"
  [[ -n "$out" ]]
}

# pull_secrets <namespace> <kind/name>: the workload's image pull Secrets.
pull_secrets() {
  kube -n "$1" get "$2" -o jsonpath='{.spec.template.spec.imagePullSecrets[*].name}' || bk_die "cannot read $2 in $1"
}

# keycloak_claim: the PersistentVolumeClaim of the bundled Keycloak's data
# directory, empty when Keycloak is not installed or keeps its data in an
# emptyDir (no keycloak.bundled.persistence).
keycloak_claim() {
  exists "$IDP_NS" "deploy/$KEYCLOAK_DEPLOY" || return 0
  kube -n "$IDP_NS" get "deploy/$KEYCLOAK_DEPLOY" \
    -o jsonpath='{range .spec.template.spec.volumes[?(@.name=="data")]}{.persistentVolumeClaim.claimName}{end}' \
    || bk_die "cannot read deployment/$KEYCLOAK_DEPLOY in $IDP_NS"
}

# deploy_image <deployment>: image of the deployment's first container.
deploy_image() { kube -n "$CP_NS" get "deploy/$1" -o jsonpath='{.spec.template.spec.containers[0].image}'; }
