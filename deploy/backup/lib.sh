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

# volume_pod <pod> <pvc> <mount path> <image> <uid>: starts a short-lived
# pod (restricted Pod Security level) that mounts the volume, and waits until
# it runs. The caller removes it (volume_pod_delete) on every exit, because
# it holds a ReadWriteOnce volume.
volume_pod() {
  local pod=$1 pvc=$2 path=$3 image=$4 uid=$5
  kube -n "$CP_NS" delete pod "$pod" --ignore-not-found --wait >/dev/null
  kube -n "$CP_NS" apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: $pod
  labels:
    app.kubernetes.io/name: $pod
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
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
      command: ["/bin/sh", "-c", "sleep 600"]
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
  kube -n "$CP_NS" wait --for=condition=Ready "pod/$pod" --timeout=180s >/dev/null || bk_die "pod $pod did not start"
}
volume_pod_delete() { kube -n "$CP_NS" delete pod "$1" --ignore-not-found --wait=false >/dev/null 2>&1 || true; }

# deploy_image <deployment>: image of the deployment's first container.
deploy_image() { kube -n "$CP_NS" get "deploy/$1" -o jsonpath='{.spec.template.spec.containers[0].image}'; }
