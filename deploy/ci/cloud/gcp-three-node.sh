#!/usr/bin/env bash
# A fresh three-node K3s cluster on temporary Google Cloud VMs with ZeroRay
# installed from values-ha.yaml, its checks, the live end-to-end flows and
# drills and, optionally, the load test at the NFR-PERF-01 sizing (issues
# #262 and #264). Run it from Cloud Shell or any shell with gcloud signed in
# to a project you can create VMs and networks in:
#
#   deploy/ci/cloud/gcp-three-node.sh up 24.04 load   create, start the run in the background, print RUN
#   deploy/ci/cloud/gcp-three-node.sh up 22.04        the same without the load test
#   deploy/ci/cloud/gcp-three-node.sh up 24.04 rolling   instead of the load test, rolling
#                                                     restarts under load with both load
#                                                     balancer settings (issue #408)
#   deploy/ci/cloud/gcp-three-node.sh status RUN      the end of the run's log
#   deploy/ci/cloud/gcp-three-node.sh down RUN        copy the results to ./zeroray-cloud-results/RUN,
#                                                     delete the VMs, firewall rules and network
#
# One "up" makes one run: a VPC network of its own (10.240.0.0/24, ingress
# only from inside it and SSH from Identity-Aware Proxy), three node VMs on
# the chosen Ubuntu LTS (K3s K3S_VERSION as three servers with embedded etcd,
# Traefik disabled) and a runner VM on Ubuntu 24.04 that is the external load
# balancer, the client side and the rays (deploy/ci/cloud/runner.sh). The run
# continues on the runner after "up" returns, so a closed Cloud Shell does
# not stop it; every VM also deletes itself after MAX_RUN (default 6h) as a
# safety net, even if "down" is never run. The network and firewall rules
# cost nothing but are only removed by "down".
#
# Needs: the Compute Engine and Identity-Aware Proxy APIs enabled, the roles
# to create VMs, networks and firewall rules, IAP TCP forwarding
# (roles/iap.tunnelResourceAccessor) and OS Login (roles/compute.osAdminLogin;
# a project owner has all of them), and an organization policy that allows
# external IPv4 addresses (the VMs reach the internet through them; the
# firewall admits no connection from outside). Pass the same REGION and ZONE
# to "status" and "down" as to "up".
#
# Settings (environment): PROJECT (default: gcloud's project), REGION
# (europe-west3), ZONE (<REGION>-a), NODE_TYPE (e2-standard-4), RUNNER_TYPE
# (e2-standard-8 with the load test, e2-standard-4 without), SPOT (1: Spot
# VMs, about 60% cheaper, may be reclaimed; 0: standard), MAX_RUN (6h),
# REPO_URL and REF (the checkout the runner uses, default main of
# github.com/zerorayhq/zeroray), IMAGE_SOURCE (build: the runner builds the
# checkout's images, the default; published: a release's images, with
# IMAGE_TAG and REF set to that release's tag), K3S_VERSION, and runner.sh's
# LOAD_* settings.
#
# The VMs run without a service account. The K3s join token is random per
# run and is removed from the node VMs' metadata once the cluster is up; the
# run's test passwords stay on the runner.
set -euo pipefail

PROJECT=${PROJECT:-$(gcloud config get-value project 2>/dev/null)}
REGION=${REGION:-europe-west3}
ZONE=${ZONE:-$REGION-a}
NODE_TYPE=${NODE_TYPE:-e2-standard-4}
SPOT=${SPOT:-1}
MAX_RUN=${MAX_RUN:-6h}
REPO_URL=${REPO_URL:-https://github.com/zerorayhq/zeroray.git}
REF=${REF:-main}
IMAGE_SOURCE=${IMAGE_SOURCE:-build}
IMAGE_TAG=${IMAGE_TAG:-}
K3S_VERSION=${K3S_VERSION:-v1.31.5+k3s1}
SUBNET_RANGE=10.240.0.0/24
RUNNER_IP=10.240.0.10
NODE_IPS="10.240.0.11 10.240.0.12 10.240.0.13"
IAP_RANGE=35.235.240.0/20
LABEL=zeroray-cloud-run

log() { printf '%s gcp-three-node: %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
die() { log "FAIL: $*"; exit 1; }

gc() { gcloud --project "$PROJECT" --quiet "$@"; }
ssh_to() { local vm=$1; shift; gc compute ssh "$vm" --zone "$ZONE" --tunnel-through-iap --command "$*"; }

image_family() {
  case "$1" in
    22.04) echo ubuntu-2204-lts ;;
    24.04) echo ubuntu-2404-lts-amd64 ;;
    *) die "Ubuntu $1 is not supported here; use 22.04 or 24.04 (NFR-OPS-01)" ;;
  esac
}

# check_quota <vCPUs>: the region's CPU quota has room for the run.
check_quota() {
  local free
  free=$(gc compute regions describe "$REGION" --format=json | python3 -c '
import json, sys
q = {x["metric"]: x for x in json.load(sys.stdin)["quotas"]}
c = q.get("CPUS", {"limit": 0, "usage": 0})
print(int(c["limit"] - c["usage"]))')
  (( free >= $1 )) || die "the run needs $1 vCPUs in $REGION, the quota leaves $free; set REGION, smaller NODE_TYPE, or raise the quota"
  log "CPU quota in $REGION: $free vCPUs free, the run uses $1"
}

vcpus() { gc compute machine-types describe "$1" --zone "$ZONE" --format='value(guestCpus)'; }

node_startup() {
  local first=${NODE_IPS%% *}
  cat <<'SCRIPT' | sed "s|@K3S_VERSION@|$K3S_VERSION|g; s|@FIRST@|$first|g; s|@RUNNER@|$RUNNER_IP|g"
#!/bin/bash
# K3s server (issue #262): the first node starts the embedded etcd cluster,
# the others join it. Traefik is disabled (specification section 11.1).
set -euo pipefail
[ -f /var/lib/zeroray-k3s-installed ] && exit 0
md() { curl -fsS -H 'Metadata-Flavor: Google' "http://metadata.google.internal/computeMetadata/v1/instance/$1"; }
# The runner's registry (runner.sh setup): images named localhost:5000/...
# come from it over the internal network.
mkdir -p /etc/rancher/k3s
printf 'mirrors:\n  "localhost:5000":\n    endpoint:\n      - "http://@RUNNER@:5000"\n' > /etc/rancher/k3s/registries.yaml
ip=$(md network-interfaces/0/ip)
token=$(md attributes/k3s-token)
curl -fsSL --retry 5 -o /tmp/k3s-install.sh "https://raw.githubusercontent.com/k3s-io/k3s/@K3S_VERSION@/install.sh"
args=(server --disable=traefik --node-ip "$ip" --tls-san @FIRST@ --write-kubeconfig-mode 0600)
if [ "$ip" = "@FIRST@" ]; then args+=(--cluster-init); else args+=(--server "https://@FIRST@:6443"); fi
for i in $(seq 1 30); do
  if INSTALL_K3S_VERSION='@K3S_VERSION@' K3S_TOKEN="$token" sh /tmp/k3s-install.sh "${args[@]}"; then
    touch /var/lib/zeroray-k3s-installed
    exit 0
  fi
  sleep 10
done
exit 1
SCRIPT
}

up() {
  local ubuntu=${1:-} load=0 rolling=0
  case "${2:-}" in
    "") ;;
    load) load=1 ;;
    rolling) rolling=1 ;;
    *) die "unknown option ${2}; use load or rolling" ;;
  esac
  [[ -n "$ubuntu" ]] || die "usage: $0 up 22.04|24.04 [load|rolling]"
  [[ -n "$PROJECT" ]] || die "no project: set PROJECT or run gcloud config set project <id>"
  local family; family=$(image_family "$ubuntu")
  local runner_type=${RUNNER_TYPE:-}
  [[ -n "$runner_type" ]] || { if (( load )); then runner_type=e2-standard-8; else runner_type=e2-standard-4; fi; }
  local run
  run="zr-${ubuntu//./}-$(date -u +%m%d%H%M)"
  log "run $run: project $PROJECT, $ZONE, 3 x $NODE_TYPE on Ubuntu $ubuntu, runner $runner_type, load test: $load, rolling: $rolling, spot: $SPOT"
  check_quota $(( 3 * $(vcpus "$NODE_TYPE") + $(vcpus "$runner_type") ))
  local common=(--zone "$ZONE" --labels "$LABEL=$run" --max-run-duration "$MAX_RUN" --instance-termination-action DELETE
    --subnet "$run" --boot-disk-type pd-balanced --shielded-secure-boot --no-service-account --no-scopes)
  (( SPOT )) && common+=(--provisioning-model SPOT)

  [[ "$IMAGE_SOURCE" == "build" || -n "$IMAGE_TAG" ]] || die "IMAGE_SOURCE=$IMAGE_SOURCE needs IMAGE_TAG"
  # shellcheck disable=SC2064 # run is fixed for this trap
  trap "rc=\$?; (( rc == 0 )) || log \"up failed; remove what it created with: $0 down $run\"" EXIT
  log "network $run ($SUBNET_RANGE), ingress from inside and SSH through IAP only"
  gc compute networks create "$run" --subnet-mode custom >/dev/null
  gc compute networks subnets create "$run" --network "$run" --region "$REGION" --range "$SUBNET_RANGE" >/dev/null
  gc compute firewall-rules create "$run-internal" --network "$run" --allow tcp,udp,icmp --source-ranges "$SUBNET_RANGE" >/dev/null
  gc compute firewall-rules create "$run-iap-ssh" --network "$run" --allow tcp:22 --source-ranges "$IAP_RANGE" >/dev/null

  local token; token=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
  local startup; startup=$(mktemp)
  node_startup > "$startup"
  local i=0 ip
  for ip in $NODE_IPS; do
    i=$((i + 1))
    gc compute instances create "$run-node$i" "${common[@]}" --machine-type "$NODE_TYPE" \
      --image-family "$family" --image-project ubuntu-os-cloud --boot-disk-size 50GB --private-network-ip "$ip" \
      --metadata-from-file startup-script="$startup" --metadata "k3s-token=$token,enable-oslogin=TRUE" >/dev/null
    log "node $run-node$i ($ip)"
    # The first server must be up before the others join it.
    if (( i == 1 )); then sleep 30; fi
  done
  rm -f -- "$startup"
  gc compute instances create "$run-runner" "${common[@]}" --machine-type "$runner_type" \
    --image-family ubuntu-2404-lts-amd64 --image-project ubuntu-os-cloud --boot-disk-size 100GB \
    --private-network-ip "$RUNNER_IP" --metadata enable-oslogin=TRUE >/dev/null
  log "runner $run-runner ($RUNNER_IP)"

  log "waiting for SSH and for three ready K3s nodes"
  local n=""
  for _ in $(seq 1 60); do
    n=$(ssh_to "$run-node1" "sudo k3s kubectl get nodes --no-headers 2>/dev/null | grep -c ' Ready '" 2>/dev/null || true)
    [[ "$n" == "3" ]] && break
    sleep 15
  done
  [[ "$n" == "3" ]] || die "K3s did not get three ready nodes (run $0 down $run to clean up)"
  for i in 1 2 3; do
    gc compute instances remove-metadata "$run-node$i" --zone "$ZONE" --keys k3s-token >/dev/null
  done
  local first=${NODE_IPS%% *} kubeconfig
  kubeconfig=$(ssh_to "$run-node1" "sudo cat /etc/rancher/k3s/k3s.yaml" | sed "s|https://127.0.0.1:6443|https://$first:6443|")
  ssh_to "$run-runner" "umask 077; mkdir -p ~/.kube && cat > ~/.kube/config" <<<"$kubeconfig"
  unset kubeconfig

  log "checkout $REF on the runner and its setup"
  ssh_to "$run-runner" "set -e; git init -q zeroray && cd zeroray && git fetch -q --depth 1 '$REPO_URL' '$REF' && git checkout -q FETCH_HEAD && git log -1 --format='%h %s'"
  ssh_to "$run-runner" "cd zeroray && NODE_IPS='$NODE_IPS' deploy/ci/cloud/runner.sh setup"

  local steps="runner.sh build && runner.sh install && runner.sh verify"
  (( load )) && steps="$steps && runner.sh load"
  (( rolling )) && steps="$steps && runner.sh rolling"
  local envs v
  printf -v envs 'export LB_IP=%q IMAGE_SOURCE=%q' "$RUNNER_IP" "$IMAGE_SOURCE"
  for v in IMAGE_REPO IMAGE_TAG LOAD_USERS NAMED_USERS LOAD_DURATION LOAD_SESSIONS LOAD_APPS LOAD_RAYS; do
    if [[ -n "${!v:-}" ]]; then printf -v envs '%s %s=%q' "$envs" "$v" "${!v}"; fi
  done
  # The run script goes over stdin; a new SSH session picks up the docker
  # group of setup, and setsid detaches the run so that "up" can return.
  ssh_to "$run-runner" "cat > ~/run.sh" <<RUN
#!/bin/bash
cd ~/zeroray
export PATH=\$HOME/zeroray/deploy/ci/cloud:\$PATH
$envs
$steps
echo "run exit \$?"
runner.sh collect
RUN
  ssh_to "$run-runner" "setsid nohup bash ~/run.sh > ~/run.log 2>&1 < /dev/null &"
  trap - EXIT
  log "run $run started; check it with: $0 status $run"
  log "when it reports \"run exit\", or after about $( (( load || rolling )) && echo '2 hours' || echo '75 minutes'): $0 down $run"
  echo "$run"
}

status() {
  local run=${1:?usage: $0 status RUN}
  ssh_to "$run-runner" "tail -n 25 ~/run.log"
}

down() {
  local run=${1:?usage: $0 down RUN}
  local out="./zeroray-cloud-results/$run"
  mkdir -p "$out"
  if gc compute instances describe "$run-runner" --zone "$ZONE" >/dev/null 2>&1; then
    log "copying the results to $out"
    gc compute scp --zone "$ZONE" --tunnel-through-iap --recurse "$run-runner:results/*" "$out/" || log "no results to copy"
    gc compute scp --zone "$ZONE" --tunnel-through-iap "$run-runner:run.log" "$out/" || true
  fi
  log "deleting the VMs of $run"
  local vms
  vms=$(gc compute instances list --filter "labels.$LABEL=$run" --format 'value(name)')
  if [[ -n "$vms" ]]; then
    # shellcheck disable=SC2086 # one name per word
    gc compute instances delete $vms --zone "$ZONE" >/dev/null
  fi
  gc compute firewall-rules delete "$run-internal" "$run-iap-ssh" >/dev/null 2>&1 || true
  gc compute networks subnets delete "$run" --region "$REGION" >/dev/null 2>&1 || true
  gc compute networks delete "$run" >/dev/null 2>&1 || true
  log "deleted; results in $out"
}

case "${1:-}" in
  up) shift; up "$@" ;;
  status) shift; status "$@" ;;
  down) shift; down "$@" ;;
  *) echo "usage: $0 up 22.04|24.04 [load|rolling] | status RUN | down RUN" >&2; exit 2 ;;
esac
