# ADR-0051: Split topology with per-replica load balancer addresses

- **Status:** proposed
- **Date:** 2026-11-26
- **Workstream:** WS12 (CI job by WS0)
- **Issue:** #115 (remaining V1 scope of WS12), NFR-OPS-03, NFR-SEC-05

## Context

NFR-OPS-03 requires the control plane and the data plane to be deployable to separate clusters (management
and DMZ), and the M3 gate requires that "the split topology installs on two K3s clusters from the two charts,
and a network test proves that no connection can be opened from the DMZ cluster into the management cluster".
NFR-SEC-05 fixes the direction: the control plane dials out to the data planes.

In the single-cluster chart (ADR-0021) the control plane finds every data plane replica through the headless
Service `zeroray-dataplane-edge` and dials each pod address on 8443 (one edge link per replica, section
5.13). From another cluster pod addresses are not routable and the headless Service does not resolve. The
peer relay (ADR-0039) adds a second requirement: replicas reach each other on 8444 at the host the control
plane dialed. So every replica needs an address that the management cluster can reach on 8443 and that the
other replicas can reach on 8444, while the replica stays stateless (NFR-HA-01) and the namespace keeps the
`restricted` Pod Security level.

Three options were considered:

- **A.** One load balancer address per replica in the DMZ cluster, from an address-pool load balancer.
- **B.** `hostPort` 8443/8444 on the data plane pods and the node addresses as targets.
- **C.** A WS4 change so that the data plane advertises a configurable peer address and the control plane
  dials one shared address (or NodePorts behind NAT).

## Decision

1. **Option A.** In the DMZ cluster the data plane runs as a StatefulSet (stable pod names
   `zeroray-dataplane-<i>`), and each replica gets its own Service `zeroray-dataplane-<i>` of type
   LoadBalancer with the edge (8443) and peer (8444) ports, selected by `statefulset.kubernetes.io/pod-name`.
   The ports are the ones of the single-cluster chart; WS4 and the contracts are unchanged.
2. **MetalLB as the address-pool load balancer.** K3s ServiceLB (klipper-lb) cannot be used: it binds each
   Service port on the nodes, so a second Service with the same ports never gets an address. MetalLB in L2 mode
   hands out one address per Service from a pool (`IPAddressPool` plus `L2Advertisement`), works without BGP
   peers, and runs in k3d on the shared Docker network the same way as on the DMZ VMs; a fixed address per
   replica is set with the `metallb.universe.tf/loadBalancerIPs` annotation
   (`dataplane.perReplicaService.addresses`). kube-vip was rejected: its Service load balancing is primarily
   driven by its own control-plane VIP mode and a separate cloud-provider component for address pools, so it
   would add two components where MetalLB needs one, and its address-pool behaviour in k3d is less used and less
   documented. In the DMZ cluster K3s ServiceLB is turned off (`--disable=servicelb`) so that it does not race
   MetalLB for LoadBalancer Services. On GCP the same chart works with a regional internal passthrough load
   balancer per replica instead of MetalLB (`perReplicaService.annotations`, addresses from the subnet); the
   values stay the same.
3. **`externalTrafficPolicy: Local`.** The per-replica Services keep the client address, so the data plane's
   NetworkPolicy can admit the edge link only from the management cluster's egress addresses, and the address
   is announced from the node that runs the replica (no second hop through another node).
4. **Replica names.** A replica name that already holds a certificate is refused on join, and a restarted
   StatefulSet pod keeps its name, so in the DMZ topology the replica name is `$(POD_NAME)-$(POD_UID)`. The
   replica stays stateless; only the Service address is stable.
5. **One chart, three topologies, two thin wrappers.** `deploy/helm/zeroray` gets `topology: single |
   management | dmz` (default `single`, unchanged). `management` renders only the control plane side (control
   plane, database, object store, Keycloak and their NetworkPolicies) and takes the replica addresses as
   `controlplane.edgeLink.targets`; `dmz` renders only the data plane. `deploy/helm/zeroray-controlplane` and
   `deploy/helm/zeroray-dataplane` depend on the main chart and carry the presets, so there are two charts to
   install as the gate asks, without a second copy of the templates.
6. **NetworkPolicies across clusters.** In `management` the control plane may open the edge link only to
   `controlplane.networkPolicy.edgeTo` (CIDRs of the replica addresses); in `dmz` the data plane admits the edge
   link only from `dataplane.networkPolicy.edgeFrom` (management egress CIDRs). Both are required when the edge
   is enabled and must be CIDRs. The data plane's egress stays limited to DNS and its peers, so nothing in the
   DMZ namespace can connect to management (NFR-SEC-05); the zone firewall of section 11 enforces the same
   independently.
7. **Evidence.** `deploy/ci/k3d-split.sh` creates two k3d clusters on one Docker network, installs MetalLB in
   the DMZ cluster, installs both wrappers, joins the data planes with a token from the management cluster and
   requires every replica ready (configuration only arrives over the edge link). A probe pod in the DMZ data
   plane namespace must then fail to connect to every management node address on the ports the management
   cluster serves. The chart tests `TestSplitTopology_NFR_OPS_03` and `TestWrapperCharts_NFR_OPS_03` cover
   the rendering and the validation.

## Rejected alternatives

- **B. `hostPort` on the data plane pods.** Pod Security `restricted` forbids host ports, so the data plane
  namespace would drop to `baseline`; it also ties one replica to one node per port and puts node addresses
  into the control plane configuration.
- **C. Advertised peer address in WS4, one shared address or NodePorts.** It needs a WS4 change and a contract
  discussion (how a replica learns and reports its reachable address) in the last V1 phase, and a shared
  address cannot target a specific replica, which the per-replica edge link needs. It remains the path for
  deployments where the DMZ is reachable only through NAT or NodePorts and per-replica addresses are not
  available; that would be a separate ADR with a WS4 change.

## Consequences

- The DMZ cluster needs MetalLB (or a cloud load balancer per replica) and one address per replica plus one
  for the public Service; scaling the data plane means adding an address and an edge link target in the
  management release.
- The management release must be upgraded when replica addresses change. Fixed addresses keep this rare.
- A k3d CI job for `deploy/ci/k3d-split.sh` (WS0) is needed for the M3 evidence; it pulls the MetalLB
  images from quay.io.
