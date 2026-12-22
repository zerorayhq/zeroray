# Kubernetes operator examples

Custom resources of the ZeroRay Kubernetes operator and an Ingress of its Ingress class, as the
[Kubernetes operator guide](../../../docs/manuals/kubernetes-operator.md) explains them. Together they publish one
Service of a namespace three ways: as an `Application`, through a policy that the namespace offers to everyone
in a group, and from a stock `Ingress`. The rays that reach the Service run in the same namespace.

| File | Kind | What it shows |
| --- | --- | --- |
| [`namespace.yaml`](namespace.yaml) | Namespace | The namespace `web-team` with the labels that admit it to the ClusterAccessPolicy and to the Ingress class |
| [`raygroup.yaml`](raygroup.yaml) | RayGroup | A ray group with two in-cluster rays (`spec.rays`), enrolled by the operator |
| [`accesspolicy.yaml`](accesspolicy.yaml) | AccessPolicy | A policy for the group `engineering`, usable only in its own namespace |
| [`clusteraccesspolicy.yaml`](clusteraccesspolicy.yaml) | ClusterAccessPolicy | A policy offered to every namespace labelled `zeroray.io/tenant=true` |
| [`application.yaml`](application.yaml) | Application | `hello.<base-domain>` for the Service `hello`, through the RayGroup and the AccessPolicy |
| [`application-operations.yaml`](application-operations.yaml) | Application | The same Service as `hello-ops.<base-domain>` with the ClusterAccessPolicy |
| [`zerorayingressparameters.yaml`](zerorayingressparameters.yaml) | ZeroRayIngressParameters | The parameters of the IngressClass `zeroray` (cluster administrator) |
| [`ingress.yaml`](ingress.yaml) | Ingress | `hello-ingress.<base-domain>` from a stock Ingress of the class `zeroray` |

More examples of single kinds, with Secret and ConfigMap references (`valuesFrom`), an SSH application and an
external ray group, are in [`api/crd/examples/`](../../../api/crd/examples/).

## Before you apply them

1. Install the operator with `watchNamespaces` including `web-team` (or `clusterWide=true`) and, for the
   Ingress, `ingress.enabled=true`: [guide, section 2](../../../docs/manuals/kubernetes-operator.md#2-installing-the-operator).
2. Replace the sample values:

   | Sample value | Files | Replace with |
   | --- | --- | --- |
   | `0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a7f` | `accesspolicy.yaml`, `clusteraccesspolicy.yaml` | The ID of your identity provider (Admin API `GET /identity-providers`) |
   | `engineering`, `operations` | `accesspolicy.yaml`, `clusteraccesspolicy.yaml` | The groups of your users at that identity provider |
   | `access.example.com` | `ingress.yaml`, `zerorayingressparameters.yaml` | Your base domain (`base_domain` of `GET /settings`, shown under *System > Settings*) |

3. Run a Deployment with a Service `hello` in `web-team` whose port is named `http` and listens on 8080, or
   change the targets and the Ingress backend to your own Service.
4. Only when the data plane's tunnel certificate comes from a private CA: create the ConfigMap
   `zeroray-dataplane-ca` with the key `ca.crt` in `web-team`. Otherwise remove `dataPlaneCA` from
   `raygroup.yaml`.

## Apply

The namespace first, the Ingress parameters before the Ingress:

```sh
kubectl apply -f namespace.yaml
kubectl apply -f raygroup.yaml -f accesspolicy.yaml -f clusteraccesspolicy.yaml
kubectl apply -f application.yaml -f application-operations.yaml
kubectl apply -f zerorayingressparameters.yaml -f ingress.yaml
kubectl -n web-team get raygroups,accesspolicies,applications
kubectl get clusteraccesspolicies
```

Every custom resource reports `Synced` and `Ready`. The RayGroup is `Ready` once one of its rays is online,
and the Applications once their ray group and policy are. The Ingress's generated Application is
`hello-hello-ingress`; Events on the Ingress (`kubectl -n web-team describe ingress hello`) name every
rejection.

## Remove

```sh
kubectl delete -f ingress.yaml -f zerorayingressparameters.yaml
kubectl delete -f application.yaml -f application-operations.yaml
kubectl delete -f accesspolicy.yaml -f clusteraccesspolicy.yaml -f raygroup.yaml
kubectl delete -f namespace.yaml
```

The operator deletes each resource in ZeroRay before Kubernetes removes the custom resource, and revokes the
in-cluster rays before it deletes the ray group. Delete the namespace last: while it is being deleted, the
custom resources in it still wait for the operator.

## Tested

`deploy/ci/k3d-operator.sh` (job *End-to-end on k3d*) applies these files with the sample values of the table
replaced, requires every custom resource to be `Ready` with the operator's `managed_by` marker in the Admin API
and the Ingress to publish its application, and leaves them installed for the feature tour (area
`kubernetes`, [`test/e2e/tour/catalogue/kubernetes.yaml`](../../../test/e2e/tour/catalogue/kubernetes.yaml)).
After the tour, `deploy/ci/k3d-operator.sh down` deletes them and requires nothing of them to be left in
ZeroRay. `go test ./deploy/` checks that every file parses and, with `KUBEBUILDER_ASSETS`, that a real API
server with the operator's CRDs accepts the custom resources.
