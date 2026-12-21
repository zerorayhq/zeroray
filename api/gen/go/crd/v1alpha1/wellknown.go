package v1alpha1

// Names fixed by ADR-0085 (decisions 6 and 11 and the amendments of
// 2026-12-19) for the operator and its users.
const (
	// Finalizer is added to every custom resource before the first create.
	Finalizer = Group + "/finalizer"

	// ManagedByTool is managed_by.tool on every resource the operator writes.
	// managed_by.id is <instance>/<namespace>/<Kind>/<name>, with an empty
	// namespace for cluster-scoped kinds.
	ManagedByTool = "kubernetes-operator"

	// AnnotationAdoptID names the ID of an existing resource to adopt; it is
	// honoured only when the operator configuration lists that ID for this
	// custom resource (ADR-0085 decision 6, adoption case 2).
	AnnotationAdoptID = Group + "/adopt-id"
	// AnnotationDeletionPolicy with the value DeletionPolicyRetain makes the
	// operator clear managed_by instead of deleting the resource.
	AnnotationDeletionPolicy = Group + "/deletion-policy"
	// DeletionPolicyRetain keeps the resource in ZeroRay, unmanaged.
	DeletionPolicyRetain = "Retain"
)

// Condition types (ADR-0085 decision 6).
const (
	// ConditionSynced is true when the last reconcile of this generation wrote
	// the spec to ZeroRay.
	ConditionSynced = "Synced"
	// ConditionReady is true when the object is usable.
	ConditionReady = "Ready"
)

// Reasons of a true condition and of a Ready condition that is not true
// (ADR-0085, amendments of 2026-12-19, item 9).
const (
	// ReasonSynced is the reason of a true Synced condition.
	ReasonSynced = "Synced"
	// ReasonReady is the reason of a true Ready condition.
	ReasonReady = "Ready"
	// ReasonNotSynced: Ready is false because Synced is not true.
	ReasonNotSynced = "NotSynced"
	// ReasonDisabled: Ready is false because a policy kind is disabled.
	ReasonDisabled = "Disabled"
	// ReasonNoPolicy: Ready is false because an Application has no
	// policyRef, so it is denied (section 7.4 rule 5). ReasonDependencyNotReady
	// is the Ready reason for a referenced object that is not ready.
	ReasonNoPolicy = "NoPolicy"
	// ReasonNoRayOnline: Ready is false because a RayGroup with in-cluster
	// rays (spec.rays) has none of them online yet (ADR-0085 decision 6).
	ReasonNoRayOnline = "NoRayOnline"
)

// Reasons of a Synced condition that is not true (ADR-0085 decisions 3 and 6
// and the amendments of 2026-12-19, items 5 and 6).
const (
	ReasonAPIError           = "ApiError"
	ReasonDependencyNotReady = "DependencyNotReady"
	ReasonOwnershipConflict  = "OwnershipConflict"
	ReasonPolicyNotAllowed   = "PolicyNotAllowed"
	ReasonRayGroupNotAllowed = "RayGroupNotAllowed"
	ReasonSecretNotFound     = "SecretNotFound"
	ReasonServerUnsupported  = "ServerUnsupported"
	ReasonUnauthorized       = "Unauthorized"
	ReasonForbidden          = "Forbidden"
	// ReasonInvalidSpec: the spec cannot be sent as it is, for example an
	// operator-defaulted name longer than the API allows, or an explicit name
	// outside the object's own namespace (ADR-0085, amendments of 2026-12-19,
	// items 5 and 6). The message names the member; nothing is written.
	ReasonInvalidSpec = "InvalidSpec"
)

// Event reasons besides the condition reasons (ADR-0085 decision 6).
const (
	// EventDriftCorrected is emitted with the member paths (never values)
	// when the operator corrects a change made elsewhere.
	EventDriftCorrected = "DriftCorrected"
	// EventResourceReleased is emitted when a deleted custom resource leaves
	// its resource in ZeroRay (Retain, or a marker that no longer names it).
	EventResourceReleased = "ResourceReleased"
	// EventTokenExpiring warns that an API token of the operator expires soon.
	EventTokenExpiring = "TokenExpiring"
	// EventRayEnrolled: an in-cluster ray enrolled with the token of its
	// ordinal and was accepted for it (ADR-0085 decision 3.4).
	EventRayEnrolled = "RayEnrolled"
	// EventRayRejected (warning): a ray used an ordinal's enrollment token
	// but does not match that ordinal (another group or another pod's host
	// name); it was revoked and deleted and a new token was issued.
	EventRayRejected = "RayRejected"
	// EventRayRevoked: the operator revoked and deleted an in-cluster ray
	// (scale-down, lost identity volume, revoked or deleted elsewhere, or
	// the RayGroup's deletion).
	EventRayRevoked = "RayRevoked"
)

// Names of the objects that the operator runs for a RayGroup with spec.rays
// (ADR-0085 decision 3.4), all in the RayGroup's namespace and owned by it.
const (
	// RayStatefulSetSuffix: the StatefulSet <name>-ray; its pods are
	// <name>-ray-<ordinal>.
	RayStatefulSetSuffix = "-ray"
	// RayEnrollmentSecretSuffix: the Secret <name>-ray-enrollment, whose key
	// <pod name> holds the pod's enrollment token until it is used (then
	// the empty string).
	RayEnrollmentSecretSuffix = "-ray-enrollment"
	// LabelRayGroup on the StatefulSet, its pods, the Secret and the
	// NetworkPolicy names the RayGroup.
	LabelRayGroup = Group + "/ray-group"
)

// EventNamespaceClusterScoped is the namespace of Events about cluster-scoped
// objects such as ClusterAccessPolicy (ADR-0085, amendments of 2026-12-19,
// item 9).
const EventNamespaceClusterScoped = "default"

// The Ingress adapter (ADR-0085 decision 11, FR-ADM-09): an Ingress whose
// IngressClass names IngressController becomes one operator-owned
// Application per host rule. The annotation reference is in api/crd/README.md.
const (
	// IngressController is spec.controller of the IngressClasses that the
	// operator serves. Their spec.parameters name a ZeroRayIngressParameters.
	IngressController = Group + "/ingress-controller"

	// AnnotationPolicy (required) names the policy of the Ingress's
	// applications: <name> of an AccessPolicy of the Ingress's namespace, or
	// IngressPolicyClusterPrefix<name> of a ClusterAccessPolicy that the
	// class's parameters list and that admits the namespace. Without it
	// nothing is published (section 7.4 rule 5).
	AnnotationPolicy = Group + "/policy"
	// AnnotationRayGroup names the ray group: <name> of a RayGroup of the
	// Ingress's namespace, or IngressRayGroupExternalPrefix<id> of an external
	// ray group that the operator configuration admits for the namespace.
	// Absent: defaultRayGroupRef of the class's parameters.
	AnnotationRayGroup = Group + "/ray-group"
	// AnnotationBackendProtocol is http (default) or https.
	AnnotationBackendProtocol = Group + "/backend-protocol"
	// AnnotationTLSVerify is true or false: http.tls_verify.
	AnnotationTLSVerify = Group + "/tls-verify"
	// AnnotationCABundleSecret names a Secret of the Ingress's namespace
	// whose key IngressCABundleDefaultKey, or <secret>/<key>, holds
	// http.ca_bundle_pem.
	AnnotationCABundleSecret = Group + "/ca-bundle-secret"
	// AnnotationName is the application's name (portal tile); absent: the slug.
	AnnotationName = Group + "/name"
	// AnnotationDescription is the application's description.
	AnnotationDescription = Group + "/description"

	// IngressPolicyClusterPrefix marks a ClusterAccessPolicy in AnnotationPolicy.
	IngressPolicyClusterPrefix = "cluster/"
	// IngressRayGroupExternalPrefix marks an external ray group ID in
	// AnnotationRayGroup.
	IngressRayGroupExternalPrefix = "external/"
	// IngressCABundleDefaultKey is the Secret key of AnnotationCABundleSecret
	// when the annotation names no key.
	IngressCABundleDefaultKey = "ca.crt"
	// LabelIngress on a generated Application names its Ingress.
	LabelIngress = Group + "/ingress"
)

// Event reasons of the Ingress adapter, on the Ingress. Every rejection
// names the rule it broke; a rejected Ingress publishes nothing, and the
// Applications it generated before are deleted.
const (
	EventIngressRejectedParameters = "RejectedParameters"
	EventIngressRejectedNamespace  = "RejectedNamespace"
	EventIngressRejectedHost       = "RejectedHost"
	EventIngressRejectedPath       = "RejectedPath"
	EventIngressRejectedBackend    = "RejectedBackend"
	EventIngressRejectedPolicy     = "RejectedPolicy"
	EventIngressRejectedRayGroup   = "RejectedRayGroup"
	EventIngressRejectedProtocol   = "RejectedProtocol"
	EventIngressRejectedAnnotation = "RejectedAnnotation"
	// EventIngressRejectedConflict: an Application of the generated name
	// exists and is not controlled by this Ingress; it is left alone.
	EventIngressRejectedConflict = "RejectedConflict"
	// EventIngressTLSIgnored (warning): spec.tls is ignored, the data plane
	// terminates TLS with the installation's certificate.
	EventIngressTLSIgnored = "TLSIgnored"
	// EventIngressServicePortUnresolved (warning): a named service port
	// cannot be resolved yet; that rule's application keeps its current
	// target Service and port (or is not created yet) while the rest of the Ingress applies.
	EventIngressServicePortUnresolved = "ServicePortUnresolved"
	// EventIngressPublished: the Ingress's Applications are created or
	// updated.
	EventIngressPublished = "Published"
	// EventIngressApplicationRemoved: a generated Application was deleted,
	// because the Ingress was rejected, lost a rule or left the class.
	EventIngressApplicationRemoved = "ApplicationRemoved"
	// EventIngressApplicationNotSynced (warning): a generated Application
	// reports Synced=False, for example a slug that is already taken (409).
	EventIngressApplicationNotSynced = "ApplicationNotSynced"
)
