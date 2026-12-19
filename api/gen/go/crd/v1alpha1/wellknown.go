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
