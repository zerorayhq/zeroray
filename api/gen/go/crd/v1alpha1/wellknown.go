package v1alpha1

// Names fixed by ADR-0085 decisions 6 and 11 for the operator and its users.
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

// Reasons of a Synced condition that is not true (ADR-0085 decisions 3 and 6).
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
	// operator-defaulted name longer than the API allows (ADR-0085, amendments
	// of 2026-12-19). The message names the member; nothing is written.
	ReasonInvalidSpec = "InvalidSpec"
)

// Event reasons named by ADR-0085 decision 6.
const (
	// EventDriftCorrected is emitted with the member paths (never values)
	// when the operator corrects a change made elsewhere.
	EventDriftCorrected = "DriftCorrected"
)
