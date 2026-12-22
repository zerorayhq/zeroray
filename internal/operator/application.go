package operator

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/zerorayhq/zeroray/api/gen/go/crd/v1alpha1"
)

// secretSetFlags maps a write-only path to the read-only member that
// reports a stored value (admin.yaml ApplicationRemote).
//
// #nosec G101 -- member paths, not credentials.
var secretSetFlags = map[string]string{
	"remote.credentials.password":        "remote.credentials.password_set",
	"remote.credentials.private_key_pem": "remote.credentials.private_key_set",
}

type applicationKind struct{}

func (applicationKind) Kind() string             { return KindApplication }
func (applicationKind) Collection() string       { return collApplications }
func (applicationKind) Role() Role               { return RoleSystemAdministrator }
func (applicationKind) NewObject() client.Object { return &v1alpha1.Application{} }

func (applicationKind) Status(o client.Object) commonStatus {
	s := &o.(*v1alpha1.Application).Status
	return commonStatus{&s.ID, &s.ETag, &s.ObservedGeneration, &s.LastSyncTime, &s.Conditions}
}

func isReady(conds []metav1.Condition) bool {
	return meta.IsStatusConditionTrue(conds, v1alpha1.ConditionReady)
}

func (r *Reconciler) namespaceLabels(ctx context.Context, ns string) (map[string]string, *condError) {
	var n corev1.Namespace
	if err := r.Reader.Get(ctx, types.NamespacedName{Name: ns}, &n); err != nil {
		return nil, &condError{Reason: v1alpha1.ReasonAPIError, Message: "read namespace " + ns + ": " + err.Error(), Retry: true}
	}
	return n.Labels, nil
}

// externalRayGroup checks the consent of the cluster administrator for an
// external ray group (ADR-0085 decision 3.1). A refusal is a withdrawal: the
// application is not written and an existing assignment is cleared
// (amendments of 2026-12-19, item 9.1b).
func (r *Reconciler) externalRayGroup(ctx context.Context, ns, id string) *condError {
	for _, g := range r.Settings.ExternalRayGroups {
		if !strings.EqualFold(g.ID, id) {
			continue
		}
		lbls, c := r.namespaceLabels(ctx, ns)
		if c != nil {
			return c
		}
		ok, err := selectorMatches(g.AllowedNamespaces.LabelSelector(), lbls)
		if err != nil || !ok {
			return condf(v1alpha1.ReasonRayGroupNotAllowed,
				"external ray group %s does not admit namespace %s in the operator configuration; the application is not written, and an existing policy assignment is cleared", id, ns)
		}
		return nil
	}
	return condf(v1alpha1.ReasonRayGroupNotAllowed,
		"external ray group %s is not listed in the operator configuration; the application is not written, and an existing policy assignment is cleared", id)
}

func (applicationKind) Plan(ctx context.Context, r *Reconciler, o client.Object) (*plan, *condError) {
	app := o.(*v1alpha1.Application)
	ns := app.Namespace
	body, err := toObject(app.Spec)
	if err != nil {
		return nil, condf(v1alpha1.ReasonInvalidSpec, "spec: %v", err)
	}
	delete(body, "rayGroupRef")
	delete(body, "policyRef")
	delete(body, "valuesFrom")
	p := &plan{DepsReady: true}
	notReady := func(msg string) {
		p.DepsReady = false
		if p.DepsMessage == "" {
			p.DepsMessage = msg
		}
	}

	// Consent first: withdrawn consent for an external ray group or a
	// policy clears the assignment whatever the state of the other
	// references (ADR-0085, amendments of 2026-12-19, items 9.1 and 9.1b),
	// so an application never stays live through a ray group or under a
	// policy its namespace may no longer use.
	ref := app.Spec.RayGroupRef
	if ref.Name == "" && ref.ID != "" {
		if c := r.externalRayGroup(ctx, ns, ref.ID); c != nil {
			if c.Reason == v1alpha1.ReasonRayGroupNotAllowed {
				return &plan{Withdrawn: c}, nil
			}
			return nil, c
		}
	}

	// The policy: an AccessPolicy of this namespace or a ClusterAccessPolicy that
	// admits it (decision 3.2, owner decision 6).
	if pr := app.Spec.PolicyRef; pr != nil {
		if !r.Tokens.Has(RolePolicyAdministrator) {
			return nil, &condError{Reason: v1alpha1.ReasonForbidden, NoToken: true,
				Message: "spec.policyRef needs the operator's Policy Administrator API token; nothing is written"}
		}
		var st v1alpha1.PolicyStatus
		var pkind, refKind, refNS string
		switch pr.Kind {
		case "", KindAccessPolicy:
			var ap v1alpha1.AccessPolicy
			if err := r.Client.Get(ctx, types.NamespacedName{Namespace: ns, Name: pr.Name}, &ap); err != nil {
				if apierrors.IsNotFound(err) {
					return nil, condf(v1alpha1.ReasonDependencyNotReady, "AccessPolicy %s does not exist", pr.Name)
				}
				return nil, &condError{Reason: v1alpha1.ReasonAPIError, Message: err.Error(), Retry: true}
			}
			st, pkind, refKind, refNS = ap.Status, ap.Spec.Kind, KindAccessPolicy, ns
		case KindClusterAccessPolicy:
			var cp v1alpha1.ClusterAccessPolicy
			if err := r.Client.Get(ctx, types.NamespacedName{Name: pr.Name}, &cp); err != nil {
				if apierrors.IsNotFound(err) {
					return nil, condf(v1alpha1.ReasonDependencyNotReady, "ClusterAccessPolicy %s does not exist", pr.Name)
				}
				return nil, &condError{Reason: v1alpha1.ReasonAPIError, Message: err.Error(), Retry: true}
			}
			lbls, c := r.namespaceLabels(ctx, ns)
			if c != nil {
				return nil, c
			}
			if ok, err := selectorMatches(cp.Spec.AllowedNamespaces, lbls); err != nil || !ok {
				return &plan{Withdrawn: condf(v1alpha1.ReasonPolicyNotAllowed,
					"ClusterAccessPolicy %s does not admit namespace %s in spec.allowedNamespaces; the policy is not assigned, and an existing assignment is cleared", pr.Name, ns)}, nil
			}
			st, pkind, refKind, refNS = cp.Status, cp.Spec.Kind, KindClusterAccessPolicy, ""
		default:
			return nil, condf(v1alpha1.ReasonInvalidSpec, "spec.policyRef.kind must be AccessPolicy or ClusterAccessPolicy")
		}
		if pkind != "policy" {
			return nil, condf(v1alpha1.ReasonInvalidSpec, "%s %s has kind %q; only kind policy can be assigned", refKind, pr.Name, pkind)
		}
		if st.ID == "" {
			return nil, condf(v1alpha1.ReasonDependencyNotReady, "policy %s has no ID yet", pr.Name)
		}
		if c := r.verifyReference(ctx, RolePolicyAdministrator, collPolicies, st.ID, refKind, refNS, pr.Name); c != nil {
			return nil, c
		}
		id := st.ID
		p.AssignPolicy = &id
		if !isReady(st.Conditions) {
			notReady("policy " + pr.Name + " is not ready")
		}
	}

	// Ray group: a RayGroup of this namespace or an admitted external ID.
	switch {
	case (ref.Name == "") == (ref.ID == ""):
		return nil, condf(v1alpha1.ReasonInvalidSpec, "spec.rayGroupRef needs exactly one of name and id")
	case ref.Name != "":
		var rg v1alpha1.RayGroup
		if err := r.Client.Get(ctx, types.NamespacedName{Namespace: ns, Name: ref.Name}, &rg); err != nil {
			if apierrors.IsNotFound(err) {
				return nil, condf(v1alpha1.ReasonDependencyNotReady, "RayGroup %s does not exist", ref.Name)
			}
			return nil, &condError{Reason: v1alpha1.ReasonAPIError, Message: err.Error(), Retry: true}
		}
		if rg.Status.ID == "" {
			return nil, condf(v1alpha1.ReasonDependencyNotReady, "RayGroup %s has no ID yet", ref.Name)
		}
		if c := r.verifyReference(ctx, RoleSystemAdministrator, collRayGroups, rg.Status.ID, KindRayGroup, ns, ref.Name); c != nil {
			return nil, c
		}
		body["ray_group_id"] = rg.Status.ID
		if !isReady(rg.Status.Conditions) {
			notReady("RayGroup " + ref.Name + " is not ready")
		}
	default:
		// Consent checked above.
		body["ray_group_id"] = strings.ToLower(ref.ID)
	}

	// valuesFrom: Secrets and ConfigMaps of this namespace (ADR-0085
	// decision 4). Values are never logged or stored.
	p.Secrets = map[string]secretValue{}
	p.Versions = map[string]v1alpha1.ValuesFromVersion{}
	paths := make([]string, 0, len(app.Spec.ValuesFrom))
	for k := range app.Spec.ValuesFrom {
		paths = append(paths, k)
	}
	sort.Strings(paths)
	for _, path := range paths {
		src := app.Spec.ValuesFrom[path]
		if !slices.Contains(v1alpha1.ApplicationValuesFromPaths, path) {
			return nil, condf(v1alpha1.ReasonInvalidSpec, "spec.valuesFrom: %s is not an allowed path", path)
		}
		secretOnly := slices.Contains(v1alpha1.ApplicationSecretValuesFromPaths, path)
		var val string
		var ver v1alpha1.ValuesFromVersion
		switch {
		case src.SecretKeyRef != nil && src.ConfigMapKeyRef == nil:
			var s corev1.Secret
			if err := r.Client.Get(ctx, types.NamespacedName{Namespace: ns, Name: src.SecretKeyRef.Name}, &s); err != nil {
				if apierrors.IsNotFound(err) {
					return nil, condf(v1alpha1.ReasonSecretNotFound, "spec.valuesFrom[%s]: Secret %s does not exist", path, src.SecretKeyRef.Name)
				}
				return nil, &condError{Reason: v1alpha1.ReasonAPIError, Message: err.Error(), Retry: true}
			}
			raw, ok := s.Data[src.SecretKeyRef.Key]
			if !ok {
				return nil, condf(v1alpha1.ReasonSecretNotFound, "spec.valuesFrom[%s]: Secret %s has no key %s", path, src.SecretKeyRef.Name, src.SecretKeyRef.Key)
			}
			val, ver = string(raw), v1alpha1.ValuesFromVersion{UID: string(s.UID), ResourceVersion: s.ResourceVersion}
		case src.ConfigMapKeyRef != nil && src.SecretKeyRef == nil:
			if secretOnly {
				return nil, condf(v1alpha1.ReasonInvalidSpec, "spec.valuesFrom[%s] is write-only and comes only from a Secret", path)
			}
			var cm corev1.ConfigMap
			if err := r.Client.Get(ctx, types.NamespacedName{Namespace: ns, Name: src.ConfigMapKeyRef.Name}, &cm); err != nil {
				if apierrors.IsNotFound(err) {
					return nil, condf(v1alpha1.ReasonSecretNotFound, "spec.valuesFrom[%s]: ConfigMap %s does not exist", path, src.ConfigMapKeyRef.Name)
				}
				return nil, &condError{Reason: v1alpha1.ReasonAPIError, Message: err.Error(), Retry: true}
			}
			v, ok := cm.Data[src.ConfigMapKeyRef.Key]
			if !ok {
				return nil, condf(v1alpha1.ReasonSecretNotFound, "spec.valuesFrom[%s]: ConfigMap %s has no key %s", path, src.ConfigMapKeyRef.Name, src.ConfigMapKeyRef.Key)
			}
			val, ver = v, v1alpha1.ValuesFromVersion{UID: string(cm.UID), ResourceVersion: cm.ResourceVersion}
		default:
			return nil, condf(v1alpha1.ReasonInvalidSpec, "spec.valuesFrom[%s] needs exactly one of secretKeyRef and configMapKeyRef", path)
		}
		p.Versions[path] = ver
		if secretOnly {
			if !parentPresent(body, path) {
				return nil, condf(v1alpha1.ReasonInvalidSpec, "spec.valuesFrom[%s] needs spec.%s", path, path[:strings.LastIndex(path, ".")])
			}
			p.Secrets[path] = secretValue{Value: val, Version: ver, SetFlag: secretSetFlags[path]}
			continue
		}
		setPath(body, path, val)
	}
	completeDesired(body, v1alpha1.ApplicationAPIDefaults, v1alpha1.ApplicationClearableMembers)
	p.Body = body
	return p, nil
}

// AfterSync makes the assignment match the plan: the referenced policy, or
// none without policyRef (ADR-0085, amendments of 2026-12-19, item 9.1).
func (applicationKind) AfterSync(ctx context.Context, r *Reconciler, o client.Object, p *plan, cur object, etag string) (object, string, *condError) {
	return r.assignPolicy(ctx, o, p.AssignPolicy, cur, etag, p.WasSynced)
}

// assignPolicy sets the application's policy to want (nil: none) with the
// Policy Administrator token, If-Match, and the same re-read and ownership
// check after 412 as every other write (ADR-0085 decision 6).
func (r *Reconciler) assignPolicy(ctx context.Context, o client.Object, want *string, cur object, etag string, wasSynced bool) (object, string, *condError) {
	id, _ := cur["id"].(string)
	for range maxWriteAttempts {
		have, _ := cur["policy_id"].(string)
		if (want == nil && have == "") || (want != nil && strings.EqualFold(have, *want)) {
			return cur, etag, nil
		}
		if r.ownershipOf(o, cur) == claimedElsewhere {
			tool, mid, _ := markerOf(cur)
			return nil, "", condf(v1alpha1.ReasonOwnershipConflict, "resource %s is managed by %q with id %q", id, tool, mid)
		}
		if !r.Tokens.Has(RolePolicyAdministrator) {
			return nil, "", &condError{Reason: v1alpha1.ReasonForbidden, NoToken: true,
				Message: fmt.Sprintf("application %s has policy %s assigned, which must be cleared; that needs the operator's Policy Administrator API token", id, have)}
		}
		resp, newETag, err := r.API.AssignPolicy(ctx, id, etag, want)
		if statusOf(err) == http.StatusPreconditionFailed {
			cur, etag, err = r.API.Get(ctx, RoleSystemAdministrator, collApplications, id)
			if err != nil {
				return nil, "", apiCond(err, "read after 412")
			}
			continue
		}
		if err != nil {
			return nil, "", apiCond(err, "assign policy")
		}
		if wasSynced {
			r.Recorder.Eventf(o, nil, "Normal", v1alpha1.EventDriftCorrected, "Update",
				"Corrected changes made outside the operator: policy_id")
			r.Metrics.DriftCorrections.WithLabelValues(KindApplication).Inc()
		}
		return resp, newETag, nil
	}
	return nil, "", &condError{Reason: v1alpha1.ReasonAPIError, Message: "the resource kept changing concurrently (412)", Retry: true}
}

// withdrawAssignment handles withdrawn consent: the referenced policy or
// external ray group is no longer allowed in the namespace, so the
// assignment of an existing application is cleared and nothing else is
// written; the result is the PolicyNotAllowed or RayGroupNotAllowed
// condition (ADR-0085, amendments of 2026-12-19, items 9.1 and 9.1b). Only
// a resource that carries this object's marker is cleared: an unmarked one
// is left alone, because the withdrawal path restores no marker and must
// not write what the operator cannot prove is its own.
func (r *Reconciler) withdrawAssignment(ctx context.Context, obj client.Object, st commonStatus, p *plan) *condError {
	if *st.ID == "" {
		return p.Withdrawn
	}
	cur, etag, err := r.API.Get(ctx, RoleSystemAdministrator, collApplications, *st.ID)
	if statusOf(err) == http.StatusNotFound {
		return p.Withdrawn
	}
	if err != nil {
		return apiCond(err, "read")
	}
	switch r.ownershipOf(obj, cur) {
	case claimedElsewhere:
		tool, mid, _ := markerOf(cur)
		return condf(v1alpha1.ReasonOwnershipConflict, "resource %s is managed by %q with id %q", *st.ID, tool, mid)
	case unmarked:
		return &condError{Reason: p.Withdrawn.Reason, Message: p.Withdrawn.Message +
			"; resource " + *st.ID + " carries no managed_by marker, so the operator does not clear its assignment"}
	case ownedByUs:
	}
	cur, etag, c := r.assignPolicy(ctx, obj, nil, cur, etag, false)
	if c != nil {
		return c
	}
	*st.ETag = etag
	if a, ok := obj.(*v1alpha1.Application); ok {
		a.Status.PolicyID = nil
		if pid, ok := cur["policy_id"].(string); ok {
			a.Status.PolicyID = &pid
		}
	}
	return p.Withdrawn
}

// verifyReference checks that the resource named by a referenced custom
// resource's .status.id carries that custom resource's marker, so a forged
// status cannot point an application at another resource (ADR-0085,
// amendments of 2026-12-19, item 9.1a).
func (r *Reconciler) verifyReference(ctx context.Context, role Role, coll, id, kind, ns, name string) *condError {
	cur, _, err := r.API.Get(ctx, role, coll, id)
	if statusOf(err) == http.StatusNotFound {
		return condf(v1alpha1.ReasonDependencyNotReady, "%s %s: resource %s does not exist in ZeroRay", kind, name, id)
	}
	if err != nil {
		return apiCond(err, "read "+kind+" "+name)
	}
	if tool, mid, _ := markerOf(cur); tool != v1alpha1.ManagedByTool || mid != r.markerIDOf(kind, ns, name) {
		return condf(v1alpha1.ReasonDependencyNotReady,
			"%s %s: resource %s in its status.id is not marked for it (managed_by tool %q, id %q); it is not used", kind, name, id, tool, mid)
	}
	return nil
}

func (applicationKind) Observe(o client.Object, cur object, p *plan) {
	s := &o.(*v1alpha1.Application).Status
	s.Hostname, s.PolicyID = nil, nil
	if h, ok := cur["hostname"].(string); ok {
		s.Hostname = &h
	}
	if pid, ok := cur["policy_id"].(string); ok {
		s.PolicyID = &pid
	}
	if len(p.Versions) == 0 {
		s.ValuesFromVersions = nil
	} else {
		s.ValuesFromVersions = p.Versions
	}
}

// Ready: synced, and its ray group and policy are ready (ADR-0085 decision 6).
func (applicationKind) Ready(_ client.Object, _ object, p *plan) (bool, string, string) {
	if p.AssignPolicy == nil {
		return false, v1alpha1.ReasonNoPolicy, "No policyRef: the application is denied until a policy is assigned (section 7.4 rule 5)."
	}
	if !p.DepsReady {
		return false, v1alpha1.ReasonDependencyNotReady, p.DepsMessage
	}
	return true, v1alpha1.ReasonReady, "The application, its ray group and its policy are ready."
}
