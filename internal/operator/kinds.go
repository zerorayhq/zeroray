package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"time"
	"unicode/utf8"

	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/zerorayhq/zeroray/api/gen/go/crd/v1alpha1"
)

// maxNameLength is the Admin API maxLength of policy and ray group names.
const maxNameLength = 100

// resolveName returns the API name of a policy or ray group: spec.name, or
// the default <namespace>/<name> (<name> for cluster-scoped kinds). A
// default over 100 characters is not truncated, and an explicit name that
// could take another custom resource's default is refused (ADR-0085,
// amendments of 2026-12-19, items 4 to 6). The API compares these names
// case-insensitively, so the namespace prefix is compared that way too.
func resolveName(obj client.Object, explicit *string) (string, *condError) {
	ns := obj.GetNamespace()
	if explicit != nil && *explicit != "" {
		name := *explicit
		prefix, _, hasSlash := strings.Cut(name, "/")
		switch {
		case ns == "" && hasSlash:
			return "", condf(v1alpha1.ReasonInvalidSpec,
				"spec.name %q contains /; a cluster-scoped object's name must not have the form <namespace>/..., which is another custom resource's default name", name)
		case ns != "" && !hasSlash:
			return "", condf(v1alpha1.ReasonInvalidSpec,
				"spec.name %q must start with %s/; a name without / could take a ClusterAccessPolicy's default name", name, ns)
		case ns != "" && !strings.EqualFold(prefix, ns):
			return "", condf(v1alpha1.ReasonInvalidSpec,
				"spec.name %q must start with %s/, this object's namespace; it would take another custom resource's default name", name, ns)
		}
		if utf8.RuneCountInString(name) > maxNameLength {
			return "", condf(v1alpha1.ReasonInvalidSpec, "spec.name is longer than %d characters", maxNameLength)
		}
		return name, nil
	}
	name := obj.GetName()
	if ns != "" {
		name = ns + "/" + name
	}
	if utf8.RuneCountInString(name) > maxNameLength {
		return "", condf(v1alpha1.ReasonInvalidSpec,
			"the default name %q is longer than %d characters and is not truncated; set spec.name", name, maxNameLength)
	}
	return name, nil
}

// ---- RayGroup ----

type rayGroupKind struct{}

func (rayGroupKind) Kind() string             { return KindRayGroup }
func (rayGroupKind) Collection() string       { return collRayGroups }
func (rayGroupKind) Role() Role               { return RoleSystemAdministrator }
func (rayGroupKind) NewObject() client.Object { return &v1alpha1.RayGroup{} }

func (rayGroupKind) Status(o client.Object) commonStatus {
	s := &o.(*v1alpha1.RayGroup).Status
	return commonStatus{&s.ID, &s.ETag, &s.ObservedGeneration, &s.LastSyncTime, &s.Conditions}
}

func (rayGroupKind) Plan(_ context.Context, _ *Reconciler, o client.Object) (*plan, *condError) {
	rg := o.(*v1alpha1.RayGroup)
	name, c := resolveName(rg, rg.Spec.Name)
	if c != nil {
		return nil, c
	}
	body := object{"name": name}
	if rg.Spec.Description != nil {
		body["description"] = *rg.Spec.Description
	}
	completeDesired(body, v1alpha1.RayGroupAPIDefaults, v1alpha1.RayGroupClearableMembers)
	return &plan{Body: body, DepsReady: true}, nil
}

// AfterSync runs the in-cluster rays of spec.rays once the ray group
// exists (ADR-0085 decision 3.4).
func (rayGroupKind) AfterSync(ctx context.Context, r *Reconciler, o client.Object, p *plan, cur object, etag string) (object, string, *condError) {
	rg := o.(*v1alpha1.RayGroup)
	return cur, etag, r.reconcileRays(ctx, rg, wantedRays(rg), &p.RequeueAfter)
}

// BeforeRelease revokes and deletes the in-cluster rays and their tokens
// before the ray group is deleted or released (ADR-0085 decision 6: "For a
// RayGroup with in-cluster rays, the rays are revoked first").
func (rayGroupKind) BeforeRelease(ctx context.Context, r *Reconciler, o client.Object) *condError {
	var ignored time.Duration
	return r.reconcileRays(ctx, o.(*v1alpha1.RayGroup), 0, &ignored)
}

func (rayGroupKind) Observe(o client.Object, cur object, _ *plan) {
	s := &o.(*v1alpha1.RayGroup).Status
	s.RayCount = intMember(cur, "ray_count")
	s.OnlineCount = intMember(cur, "online_count")
	s.ApplicationCount = intMember(cur, "application_count")
}

// Ready: synced, and with in-cluster rays at least one of them online
// (ADR-0085 decision 6).
func (rayGroupKind) Ready(o client.Object, _ object, _ *plan) (bool, string, string) {
	rg := o.(*v1alpha1.RayGroup)
	if wantedRays(rg) == 0 {
		return true, v1alpha1.ReasonReady, "The ray group exists in ZeroRay."
	}
	ok, msg := raysReady(rg)
	if !ok {
		return false, v1alpha1.ReasonNoRayOnline, msg
	}
	return true, v1alpha1.ReasonReady, "The ray group exists in ZeroRay. " + msg
}

func intMember(o object, k string) *int64 {
	n, ok := o[k].(json.Number)
	if !ok {
		return nil
	}
	v, err := n.Int64()
	if err != nil {
		return nil
	}
	return &v
}

// ---- AccessPolicy and ClusterAccessPolicy ----

type policyKind struct{ cluster bool }

func (k policyKind) Kind() string {
	if k.cluster {
		return KindClusterAccessPolicy
	}
	return KindAccessPolicy
}
func (policyKind) Collection() string { return collPolicies }
func (policyKind) Role() Role         { return RolePolicyAdministrator }
func (k policyKind) NewObject() client.Object {
	if k.cluster {
		return &v1alpha1.ClusterAccessPolicy{}
	}
	return &v1alpha1.AccessPolicy{}
}

func policyStatus(o client.Object) *v1alpha1.PolicyStatus {
	if c, ok := o.(*v1alpha1.ClusterAccessPolicy); ok {
		return &c.Status
	}
	return &o.(*v1alpha1.AccessPolicy).Status
}

func (policyKind) Status(o client.Object) commonStatus {
	s := policyStatus(o)
	return commonStatus{&s.ID, &s.ETag, &s.ObservedGeneration, &s.LastSyncTime, &s.Conditions}
}

type policySpec struct {
	kind        string
	explicit    *string
	description *string
	enabled     *bool
	document    []byte
}

func specOfPolicy(o client.Object) policySpec {
	if c, ok := o.(*v1alpha1.ClusterAccessPolicy); ok {
		return policySpec{explicit: c.Spec.Name, description: c.Spec.Description, kind: c.Spec.Kind, enabled: c.Spec.Enabled, document: c.Spec.Document.Raw}
	}
	a := o.(*v1alpha1.AccessPolicy)
	return policySpec{explicit: a.Spec.Name, description: a.Spec.Description, kind: a.Spec.Kind, enabled: a.Spec.Enabled, document: a.Spec.Document.Raw}
}

func (policyKind) Plan(_ context.Context, _ *Reconciler, o client.Object) (*plan, *condError) {
	s := specOfPolicy(o)
	name, c := resolveName(o, s.explicit)
	if c != nil {
		return nil, c
	}
	dec := json.NewDecoder(bytes.NewReader(s.document))
	dec.UseNumber()
	var doc object
	if err := dec.Decode(&doc); err != nil || doc == nil {
		return nil, condf(v1alpha1.ReasonInvalidSpec, "spec.document is not a JSON object")
	}
	body := object{"name": name, "kind": s.kind, "document": doc}
	if s.description != nil {
		body["description"] = *s.description
	}
	if s.enabled != nil {
		body["enabled"] = *s.enabled
	}
	completeDesired(body, v1alpha1.PolicyAPIDefaults, v1alpha1.PolicyClearableMembers)
	// kind is not in PolicyUpdate (immutable, ADR-0085 amendment 7).
	return &plan{Body: body, Immutable: []string{"kind"}, DepsReady: true}, nil
}

func (policyKind) AfterSync(_ context.Context, _ *Reconciler, _ client.Object, _ *plan, cur object, etag string) (object, string, *condError) {
	return cur, etag, nil
}

func (policyKind) Observe(o client.Object, cur object, _ *plan) {
	s := policyStatus(o)
	s.Version = intMember(cur, "version")
	s.UsedBy = nil
	if u, ok := cur["used_by"].(object); ok {
		s.UsedBy = &v1alpha1.PolicyUsedBy{Applications: stringList(u["applications"]), Policies: stringList(u["policies"])}
	}
}

func stringList(v any) []string {
	arr, _ := v.([]any)
	var out []string
	for _, x := range arr {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// Ready: synced and enabled.
func (policyKind) Ready(_ client.Object, cur object, _ *plan) (bool, string, string) {
	if en, ok := cur["enabled"].(bool); ok && !en {
		return false, v1alpha1.ReasonDisabled, "The policy is disabled; it denies every request (section 7.4)."
	}
	return true, v1alpha1.ReasonReady, "The policy is enabled in ZeroRay."
}
