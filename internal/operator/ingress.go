package operator

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/zerorayhq/zeroray/api/gen/go/crd/v1alpha1"
)

// KindZeroRayIngressParameters is the kind of the IngressClass parameters.
const KindZeroRayIngressParameters = "ZeroRayIngressParameters"

// baseDomainTTL bounds how long the base domain of GET /settings is reused.
const baseDomainTTL = time.Minute

// slugPattern is the Admin API pattern of an application slug (a DNS label).
var slugPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// secretKeyPattern is the pattern of a Secret key.
var secretKeyPattern = regexp.MustCompile(`^[-._a-zA-Z0-9]+$`)

// IngressReconciler is the Ingress adapter (ADR-0085 decision 11,
// FR-ADM-09): an Ingress of an IngressClass with the controller
// zeroray.io/ingress-controller becomes one Application custom resource per
// host rule, controlled by the Ingress. The Application reconciler does the
// Admin API work; this reconciler only reads base_domain from GET
// /settings. Every guard rejects the whole Ingress with a warning Event that
// names the rule; a rejected Ingress publishes nothing, and the
// Applications it generated before are deleted. All guards run over all
// rules before any named port is resolved.
type IngressReconciler struct {
	Client   client.Client
	Reader   client.Reader // uncached reads (namespaces, a just-created Application)
	Recorder events.EventRecorder
	API      *AdminAPI
	Tokens   *TokenStore
	Settings Settings
	Log      *slog.Logger
	Now      func() time.Time

	mu           sync.Mutex
	baseDomain   string
	baseDomainAt time.Time
	// notSynced remembers the last ApplicationNotSynced Event per generated
	// Application, so that it is emitted once per change.
	notSynced map[types.UID]string
	// tlsIgnored remembers the Ingress generation for which TLSIgnored was
	// emitted, so that it is emitted once per generation.
	tlsIgnored map[types.NamespacedName]tlsIgnoredAt
}

type tlsIgnoredAt struct {
	uid        types.UID
	generation int64
}

// rejection is a guard that the Ingress breaks (ADR-0085 decision 11).
type rejection struct {
	reason string
	rule   string
	detail string
}

func reject(reason, rule, format string, args ...any) *rejection {
	return &rejection{reason: reason, rule: rule, detail: fmt.Sprintf(format, args...)}
}

// errWait: a named port of a rule cannot be resolved yet (no Service, or no
// such port). The rule's existing Application keeps its current port; a rule
// without one is not published until the port resolves (ADR-0085
// amendment 11.5).
type errWait struct{ msg string }

func (e *errWait) Error() string { return e.msg }

func (r *IngressReconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// Reconcile implements reconcile.Reconciler.
func (r *IngressReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var ing networkingv1.Ingress
	if err := r.Client.Get(ctx, req.NamespacedName, &ing); err != nil {
		if apierrors.IsNotFound(err) {
			r.forgetTLSIgnored(req.NamespacedName)
		}
		// A deleted Ingress takes its Applications with it (owner reference).
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !ing.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil
	}
	log := r.Log.With("kind", "Ingress", "namespace", ing.Namespace, "name", ing.Name)
	class, err := r.classOf(ctx, &ing)
	if err != nil {
		return ctrl.Result{}, err
	}
	if class == nil {
		// Not (or no longer) an Ingress of this controller: it publishes
		// nothing. Applications it generated earlier go, and so does the
		// status address that this adapter wrote.
		r.forgetTLSIgnored(req.NamespacedName)
		if err := r.removeGenerated(ctx, &ing, nil, "the Ingress is not of a class of "+v1alpha1.IngressController); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, r.clearOwnStatus(ctx, &ing)
	}
	resync := ctrl.Result{RequeueAfter: r.Settings.ResyncPeriod}
	params, apps, waits, rej, err := r.plan(ctx, &ing, class)
	if err != nil {
		return ctrl.Result{}, err
	}
	if rej == nil {
		rej, err = r.apply(ctx, &ing, apps, log)
		if err != nil {
			return ctrl.Result{}, err
		}
	}
	if rej != nil {
		log.Info("Ingress rejected", "rule", rej.rule, "detail", rej.detail)
		r.Recorder.Eventf(&ing, nil, corev1.EventTypeWarning, rej.reason, "Publish",
			"Rule %s: %s. Nothing is published.", rej.rule, rej.detail)
		if err := r.removeGenerated(ctx, &ing, nil, "the Ingress is rejected (rule "+rej.rule+")"); err != nil {
			return ctrl.Result{}, err
		}
		if rej.reason == v1alpha1.EventIngressRejectedConflict {
			// Deleting the other Application raises no event for this
			// Ingress (it does not own it), so look again soon.
			resync = ctrl.Result{RequeueAfter: conflictRetry}
		}
		return resync, r.setStatus(ctx, &ing, "")
	}
	for _, msg := range waits {
		r.Recorder.Eventf(&ing, nil, corev1.EventTypeWarning, v1alpha1.EventIngressServicePortUnresolved, "Publish",
			"%s; the rule's application keeps its current port, or is not published yet, until it resolves", msg)
	}
	if len(ing.Spec.TLS) > 0 && r.firstTLSIgnored(&ing) {
		r.Recorder.Eventf(&ing, nil, corev1.EventTypeWarning, v1alpha1.EventIngressTLSIgnored, "Publish",
			"spec.tls is ignored: the data plane terminates TLS with the installation's certificate")
	}
	r.reportNotSynced(ctx, &ing)
	hostname := params.Spec.StatusHostname
	if len(apps) == 0 {
		// Every rule waits for its port: nothing is published yet.
		hostname = ""
	}
	return resync, r.setStatus(ctx, &ing, hostname)
}

// conflictRetry is how soon an Ingress rejected with RejectedConflict is
// checked again.
const conflictRetry = 30 * time.Second

// firstTLSIgnored reports whether TLSIgnored has not been emitted yet for
// this generation of the Ingress, and records that it now is.
func (r *IngressReconciler) firstTLSIgnored(ing *networkingv1.Ingress) bool {
	key := types.NamespacedName{Namespace: ing.Namespace, Name: ing.Name}
	want := tlsIgnoredAt{uid: ing.UID, generation: ing.Generation}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.tlsIgnored == nil {
		r.tlsIgnored = map[types.NamespacedName]tlsIgnoredAt{}
	}
	if r.tlsIgnored[key] == want {
		return false
	}
	r.tlsIgnored[key] = want
	return true
}

func (r *IngressReconciler) forgetTLSIgnored(key types.NamespacedName) {
	r.mu.Lock()
	delete(r.tlsIgnored, key)
	r.mu.Unlock()
}

// clearOwnStatus removes from status.loadBalancer.ingress the entries that
// this adapter wrote (the statusHostname of any ZeroRayIngressParameters) and
// leaves the entries of other controllers alone.
func (r *IngressReconciler) clearOwnStatus(ctx context.Context, ing *networkingv1.Ingress) error {
	if len(ing.Status.LoadBalancer.Ingress) == 0 {
		return nil
	}
	var list v1alpha1.ZeroRayIngressParametersList
	if err := r.Client.List(ctx, &list); err != nil {
		return err
	}
	ours := map[string]bool{}
	for _, p := range list.Items {
		if p.Spec.StatusHostname != "" {
			ours[p.Spec.StatusHostname] = true
		}
	}
	keep := slices.DeleteFunc(slices.Clone(ing.Status.LoadBalancer.Ingress), func(e networkingv1.IngressLoadBalancerIngress) bool {
		return e.IP == "" && len(e.Ports) == 0 && ours[e.Hostname]
	})
	if len(keep) == len(ing.Status.LoadBalancer.Ingress) {
		return nil
	}
	if len(keep) == 0 {
		keep = nil
	}
	before := ing.DeepCopy()
	ing.Status.LoadBalancer.Ingress = keep
	// Another controller may write the list now: the patch replaces the
	// whole list, so it applies only to the version read.
	return r.Client.Status().Patch(ctx, ing, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{}))
}

// classOf returns the IngressClass of the Ingress when its controller is
// zeroray.io/ingress-controller, otherwise nil.
func (r *IngressReconciler) classOf(ctx context.Context, ing *networkingv1.Ingress) (*networkingv1.IngressClass, error) {
	if ing.Spec.IngressClassName == nil || *ing.Spec.IngressClassName == "" {
		return nil, nil
	}
	var class networkingv1.IngressClass
	if err := r.Client.Get(ctx, types.NamespacedName{Name: *ing.Spec.IngressClassName}, &class); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	if class.Spec.Controller != v1alpha1.IngressController {
		return nil, nil
	}
	return &class, nil
}

// plan checks every guard and returns the desired Applications.
func (r *IngressReconciler) plan(ctx context.Context, ing *networkingv1.Ingress, class *networkingv1.IngressClass) (
	*v1alpha1.ZeroRayIngressParameters, []*v1alpha1.Application, []string, *rejection, error) {
	ns := ing.Namespace
	params, rej, err := r.parameters(ctx, class)
	if rej != nil || err != nil {
		return nil, nil, nil, rej, err
	}
	var nsObj corev1.Namespace
	if err := r.Reader.Get(ctx, types.NamespacedName{Name: ns}, &nsObj); err != nil {
		return nil, nil, nil, nil, fmt.Errorf("read namespace %s: %w", ns, err)
	}
	if ok, err := selectorMatches(params.Spec.AllowedNamespaces, nsObj.Labels); err != nil || !ok {
		return params, nil, nil, reject(v1alpha1.EventIngressRejectedNamespace, "namespace",
			"ZeroRayIngressParameters %s does not admit namespace %s in spec.allowedNamespaces", params.Name, ns), nil
	}
	if ing.Spec.DefaultBackend != nil {
		return params, nil, nil, reject(v1alpha1.EventIngressRejectedBackend, "backend",
			"spec.defaultBackend is not supported; every application needs a host rule <slug>.<base domain>"), nil
	}
	policy, rej, err := r.policyRef(ctx, ing, params, nsObj.Labels)
	if rej != nil || err != nil {
		return params, nil, nil, rej, err
	}
	rayGroup, rej := r.rayGroupRef(ing, params, nsObj.Labels)
	if rej != nil {
		return params, nil, nil, rej, nil
	}
	tmpl, rej := annotationsSpec(ing)
	if rej != nil {
		return params, nil, nil, rej, nil
	}
	if len(ing.Spec.Rules) == 0 {
		return params, nil, nil, reject(v1alpha1.EventIngressRejectedHost, "host", "the Ingress has no rule"), nil
	}
	base, err := r.domain(ctx)
	if err != nil {
		return params, nil, nil, nil, err
	}
	// Every guard runs over every rule before any port is resolved, so an
	// unresolved port never hides a rejection of a later rule.
	type ruleBackend struct {
		slug    string
		backend *networkingv1.IngressServiceBackend
	}
	seen := map[string]bool{}
	rules := make([]ruleBackend, 0, len(ing.Spec.Rules))
	for i, rule := range ing.Spec.Rules {
		slug, rej := slugOf(rule.Host, base)
		if rej != nil {
			rej.detail = fmt.Sprintf("spec.rules[%d]: %s", i, rej.detail)
			return params, nil, nil, rej, nil
		}
		if seen[slug] {
			return params, nil, nil, reject(v1alpha1.EventIngressRejectedBackend, "backend",
				"spec.rules[%d]: host %s appears twice; one backend per host", i, rule.Host), nil
		}
		seen[slug] = true
		backend, rej := backendOf(i, rule)
		if rej != nil {
			return params, nil, nil, rej, nil
		}
		rules = append(rules, ruleBackend{slug: slug, backend: backend})
	}
	var waits []string
	apps := make([]*v1alpha1.Application, 0, len(rules))
	for _, rb := range rules {
		slug, backend := rb.slug, rb.backend
		name := generatedName(ing.Name, slug)
		port, err := r.servicePort(ctx, ns, backend)
		target := v1alpha1.ApplicationTarget{
			Host: backend.Name + "." + ns + ".svc." + r.Settings.Ingress.ClusterDomain,
		}
		var wait *errWait
		switch {
		case errors.As(err, &wait):
			// The rule's Application keeps its current port and gets the
			// rest of the spec; a rule without one is not published yet.
			waits = append(waits, wait.msg)
			var cur v1alpha1.Application
			err := r.Client.Get(ctx, types.NamespacedName{Namespace: ns, Name: name}, &cur)
			switch {
			case apierrors.IsNotFound(err):
				continue
			case err != nil:
				return params, nil, nil, nil, err
			case !metav1.IsControlledBy(&cur, ing):
				return params, nil, nil, reject(v1alpha1.EventIngressRejectedConflict, "conflict",
					"Application %s exists and is not controlled by this Ingress; it is left alone", name), nil
			}
			// The current port belongs to the current target Service: when
			// the backend Service changed too, the whole target stays as it
			// is, so the new Service is never published on a port its
			// Ingress did not name.
			if !strings.EqualFold(cur.Spec.Target.Host, target.Host) {
				target.Host = cur.Spec.Target.Host
			}
			port = int32(cur.Spec.Target.Port) //nolint:gosec // a target port is at most 65535 (CRD schema)
		case err != nil:
			return params, nil, nil, nil, err
		}
		app := &v1alpha1.Application{ObjectMeta: metav1.ObjectMeta{
			Namespace: ns, Name: name, Labels: map[string]string{},
		}}
		if len(validation.IsValidLabelValue(ing.Name)) == 0 {
			app.Labels[v1alpha1.LabelIngress] = ing.Name
		}
		spec := tmpl.DeepCopy()
		spec.Slug = slug
		if spec.Name == "" {
			spec.Name = slug
		}
		target.Port = int64(port)
		spec.Target = target
		spec.RayGroupRef = rayGroup
		spec.PolicyRef = policy.DeepCopy()
		app.Spec = *spec
		apps = append(apps, app)
	}
	return params, apps, waits, nil, nil
}

// parameters returns the ZeroRayIngressParameters that the IngressClass names.
func (r *IngressReconciler) parameters(ctx context.Context, class *networkingv1.IngressClass) (
	*v1alpha1.ZeroRayIngressParameters, *rejection, error) {
	p := class.Spec.Parameters
	if p == nil || p.APIGroup == nil || *p.APIGroup != v1alpha1.Group || p.Kind != KindZeroRayIngressParameters ||
		(p.Scope != nil && *p.Scope != networkingv1.IngressClassParametersReferenceScopeCluster) || p.Name == "" {
		return nil, reject(v1alpha1.EventIngressRejectedParameters, "parameters",
			"IngressClass %s must name a ZeroRayIngressParameters (apiGroup %s, scope Cluster) in spec.parameters",
			class.Name, v1alpha1.Group), nil
	}
	var params v1alpha1.ZeroRayIngressParameters
	if err := r.Client.Get(ctx, types.NamespacedName{Name: p.Name}, &params); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, reject(v1alpha1.EventIngressRejectedParameters, "parameters",
				"ZeroRayIngressParameters %s of IngressClass %s does not exist", p.Name, class.Name), nil
		}
		return nil, nil, err
	}
	return &params, nil, nil
}

// policyRef resolves zeroray.io/policy (required): an AccessPolicy of the
// namespace, or cluster/<name> of a ClusterAccessPolicy that the parameters
// list and whose allowedNamespaces admit the namespace. The policy must
// exist and be assignable (kind policy).
func (r *IngressReconciler) policyRef(ctx context.Context, ing *networkingv1.Ingress, params *v1alpha1.ZeroRayIngressParameters,
	nsLabels map[string]string) (*v1alpha1.PolicyReference, *rejection, error) {
	val := strings.TrimSpace(ing.Annotations[v1alpha1.AnnotationPolicy])
	if val == "" {
		return nil, reject(v1alpha1.EventIngressRejectedPolicy, "policy",
			"the annotation %s is required: without a policy an application is denied (section 7.4 rule 5)",
			v1alpha1.AnnotationPolicy), nil
	}
	if name, ok := strings.CutPrefix(val, v1alpha1.IngressPolicyClusterPrefix); ok {
		if !slices.Contains(params.Spec.ClusterAccessPolicies, name) {
			return nil, reject(v1alpha1.EventIngressRejectedPolicy, "policy",
				"ClusterAccessPolicy %s is not listed in spec.clusterAccessPolicies of ZeroRayIngressParameters %s", name, params.Name), nil
		}
		var cp v1alpha1.ClusterAccessPolicy
		if err := r.Client.Get(ctx, types.NamespacedName{Name: name}, &cp); err != nil {
			if apierrors.IsNotFound(err) {
				return nil, reject(v1alpha1.EventIngressRejectedPolicy, "policy", "ClusterAccessPolicy %s does not exist", name), nil
			}
			return nil, nil, err
		}
		if ok, err := selectorMatches(cp.Spec.AllowedNamespaces, nsLabels); err != nil || !ok {
			return nil, reject(v1alpha1.EventIngressRejectedPolicy, "policy",
				"ClusterAccessPolicy %s does not admit namespace %s in spec.allowedNamespaces", name, ing.Namespace), nil
		}
		if cp.Spec.Kind != "policy" {
			return nil, reject(v1alpha1.EventIngressRejectedPolicy, "policy",
				"ClusterAccessPolicy %s has kind %q; only kind policy can be assigned", name, cp.Spec.Kind), nil
		}
		return &v1alpha1.PolicyReference{Kind: KindClusterAccessPolicy, Name: name}, nil, nil
	}
	if errs := validation.IsDNS1123Subdomain(val); len(errs) > 0 {
		return nil, reject(v1alpha1.EventIngressRejectedPolicy, "policy",
			"%s must be the name of an AccessPolicy of namespace %s or cluster/<name> of a ClusterAccessPolicy",
			v1alpha1.AnnotationPolicy, ing.Namespace), nil
	}
	var ap v1alpha1.AccessPolicy
	if err := r.Client.Get(ctx, types.NamespacedName{Namespace: ing.Namespace, Name: val}, &ap); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, reject(v1alpha1.EventIngressRejectedPolicy, "policy",
				"AccessPolicy %s does not exist in namespace %s", val, ing.Namespace), nil
		}
		return nil, nil, err
	}
	if ap.Spec.Kind != "policy" {
		return nil, reject(v1alpha1.EventIngressRejectedPolicy, "policy",
			"AccessPolicy %s has kind %q; only kind policy can be assigned", val, ap.Spec.Kind), nil
	}
	return &v1alpha1.PolicyReference{Kind: KindAccessPolicy, Name: val}, nil, nil
}

// rayGroupRef resolves zeroray.io/ray-group or the parameters' default: a
// RayGroup of the Ingress's own namespace, or an external ray group that the
// operator configuration admits for it (ADR-0085 decisions 3.1 and 11).
func (r *IngressReconciler) rayGroupRef(ing *networkingv1.Ingress, params *v1alpha1.ZeroRayIngressParameters,
	nsLabels map[string]string) (v1alpha1.RayGroupReference, *rejection) {
	ns := ing.Namespace
	external := func(id, source string) (v1alpha1.RayGroupReference, *rejection) {
		u, err := uuid.Parse(id)
		if err != nil {
			return v1alpha1.RayGroupReference{}, reject(v1alpha1.EventIngressRejectedRayGroup, "ray-group",
				"%s: %q is not a ray group ID", source, id)
		}
		for _, g := range r.Settings.ExternalRayGroups {
			if !strings.EqualFold(g.ID, u.String()) {
				continue
			}
			if ok, err := selectorMatches(g.AllowedNamespaces.LabelSelector(), nsLabels); err != nil || !ok {
				break
			}
			return v1alpha1.RayGroupReference{ID: u.String()}, nil
		}
		return v1alpha1.RayGroupReference{}, reject(v1alpha1.EventIngressRejectedRayGroup, "ray-group",
			"%s: external ray group %s is not admitted for namespace %s in the operator configuration", source, u, ns)
	}
	if val, ok := ing.Annotations[v1alpha1.AnnotationRayGroup]; ok {
		val = strings.TrimSpace(val)
		if id, ok := strings.CutPrefix(val, v1alpha1.IngressRayGroupExternalPrefix); ok {
			return external(id, v1alpha1.AnnotationRayGroup)
		}
		if errs := validation.IsDNS1123Subdomain(val); len(errs) > 0 {
			return v1alpha1.RayGroupReference{}, reject(v1alpha1.EventIngressRejectedRayGroup, "ray-group",
				"%s must be the name of a RayGroup of namespace %s or external/<id>", v1alpha1.AnnotationRayGroup, ns)
		}
		return v1alpha1.RayGroupReference{Name: val}, nil
	}
	d := params.Spec.DefaultRayGroupRef
	switch {
	case d == nil || (d.Name == "" && d.ID == ""):
		return v1alpha1.RayGroupReference{}, reject(v1alpha1.EventIngressRejectedRayGroup, "ray-group",
			"no %s annotation and no spec.defaultRayGroupRef in ZeroRayIngressParameters %s", v1alpha1.AnnotationRayGroup, params.Name)
	case d.ID != "":
		return external(d.ID, "spec.defaultRayGroupRef of ZeroRayIngressParameters "+params.Name)
	case d.Namespace != "" && d.Namespace != ns:
		return v1alpha1.RayGroupReference{}, reject(v1alpha1.EventIngressRejectedRayGroup, "ray-group",
			"the default RayGroup %s/%s is in another namespace; an Ingress of namespace %s can use only RayGroups of its own namespace",
			d.Namespace, d.Name, ns)
	default:
		return v1alpha1.RayGroupReference{Name: d.Name}, nil
	}
}

// annotationsSpec returns the members that the optional annotations set.
func annotationsSpec(ing *networkingv1.Ingress) (*v1alpha1.ApplicationSpec, *rejection) {
	a := ing.Annotations
	spec := &v1alpha1.ApplicationSpec{Protocol: "http"}
	switch p := strings.TrimSpace(a[v1alpha1.AnnotationBackendProtocol]); p {
	case "", "http":
	case "https":
		spec.Protocol = "https"
	default:
		return nil, reject(v1alpha1.EventIngressRejectedProtocol, "protocol",
			"%s %q is not supported: http or https (remote protocols stay Application-only)", v1alpha1.AnnotationBackendProtocol, p)
	}
	var http v1alpha1.ApplicationHTTP
	httpSet := false
	if v, ok := a[v1alpha1.AnnotationTLSVerify]; ok {
		switch strings.TrimSpace(v) {
		case "true":
			http.TLSVerify, httpSet = ptrTo(true), true
		case "false":
			http.TLSVerify, httpSet = ptrTo(false), true
		default:
			return nil, reject(v1alpha1.EventIngressRejectedAnnotation, "annotation",
				"%s must be true or false", v1alpha1.AnnotationTLSVerify)
		}
	}
	if httpSet {
		spec.HTTP = &http
	}
	if v, ok := a[v1alpha1.AnnotationCABundleSecret]; ok {
		name, key, hasKey := strings.Cut(strings.TrimSpace(v), "/")
		if !hasKey {
			key = v1alpha1.IngressCABundleDefaultKey
		}
		if len(validation.IsDNS1123Subdomain(name)) > 0 || !secretKeyPattern.MatchString(key) {
			return nil, reject(v1alpha1.EventIngressRejectedAnnotation, "annotation",
				"%s must be <secret> or <secret>/<key> of a Secret of the Ingress's namespace", v1alpha1.AnnotationCABundleSecret)
		}
		spec.ValuesFrom = map[string]v1alpha1.ValueSource{
			"http.ca_bundle_pem": {SecretKeyRef: &v1alpha1.KeySelector{Name: name, Key: key}},
		}
	}
	if v := strings.TrimSpace(a[v1alpha1.AnnotationName]); v != "" {
		spec.Name = v
	}
	if v, ok := a[v1alpha1.AnnotationDescription]; ok {
		spec.Description = ptrTo(v)
	}
	return spec, nil
}

func ptrTo[T any](v T) *T { return &v }

// slugOf checks that host is <slug>.<base domain> and returns the slug.
func slugOf(host, base string) (string, *rejection) {
	h := strings.ToLower(host)
	switch {
	case h == "":
		return "", reject(v1alpha1.EventIngressRejectedHost, "host", "a rule without host; hosts must be <slug>.%s", base)
	case strings.Contains(h, "*"):
		return "", reject(v1alpha1.EventIngressRejectedHost, "host", "wildcard host %s is not supported; hosts must be <slug>.%s", host, base)
	}
	slug, ok := strings.CutSuffix(h, "."+base)
	if !ok || !slugPattern.MatchString(slug) {
		return "", reject(v1alpha1.EventIngressRejectedHost, "host",
			"host %s is not <slug>.%s with a slug that is one DNS label (FR-ACC-02)", host, base)
	}
	return slug, nil
}

// backendOf checks the rule's paths: exactly one path / with path type
// Prefix (ADR-0085 decision 11) and a Service backend.
func backendOf(i int, rule networkingv1.IngressRule) (*networkingv1.IngressServiceBackend, *rejection) {
	if rule.HTTP == nil || len(rule.HTTP.Paths) != 1 {
		n := 0
		if rule.HTTP != nil {
			n = len(rule.HTTP.Paths)
		}
		return nil, reject(v1alpha1.EventIngressRejectedPath, "path",
			"spec.rules[%d] (host %s) has %d paths; exactly one path / per host is supported, because ZeroRay routes per host name",
			i, rule.Host, n)
	}
	p := rule.HTTP.Paths[0]
	pt := ""
	if p.PathType != nil {
		pt = string(*p.PathType)
	}
	if p.Path != "/" || pt != string(networkingv1.PathTypePrefix) {
		return nil, reject(v1alpha1.EventIngressRejectedPath, "path",
			"spec.rules[%d] (host %s) has path %q with path type %q; only / with path type Prefix is supported",
			i, rule.Host, p.Path, pt)
	}
	if p.Backend.Service == nil || p.Backend.Service.Name == "" {
		return nil, reject(v1alpha1.EventIngressRejectedBackend, "backend",
			"spec.rules[%d] (host %s) has no Service backend; resource backends are not supported", i, rule.Host)
	}
	if p.Backend.Service.Port.Number == 0 && p.Backend.Service.Port.Name == "" {
		return nil, reject(v1alpha1.EventIngressRejectedBackend, "backend",
			"spec.rules[%d] (host %s): the Service backend has no port", i, rule.Host)
	}
	return p.Backend.Service, nil
}

// servicePort returns the backend's port number; a named port is resolved
// from the Service.
func (r *IngressReconciler) servicePort(ctx context.Context, ns string, b *networkingv1.IngressServiceBackend) (int32, error) {
	if b.Port.Number != 0 {
		return b.Port.Number, nil
	}
	var svc corev1.Service
	if err := r.Client.Get(ctx, types.NamespacedName{Namespace: ns, Name: b.Name}, &svc); err != nil {
		if apierrors.IsNotFound(err) {
			return 0, &errWait{msg: fmt.Sprintf("Service %s does not exist, so its port %q cannot be resolved", b.Name, b.Port.Name)}
		}
		return 0, err
	}
	for _, p := range svc.Spec.Ports {
		if p.Name == b.Port.Name {
			return p.Port, nil
		}
	}
	return 0, &errWait{msg: fmt.Sprintf("Service %s has no port named %q", b.Name, b.Port.Name)}
}

// generatedName is the Application of one host rule: <ingress>-<slug>,
// shortened with a hash when it would exceed a Kubernetes name.
func generatedName(ingress, slug string) string {
	name := ingress + "-" + slug
	if len(name) <= validation.DNS1123SubdomainMaxLength {
		return name
	}
	sum := sha256.Sum256([]byte(name))
	return strings.TrimRight(name[:validation.DNS1123SubdomainMaxLength-11], ".-") + "-" + hex.EncodeToString(sum[:5])
}

// domain returns base_domain of GET /settings, cached for a minute.
func (r *IngressReconciler) domain(ctx context.Context) (string, error) {
	r.mu.Lock()
	if r.baseDomain != "" && r.now().Sub(r.baseDomainAt) < baseDomainTTL {
		d := r.baseDomain
		r.mu.Unlock()
		return d, nil
	}
	r.mu.Unlock()
	role := RoleSystemAdministrator
	if !r.Tokens.Has(role) {
		role = RolePolicyAdministrator
	}
	d, err := r.API.BaseDomain(ctx, role)
	if err != nil {
		return "", fmt.Errorf("read the base domain (GET /settings): %w", err)
	}
	r.mu.Lock()
	r.baseDomain, r.baseDomainAt = d, r.now()
	r.mu.Unlock()
	return d, nil
}

// generated lists the Applications that the Ingress controls.
func (r *IngressReconciler) generated(ctx context.Context, ing *networkingv1.Ingress) ([]v1alpha1.Application, error) {
	var list v1alpha1.ApplicationList
	if err := r.Client.List(ctx, &list, client.InNamespace(ing.Namespace)); err != nil {
		return nil, err
	}
	out := list.Items[:0]
	for _, a := range list.Items {
		if metav1.IsControlledBy(&a, ing) {
			out = append(out, a)
		}
	}
	return out, nil
}

// apply creates or updates the desired Applications and deletes the ones
// the Ingress no longer describes. An Application of a generated name that
// the Ingress does not control is a conflict: nothing is written.
func (r *IngressReconciler) apply(ctx context.Context, ing *networkingv1.Ingress, apps []*v1alpha1.Application,
	log *slog.Logger) (*rejection, error) {
	existing := map[string]*v1alpha1.Application{}
	for _, want := range apps {
		var cur v1alpha1.Application
		err := r.Client.Get(ctx, client.ObjectKeyFromObject(want), &cur)
		switch {
		case apierrors.IsNotFound(err):
			continue
		case err != nil:
			return nil, err
		}
		if !metav1.IsControlledBy(&cur, ing) {
			return reject(v1alpha1.EventIngressRejectedConflict, "conflict",
				"Application %s exists and is not controlled by this Ingress; it is left alone", want.Name), nil
		}
		existing[want.Name] = &cur
	}
	var changed []string
	for _, want := range apps {
		if err := controllerutil.SetControllerReference(ing, want, r.Client.Scheme()); err != nil {
			return nil, err
		}
		cur := existing[want.Name]
		if cur == nil {
			err := r.Client.Create(ctx, want)
			if apierrors.IsAlreadyExists(err) {
				// The cache did not show it yet: read it and update it.
				cur = &v1alpha1.Application{}
				if err := r.Reader.Get(ctx, client.ObjectKeyFromObject(want), cur); err != nil {
					return nil, err
				}
				if !metav1.IsControlledBy(cur, ing) {
					return reject(v1alpha1.EventIngressRejectedConflict, "conflict",
						"Application %s exists and is not controlled by this Ingress; it is left alone", want.Name), nil
				}
			} else if apierrors.IsInvalid(err) {
				return reject(v1alpha1.EventIngressRejectedAnnotation, "annotation",
					"the API server refuses Application %s: %s", want.Name, apiStatusMessage(err)), nil
			} else if err != nil {
				return nil, err
			} else {
				changed = append(changed, want.Name)
				continue
			}
		}
		if equality.Semantic.DeepEqual(cur.Spec, want.Spec) && maps.Equal(cur.Labels, mergedLabels(cur.Labels, want.Labels)) {
			continue
		}
		cur.Spec = want.Spec
		cur.Labels = mergedLabels(cur.Labels, want.Labels)
		if err := r.Client.Update(ctx, cur); err != nil {
			if apierrors.IsInvalid(err) {
				return reject(v1alpha1.EventIngressRejectedAnnotation, "annotation",
					"the API server refuses Application %s: %s", want.Name, apiStatusMessage(err)), nil
			}
			return nil, err
		}
		changed = append(changed, want.Name)
	}
	keep := map[string]bool{}
	for _, a := range apps {
		keep[a.Name] = true
	}
	if err := r.removeGenerated(ctx, ing, keep, "the Ingress no longer has its host rule"); err != nil {
		return nil, err
	}
	if len(changed) > 0 {
		log.Info("Ingress published", "applications", strings.Join(changed, ","))
		r.Recorder.Eventf(ing, nil, corev1.EventTypeNormal, v1alpha1.EventIngressPublished, "Publish",
			"Applications %s written", strings.Join(changed, ", "))
	}
	return nil, nil
}

// apiStatusMessage is the API server's message without the object.
func apiStatusMessage(err error) string {
	var se apierrors.APIStatus
	if errors.As(err, &se) {
		return se.Status().Message
	}
	return err.Error()
}

func mergedLabels(cur, want map[string]string) map[string]string {
	out := maps.Clone(cur)
	if out == nil {
		out = map[string]string{}
	}
	maps.Copy(out, want)
	return out
}

// removeGenerated deletes the Applications the Ingress controls, except
// those in keep. The Application reconciler then deletes their resources
// in ZeroRay (finalizer).
func (r *IngressReconciler) removeGenerated(ctx context.Context, ing *networkingv1.Ingress, keep map[string]bool, why string) error {
	apps, err := r.generated(ctx, ing)
	if err != nil {
		return err
	}
	for i := range apps {
		a := &apps[i]
		if keep[a.Name] || !a.DeletionTimestamp.IsZero() {
			continue
		}
		if err := r.Client.Delete(ctx, a, client.Preconditions{UID: &a.UID}); client.IgnoreNotFound(err) != nil {
			return err
		}
		r.Recorder.Eventf(ing, a, corev1.EventTypeNormal, v1alpha1.EventIngressApplicationRemoved, "Publish",
			"Application %s deleted: %s", a.Name, why)
		r.forgetNotSynced(a.UID)
	}
	return nil
}

// reportNotSynced emits ApplicationNotSynced on the Ingress once per change
// of a generated Application's Synced=False condition, for example a slug
// that another application already has (the API's 409).
func (r *IngressReconciler) reportNotSynced(ctx context.Context, ing *networkingv1.Ingress) {
	apps, err := r.generated(ctx, ing)
	if err != nil {
		return
	}
	for i := range apps {
		a := &apps[i]
		c := meta.FindStatusCondition(a.Status.Conditions, v1alpha1.ConditionSynced)
		if c == nil || c.Status != metav1.ConditionFalse {
			r.forgetNotSynced(a.UID)
			continue
		}
		key := c.Reason + "\x00" + c.Message
		r.mu.Lock()
		if r.notSynced == nil {
			r.notSynced = map[types.UID]string{}
		}
		seen := r.notSynced[a.UID] == key
		r.notSynced[a.UID] = key
		r.mu.Unlock()
		if !seen {
			r.Recorder.Eventf(ing, a, corev1.EventTypeWarning, v1alpha1.EventIngressApplicationNotSynced, "Publish",
				"Application %s is not synced: %s: %s", a.Name, c.Reason, c.Message)
		}
	}
}

func (r *IngressReconciler) forgetNotSynced(uid types.UID) {
	r.mu.Lock()
	delete(r.notSynced, uid)
	r.mu.Unlock()
}

// setStatus writes status.loadBalancer.ingress: the parameters'
// statusHostname for an accepted Ingress, nothing otherwise. The
// application's own host name is never written there (ADR-0085 decision 11).
func (r *IngressReconciler) setStatus(ctx context.Context, ing *networkingv1.Ingress, hostname string) error {
	var want []networkingv1.IngressLoadBalancerIngress
	if hostname != "" {
		want = []networkingv1.IngressLoadBalancerIngress{{Hostname: hostname}}
	}
	if equality.Semantic.DeepEqual(ing.Status.LoadBalancer.Ingress, want) ||
		(len(ing.Status.LoadBalancer.Ingress) == 0 && len(want) == 0) {
		return nil
	}
	before := ing.DeepCopy()
	ing.Status.LoadBalancer.Ingress = want
	return r.Client.Status().Patch(ctx, ing, client.MergeFrom(before))
}

// Field indexes of Ingress.
const (
	indexIngressClass   = "zeroray.io/ingressClassName"
	indexIngressPolicy  = "zeroray.io/ingressPolicy"
	indexIngressService = "zeroray.io/ingressService"
)

// registerIngress adds the Ingress adapter to mgr (ADR-0085 decision 11).
func registerIngress(ctx context.Context, mgr manager.Manager, rec events.EventRecorder, api *AdminAPI, tokens *TokenStore,
	s Settings, log *slog.Logger) error {
	idx := mgr.GetFieldIndexer()
	for field, fn := range map[string]func(*networkingv1.Ingress) []string{
		indexIngressClass: func(i *networkingv1.Ingress) []string {
			if i.Spec.IngressClassName != nil && *i.Spec.IngressClassName != "" {
				return []string{*i.Spec.IngressClassName}
			}
			return nil
		},
		indexIngressPolicy: func(i *networkingv1.Ingress) []string {
			if v := strings.TrimSpace(i.Annotations[v1alpha1.AnnotationPolicy]); v != "" {
				return []string{v}
			}
			return nil
		},
		indexIngressService: func(i *networkingv1.Ingress) []string {
			var out []string
			for _, rule := range i.Spec.Rules {
				if rule.HTTP == nil {
					continue
				}
				for _, p := range rule.HTTP.Paths {
					if p.Backend.Service != nil && !slices.Contains(out, p.Backend.Service.Name) {
						out = append(out, p.Backend.Service.Name)
					}
				}
			}
			return out
		},
	} {
		if err := idx.IndexField(ctx, &networkingv1.Ingress{}, field, func(o client.Object) []string {
			return fn(o.(*networkingv1.Ingress))
		}); err != nil {
			return err
		}
	}
	c := mgr.GetClient()
	ingresses := func(ctx context.Context, opts ...client.ListOption) []reconcile.Request {
		var list networkingv1.IngressList
		if err := c.List(ctx, &list, opts...); err != nil {
			log.Warn("list Ingresses for a dependency", "error", err)
			return nil
		}
		reqs := make([]reconcile.Request, 0, len(list.Items))
		for _, i := range list.Items {
			reqs = append(reqs, reconcile.Request{NamespacedName: types.NamespacedName{Namespace: i.Namespace, Name: i.Name}})
		}
		return reqs
	}
	byClass := func(ctx context.Context, class string) []reconcile.Request {
		return ingresses(ctx, client.MatchingFields{indexIngressClass: class})
	}
	r := &IngressReconciler{Client: c, Reader: mgr.GetAPIReader(), Recorder: rec, API: api, Tokens: tokens, Settings: s, Log: log}
	specChanged := builder.WithPredicates(predicate.GenerationChangedPredicate{})
	// IngressClasses and Services are small and rarely change.
	anyChange := builder.WithPredicates(predicate.ResourceVersionChangedPredicate{})
	return ctrl.NewControllerManagedBy(mgr).Named("ingress").
		For(&networkingv1.Ingress{}, builder.WithPredicates(predicate.Or[client.Object](
			predicate.GenerationChangedPredicate{}, predicate.AnnotationChangedPredicate{}))).
		Owns(&v1alpha1.Application{}, builder.WithPredicates(generatedAppPredicate())).
		Watches(&networkingv1.IngressClass{}, handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, o client.Object) []reconcile.Request {
			return byClass(ctx, o.GetName())
		}), anyChange).
		Watches(&v1alpha1.ZeroRayIngressParameters{}, handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, o client.Object) []reconcile.Request {
			var classes networkingv1.IngressClassList
			if err := c.List(ctx, &classes); err != nil {
				log.Warn("list IngressClasses for ZeroRayIngressParameters", "error", err)
				return nil
			}
			var reqs []reconcile.Request
			for _, cl := range classes.Items {
				if p := cl.Spec.Parameters; cl.Spec.Controller == v1alpha1.IngressController && p != nil && p.Name == o.GetName() {
					reqs = append(reqs, byClass(ctx, cl.Name)...)
				}
			}
			return reqs
		}), specChanged).
		Watches(&v1alpha1.AccessPolicy{}, handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, o client.Object) []reconcile.Request {
			return ingresses(ctx, client.InNamespace(o.GetNamespace()), client.MatchingFields{indexIngressPolicy: o.GetName()})
		}), specChanged).
		Watches(&v1alpha1.ClusterAccessPolicy{}, handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, o client.Object) []reconcile.Request {
			return ingresses(ctx, client.MatchingFields{indexIngressPolicy: v1alpha1.IngressPolicyClusterPrefix + o.GetName()})
		}), specChanged).
		Watches(&corev1.Service{}, handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, o client.Object) []reconcile.Request {
			return ingresses(ctx, client.InNamespace(o.GetNamespace()), client.MatchingFields{indexIngressService: o.GetName()})
		}), anyChange).
		// Namespace labels decide allowedNamespaces of the parameters and of
		// ClusterAccessPolicies.
		Watches(&corev1.Namespace{}, handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, o client.Object) []reconcile.Request {
			return ingresses(ctx, client.InNamespace(o.GetName()))
		}), builder.WithPredicates(namespaceLabelsPredicate())).
		Complete(r)
}

// generatedAppPredicate passes a generated Application's spec changes (put
// back by the adapter), its deletion and changes of its Synced condition
// (ApplicationNotSynced on the Ingress).
func generatedAppPredicate() predicate.Predicate {
	return predicate.Funcs{UpdateFunc: func(e event.UpdateEvent) bool {
		if e.ObjectOld.GetGeneration() != e.ObjectNew.GetGeneration() || !e.ObjectNew.GetDeletionTimestamp().IsZero() ||
			!maps.Equal(e.ObjectOld.GetLabels(), e.ObjectNew.GetLabels()) {
			return true
		}
		o, ok1 := e.ObjectOld.(*v1alpha1.Application)
		n, ok2 := e.ObjectNew.(*v1alpha1.Application)
		if !ok1 || !ok2 {
			return false
		}
		oc := meta.FindStatusCondition(o.Status.Conditions, v1alpha1.ConditionSynced)
		nc := meta.FindStatusCondition(n.Status.Conditions, v1alpha1.ConditionSynced)
		if (oc == nil) != (nc == nil) {
			return true
		}
		return oc != nil && (oc.Status != nc.Status || oc.Reason != nc.Reason || oc.Message != nc.Message)
	}}
}
