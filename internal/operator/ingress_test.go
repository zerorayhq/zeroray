package operator

import (
	"context"
	"log/slog"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/zerorayhq/zeroray/api/gen/go/crd/v1alpha1"
)

// The base domain of the Admin API fake (the getSettings example).
const testBaseDomain = "access.example.com"

const externalGroupID = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a74"

func ingressClass(name, params string) *networkingv1.IngressClass {
	c := &networkingv1.IngressClass{ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: networkingv1.IngressClassSpec{Controller: v1alpha1.IngressController}}
	if params != "" {
		c.Spec.Parameters = &networkingv1.IngressClassParametersReference{
			APIGroup: ptr(v1alpha1.Group), Kind: KindZeroRayIngressParameters, Name: params,
			Scope: ptr(networkingv1.IngressClassParametersReferenceScopeCluster)}
	}
	return c
}

func ingressParams(name string) *v1alpha1.ZeroRayIngressParameters {
	return &v1alpha1.ZeroRayIngressParameters{ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: v1alpha1.ZeroRayIngressParametersSpec{
			AllowedNamespaces:     &metav1.LabelSelector{MatchLabels: map[string]string{"team": "a"}},
			DefaultRayGroupRef:    &v1alpha1.IngressRayGroupReference{Name: "edge"},
			ClusterAccessPolicies: []string{"shared"},
			StatusHostname:        "dp.example.com",
		}}
}

// ingress is a stock Ingress of class zeroray: one host rule, path / Prefix,
// a Service backend and the policy annotation.
func ingress(ns, name, host string) *networkingv1.Ingress {
	prefix := networkingv1.PathTypePrefix
	return &networkingv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, UID: types.UID("uid-ingress-" + name),
			Annotations: map[string]string{v1alpha1.AnnotationPolicy: "sales"}},
		Spec: networkingv1.IngressSpec{
			IngressClassName: ptr("zeroray"),
			Rules: []networkingv1.IngressRule{{Host: host, IngressRuleValue: networkingv1.IngressRuleValue{
				HTTP: &networkingv1.HTTPIngressRuleValue{Paths: []networkingv1.HTTPIngressPath{{
					Path: "/", PathType: &prefix,
					Backend: networkingv1.IngressBackend{Service: &networkingv1.IngressServiceBackend{
						Name: "echo", Port: networkingv1.ServiceBackendPort{Number: 8080}}},
				}}},
			}}},
		},
	}
}

// ingressHarness is the harness with the IngressClass zeroray, its
// parameters, the RayGroup edge and the AccessPolicy sales of team-a.
func ingressHarness(t *testing.T, objs ...client.Object) *harness {
	t.Helper()
	base := []client.Object{ingressClass("zeroray", "zeroray"), ingressParams("zeroray"),
		rayGroup("team-a", "edge"), accessPolicy("team-a", "sales")}
	return newHarness(t, append(base, objs...)...)
}

func (h *harness) ingressReconciler() *IngressReconciler {
	api, err := NewAdminAPI(h.api.URL, h.api.Client, h.tokens)
	if err != nil {
		h.t.Fatal(err)
	}
	s := h.set
	s.Ingress.Enabled = true
	return &IngressReconciler{Client: h.k8s, Reader: h.k8s, Recorder: h.rec, API: api, Tokens: h.tokens, Settings: s,
		Log: slog.New(slog.NewJSONHandler(h.logs, nil))}
}

func (h *harness) reconcileIngress(r *IngressReconciler, ing *networkingv1.Ingress) {
	h.t.Helper()
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ing)}); err != nil {
		h.t.Fatalf("reconcile Ingress %s: %v", ing.Name, err)
	}
	if err := h.k8s.Get(context.Background(), client.ObjectKeyFromObject(ing), ing); err != nil {
		h.t.Fatal(err)
	}
}

// generatedApps lists the Applications in ns.
func (h *harness) apps(ns string) []v1alpha1.Application {
	h.t.Helper()
	var list v1alpha1.ApplicationList
	if err := h.k8s.List(context.Background(), &list, client.InNamespace(ns)); err != nil {
		h.t.Fatal(err)
	}
	return list.Items
}

func hasTypedEvent(events []string, typ, reason string) bool {
	for _, e := range events {
		if strings.HasPrefix(e, typ+" "+reason+" ") {
			return true
		}
	}
	return false
}

// TestIngressPublishes_FR_ADM_09_FR_ACC_02: a stock Ingress of the class
// becomes one Application per host rule, controlled by the Ingress, with the
// mapping of ADR-0085 decision 11; the Application reconciler then creates
// the application in ZeroRay with the policy assigned. spec.tls is ignored
// with a warning, the status names the parameters' statusHostname only, and
// a change made to the generated Application is put back.
func TestIngressPublishes_FR_ADM_09_FR_ACC_02(t *testing.T) {
	ing := ingress("team-a", "web", "wiki."+testBaseDomain)
	ing.Annotations[v1alpha1.AnnotationName] = "Team wiki"
	ing.Annotations[v1alpha1.AnnotationDescription] = "The wiki of team A."
	ing.Annotations[v1alpha1.AnnotationBackendProtocol] = "https"
	ing.Annotations[v1alpha1.AnnotationTLSVerify] = "false"
	ing.Annotations[v1alpha1.AnnotationCABundleSecret] = "wiki-ca/bundle.pem"
	ing.Spec.TLS = []networkingv1.IngressTLS{{Hosts: []string{"wiki." + testBaseDomain}, SecretName: "wiki-tls"}}
	// A second rule with a named port, resolved from the Service.
	second := ing.Spec.Rules[0].DeepCopy()
	second.Host = "Docs." + testBaseDomain
	second.HTTP.Paths[0].Backend.Service = &networkingv1.IngressServiceBackend{Name: "docs", Port: networkingv1.ServiceBackendPort{Name: "http"}}
	ing.Spec.Rules = append(ing.Spec.Rules, *second)
	svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "docs"},
		Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "metrics", Port: 9100}, {Name: "http", Port: 8081}}}}
	ca := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "wiki-ca"},
		Data: map[string][]byte{"bundle.pem": []byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")}}
	h := ingressHarness(t, ing, svc, ca)
	r := h.ingressReconciler()
	h.reconcileIngress(r, ing)

	apps := h.apps("team-a")
	if len(apps) != 2 {
		t.Fatalf("%d Applications, want 2: %v", len(apps), h.events())
	}
	byName := map[string]v1alpha1.Application{}
	for _, a := range apps {
		byName[a.Name] = a
	}
	wiki, docs := byName["web-wiki"], byName["web-docs"]
	if !metav1.IsControlledBy(&wiki, ing) || !metav1.IsControlledBy(&docs, ing) || wiki.Labels[v1alpha1.LabelIngress] != "web" {
		t.Fatalf("owner references or labels: %v %v %v", wiki.OwnerReferences, docs.OwnerReferences, wiki.Labels)
	}
	s := wiki.Spec
	if s.Slug != "wiki" || s.Name != "Team wiki" || s.Description == nil || *s.Description != "The wiki of team A." ||
		s.Protocol != "https" || s.Target.Host != "echo.team-a.svc.cluster.local" || s.Target.Port != 8080 ||
		s.HTTP == nil || s.HTTP.TLSVerify == nil || *s.HTTP.TLSVerify ||
		s.RayGroupRef != (v1alpha1.RayGroupReference{Name: "edge"}) ||
		s.PolicyRef == nil || *s.PolicyRef != (v1alpha1.PolicyReference{Kind: KindAccessPolicy, Name: "sales"}) ||
		s.ValuesFrom["http.ca_bundle_pem"].SecretKeyRef == nil || *s.ValuesFrom["http.ca_bundle_pem"].SecretKeyRef != (v1alpha1.KeySelector{Name: "wiki-ca", Key: "bundle.pem"}) {
		t.Fatalf("web-wiki spec %+v", s)
	}
	if docs.Spec.Slug != "docs" || docs.Spec.Name != "Team wiki" || docs.Spec.Target.Host != "docs.team-a.svc.cluster.local" || docs.Spec.Target.Port != 8081 {
		t.Fatalf("web-docs spec %+v", docs.Spec)
	}
	evs := h.events()
	if !hasTypedEvent(evs, "Warning", v1alpha1.EventIngressTLSIgnored) || !hasTypedEvent(evs, "Normal", v1alpha1.EventIngressPublished) {
		t.Fatalf("events %v", evs)
	}
	if lb := ing.Status.LoadBalancer.Ingress; len(lb) != 1 || lb[0].Hostname != "dp.example.com" {
		t.Fatalf("status %+v, want the parameters' statusHostname", ing.Status.LoadBalancer)
	}

	// The Application reconciler publishes it in ZeroRay with the policy.
	rg, pol := rayGroup("team-a", "edge"), accessPolicy("team-a", "sales")
	h.mustReconcile(rg)
	h.mustReconcile(pol)
	h.mustReconcile(&wiki)
	h.mustReconcile(&wiki)
	wantCond(t, &wiki, v1alpha1.ConditionSynced, metav1.ConditionTrue, v1alpha1.ReasonSynced)
	cur := h.api.obj(collApplications, wiki.Status.ID)
	if cur["slug"] != "wiki" || cur["policy_id"] != pol.Status.ID || cur["hostname"] != "wiki."+testBaseDomain {
		t.Fatalf("application in ZeroRay %v", cur)
	}
	if _, id, _ := markerOf(cur); id != markerFor(KindApplication, "team-a", "web-wiki") {
		t.Fatalf("marker %q", id)
	}

	// A change made to the generated Application is put back.
	wiki.Spec.Target.Host = "evil.example.com"
	h.update(&wiki)
	h.reconcileIngress(r, ing)
	if err := h.k8s.Get(context.Background(), client.ObjectKeyFromObject(&wiki), &wiki); err != nil {
		t.Fatal(err)
	}
	if wiki.Spec.Target.Host != "echo.team-a.svc.cluster.local" {
		t.Fatalf("target %q not put back", wiki.Spec.Target.Host)
	}

	// A removed rule removes its Application.
	ing.Spec.Rules = ing.Spec.Rules[:1]
	h.update(ing)
	h.events()
	h.reconcileIngress(r, ing)
	if apps := h.apps("team-a"); len(apps) != 1 || apps[0].Name != "web-wiki" {
		t.Fatalf("after removing a rule: %v", apps)
	}
	if !hasTypedEvent(h.events(), "Normal", v1alpha1.EventIngressApplicationRemoved) {
		t.Fatal("no ApplicationRemoved event")
	}
}

// TestIngressGuards_FR_ADM_09_FR_ACC_02: every guard of ADR-0085 decision 11
// rejects the whole Ingress with a warning Event whose reason names the
// rule, creates nothing, deletes the Applications that the Ingress
// generated while it was valid, and clears the status. An Ingress without
// zeroray.io/policy never publishes (section 7.4 rule 5).
func TestIngressGuards_FR_ADM_09_FR_ACC_02(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(h *harness, ing *networkingv1.Ingress)
		reason string
	}{
		{"other host", func(_ *harness, i *networkingv1.Ingress) { i.Spec.Rules[0].Host = "wiki.example.org" }, v1alpha1.EventIngressRejectedHost},
		{"base domain itself", func(_ *harness, i *networkingv1.Ingress) { i.Spec.Rules[0].Host = testBaseDomain }, v1alpha1.EventIngressRejectedHost},
		{"two labels before the base domain", func(_ *harness, i *networkingv1.Ingress) { i.Spec.Rules[0].Host = "a.wiki." + testBaseDomain }, v1alpha1.EventIngressRejectedHost},
		{"wildcard host", func(_ *harness, i *networkingv1.Ingress) { i.Spec.Rules[0].Host = "*." + testBaseDomain }, v1alpha1.EventIngressRejectedHost},
		{"no host", func(_ *harness, i *networkingv1.Ingress) { i.Spec.Rules[0].Host = "" }, v1alpha1.EventIngressRejectedHost},
		{"no rule", func(_ *harness, i *networkingv1.Ingress) { i.Spec.Rules = nil }, v1alpha1.EventIngressRejectedHost},
		{"other path", func(_ *harness, i *networkingv1.Ingress) { i.Spec.Rules[0].HTTP.Paths[0].Path = "/api" }, v1alpha1.EventIngressRejectedPath},
		{"path type Exact", func(_ *harness, i *networkingv1.Ingress) {
			i.Spec.Rules[0].HTTP.Paths[0].PathType = ptr(networkingv1.PathTypeExact)
		}, v1alpha1.EventIngressRejectedPath},
		{"path type ImplementationSpecific", func(_ *harness, i *networkingv1.Ingress) {
			i.Spec.Rules[0].HTTP.Paths[0].PathType = ptr(networkingv1.PathTypeImplementationSpecific)
		}, v1alpha1.EventIngressRejectedPath},
		{"two paths", func(_ *harness, i *networkingv1.Ingress) {
			p := i.Spec.Rules[0].HTTP.Paths[0]
			p.Path = "/api"
			i.Spec.Rules[0].HTTP.Paths = append(i.Spec.Rules[0].HTTP.Paths, p)
		}, v1alpha1.EventIngressRejectedPath},
		{"no paths", func(_ *harness, i *networkingv1.Ingress) { i.Spec.Rules[0].HTTP = nil }, v1alpha1.EventIngressRejectedPath},
		{"two rules for one host", func(_ *harness, i *networkingv1.Ingress) {
			i.Spec.Rules = append(i.Spec.Rules, *i.Spec.Rules[0].DeepCopy())
		}, v1alpha1.EventIngressRejectedBackend},
		{"defaultBackend", func(_ *harness, i *networkingv1.Ingress) {
			i.Spec.DefaultBackend = &networkingv1.IngressBackend{Service: &networkingv1.IngressServiceBackend{Name: "echo", Port: networkingv1.ServiceBackendPort{Number: 80}}}
		}, v1alpha1.EventIngressRejectedBackend},
		{"resource backend", func(_ *harness, i *networkingv1.Ingress) {
			i.Spec.Rules[0].HTTP.Paths[0].Backend = networkingv1.IngressBackend{Resource: &corev1.TypedLocalObjectReference{Kind: "Bucket", Name: "b"}}
		}, v1alpha1.EventIngressRejectedBackend},
		{"no policy annotation", func(_ *harness, i *networkingv1.Ingress) { delete(i.Annotations, v1alpha1.AnnotationPolicy) }, v1alpha1.EventIngressRejectedPolicy},
		{"policy does not exist", func(_ *harness, i *networkingv1.Ingress) { i.Annotations[v1alpha1.AnnotationPolicy] = "nobody" }, v1alpha1.EventIngressRejectedPolicy},
		{"AccessPolicy of another namespace", func(h *harness, i *networkingv1.Ingress) {
			h.create(accessPolicy("team-b", "other"))
			i.Annotations[v1alpha1.AnnotationPolicy] = "other"
		}, v1alpha1.EventIngressRejectedPolicy},
		{"sub-policy", func(h *harness, i *networkingv1.Ingress) {
			p := accessPolicy("team-a", "part")
			p.Spec.Kind = "sub_policy"
			h.create(p)
			i.Annotations[v1alpha1.AnnotationPolicy] = "part"
		}, v1alpha1.EventIngressRejectedPolicy},
		{"ClusterAccessPolicy not listed in the parameters", func(h *harness, i *networkingv1.Ingress) {
			h.create(clusterPolicy("unlisted", &metav1.LabelSelector{}))
			i.Annotations[v1alpha1.AnnotationPolicy] = "cluster/unlisted"
		}, v1alpha1.EventIngressRejectedPolicy},
		{"ClusterAccessPolicy that does not admit the namespace", func(h *harness, i *networkingv1.Ingress) {
			h.create(clusterPolicy("shared", &metav1.LabelSelector{MatchLabels: map[string]string{"team": "b"}}))
			i.Annotations[v1alpha1.AnnotationPolicy] = "cluster/shared"
		}, v1alpha1.EventIngressRejectedPolicy},
		{"namespace not allowed", func(h *harness, i *networkingv1.Ingress) {
			h.create(accessPolicy("team-b", "sales"))
			i.Namespace = "team-b"
		}, v1alpha1.EventIngressRejectedNamespace},
		{"default RayGroup of another namespace", func(h *harness, _ *networkingv1.Ingress) {
			p := ingressParams("zeroray")
			_ = h.k8s.Get(context.Background(), client.ObjectKeyFromObject(p), p)
			p.Spec.DefaultRayGroupRef = &v1alpha1.IngressRayGroupReference{Namespace: "team-b", Name: "edge"}
			h.update(p)
		}, v1alpha1.EventIngressRejectedRayGroup},
		{"no ray group", func(h *harness, _ *networkingv1.Ingress) {
			p := ingressParams("zeroray")
			_ = h.k8s.Get(context.Background(), client.ObjectKeyFromObject(p), p)
			p.Spec.DefaultRayGroupRef = nil
			h.update(p)
		}, v1alpha1.EventIngressRejectedRayGroup},
		{"external ray group not admitted", func(_ *harness, i *networkingv1.Ingress) {
			i.Annotations[v1alpha1.AnnotationRayGroup] = v1alpha1.IngressRayGroupExternalPrefix + externalGroupID
		}, v1alpha1.EventIngressRejectedRayGroup},
		{"remote protocol", func(_ *harness, i *networkingv1.Ingress) { i.Annotations[v1alpha1.AnnotationBackendProtocol] = "rdp" }, v1alpha1.EventIngressRejectedProtocol},
		{"tls-verify not a boolean", func(_ *harness, i *networkingv1.Ingress) { i.Annotations[v1alpha1.AnnotationTLSVerify] = "yes" }, v1alpha1.EventIngressRejectedAnnotation},
		{"malformed ca-bundle-secret", func(_ *harness, i *networkingv1.Ingress) {
			i.Annotations[v1alpha1.AnnotationCABundleSecret] = "Not_A_Secret"
		}, v1alpha1.EventIngressRejectedAnnotation},
		{"class without parameters", func(h *harness, _ *networkingv1.Ingress) {
			c := ingressClass("zeroray", "")
			_ = h.k8s.Get(context.Background(), client.ObjectKeyFromObject(c), c)
			c.Spec.Parameters = nil
			h.update(c)
		}, v1alpha1.EventIngressRejectedParameters},
		{"parameters do not exist", func(h *harness, _ *networkingv1.Ingress) { h.delete(ingressParams("zeroray")) }, v1alpha1.EventIngressRejectedParameters},
		{"Application of another owner", func(h *harness, _ *networkingv1.Ingress) {
			h.create(application("team-a", "web-wiki", "edge"))
		}, v1alpha1.EventIngressRejectedConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ing := ingress("team-a", "web", "wiki."+testBaseDomain)
			h := ingressHarness(t)
			r := h.ingressReconciler()
			conflict := tc.reason == v1alpha1.EventIngressRejectedConflict
			namespaced := ing.Namespace
			if !conflict {
				// First valid: it publishes, so the rejection must remove it.
				h.create(ing)
				h.reconcileIngress(r, ing)
				if len(h.apps("team-a")) != 1 || len(ing.Status.LoadBalancer.Ingress) != 1 {
					t.Fatalf("the valid Ingress did not publish: %v", h.events())
				}
				h.events()
				h.delete(ing)
				ing = ingress("team-a", "web", "wiki."+testBaseDomain)
				ing.Status = networkingv1.IngressStatus{}
			}
			tc.mutate(h, ing)
			if ing.Namespace != namespaced {
				// Moved to another namespace: the old one keeps nothing.
				namespaced = ing.Namespace
			}
			h.create(ing)
			h.reconcileIngress(r, ing)
			evs := h.events()
			if !hasTypedEvent(evs, "Warning", tc.reason) {
				t.Fatalf("no warning %s, events %v", tc.reason, evs)
			}
			for _, e := range evs {
				if strings.HasPrefix(e, "Warning "+tc.reason+" ") && !strings.Contains(e, "Rule ") {
					t.Errorf("rejection does not name the rule: %s", e)
				}
			}
			for _, a := range h.apps(namespaced) {
				if metav1.IsControlledBy(&a, ing) {
					t.Fatalf("Application %s generated by a rejected Ingress", a.Name)
				}
			}
			if len(ing.Status.LoadBalancer.Ingress) != 0 {
				t.Fatalf("status %+v on a rejected Ingress", ing.Status.LoadBalancer)
			}
			if h.api.writes() != 0 {
				t.Fatal("the Ingress adapter wrote to the Admin API")
			}
		})
	}
}

// TestIngressRejectionRemovesApplications_FR_ADM_09: an Ingress that was
// valid and then loses its policy annotation removes the Applications it
// generated (with them the applications in ZeroRay), so a forgotten
// annotation never leaves an application published.
func TestIngressRejectionRemovesApplications_FR_ADM_09(t *testing.T) {
	ing := ingress("team-a", "web", "wiki."+testBaseDomain)
	h := ingressHarness(t, ing)
	r := h.ingressReconciler()
	h.reconcileIngress(r, ing)
	if len(h.apps("team-a")) != 1 || len(ing.Status.LoadBalancer.Ingress) != 1 {
		t.Fatal("not published")
	}
	delete(ing.Annotations, v1alpha1.AnnotationPolicy)
	h.update(ing)
	h.events()
	h.reconcileIngress(r, ing)
	evs := h.events()
	if len(h.apps("team-a")) != 0 || !hasTypedEvent(evs, "Warning", v1alpha1.EventIngressRejectedPolicy) ||
		!hasTypedEvent(evs, "Normal", v1alpha1.EventIngressApplicationRemoved) || len(ing.Status.LoadBalancer.Ingress) != 0 {
		t.Fatalf("apps %v, events %v, status %+v", h.apps("team-a"), evs, ing.Status)
	}
}

// TestIngressConsentPaths_FR_ADM_09: a ClusterAccessPolicy that the
// parameters list and that admits the namespace, an external ray group that
// the operator configuration admits, and a RayGroup named by annotation.
func TestIngressConsentPaths_FR_ADM_09(t *testing.T) {
	ing := ingress("team-a", "web", "wiki."+testBaseDomain)
	ing.Annotations[v1alpha1.AnnotationPolicy] = "cluster/shared"
	ing.Annotations[v1alpha1.AnnotationRayGroup] = v1alpha1.IngressRayGroupExternalPrefix + externalGroupID
	h := ingressHarness(t, ing, clusterPolicy("shared", &metav1.LabelSelector{MatchLabels: map[string]string{"team": "a"}}))
	h.set.ExternalRayGroups = []ExternalRayGroup{{ID: externalGroupID, AllowedNamespaces: &NamespaceSelector{MatchLabels: map[string]string{"team": "a"}}}}
	r := h.ingressReconciler()
	h.reconcileIngress(r, ing)
	apps := h.apps("team-a")
	if len(apps) != 1 {
		t.Fatalf("not published: %v", h.events())
	}
	s := apps[0].Spec
	if *s.PolicyRef != (v1alpha1.PolicyReference{Kind: KindClusterAccessPolicy, Name: "shared"}) ||
		s.RayGroupRef != (v1alpha1.RayGroupReference{ID: externalGroupID}) {
		t.Fatalf("spec %+v %+v", s.PolicyRef, s.RayGroupRef)
	}
	ing.Annotations[v1alpha1.AnnotationRayGroup] = "other"
	h.update(ing)
	h.reconcileIngress(r, ing)
	if got := h.apps("team-a")[0].Spec.RayGroupRef; got != (v1alpha1.RayGroupReference{Name: "other"}) {
		t.Fatalf("rayGroupRef %+v", got)
	}
}

// TestIngressOtherClass_FR_ADM_09: an Ingress of another controller's class,
// or without a class, is not touched; one that leaves the class loses its
// Applications.
func TestIngressOtherClass_FR_ADM_09(t *testing.T) {
	other := &networkingv1.IngressClass{ObjectMeta: metav1.ObjectMeta{Name: "traefik"},
		Spec: networkingv1.IngressClassSpec{Controller: "traefik.io/ingress-controller"}}
	ing := ingress("team-a", "web", "wiki."+testBaseDomain)
	h := ingressHarness(t, ing, other)
	r := h.ingressReconciler()
	h.reconcileIngress(r, ing)
	if len(h.apps("team-a")) != 1 {
		t.Fatal("not published")
	}
	h.events()
	ing.Spec.IngressClassName = ptr("traefik")
	h.update(ing)
	h.reconcileIngress(r, ing)
	if len(h.apps("team-a")) != 0 {
		t.Fatal("an Ingress of another class keeps its Applications")
	}
	h.events()
	ing.Spec.IngressClassName = nil
	h.update(ing)
	h.reconcileIngress(r, ing)
	if evs := h.events(); len(evs) != 0 || len(h.apps("team-a")) != 0 {
		t.Fatalf("an Ingress without class: events %v", evs)
	}
}

// TestIngressServicePortUnresolved_FR_ADM_09: a rule whose named port
// cannot be resolved (no Service) is not published until it resolves, with a
// ServicePortUnresolved warning (ADR-0085 amendment 11.5).
func TestIngressServicePortUnresolved_FR_ADM_09(t *testing.T) {
	ing := ingress("team-a", "web", "wiki."+testBaseDomain)
	ing.Spec.Rules[0].HTTP.Paths[0].Backend.Service.Port = networkingv1.ServiceBackendPort{Name: "http"}
	h := ingressHarness(t, ing)
	r := h.ingressReconciler()
	h.reconcileIngress(r, ing)
	if len(h.apps("team-a")) != 0 || !hasTypedEvent(h.events(), "Warning", v1alpha1.EventIngressServicePortUnresolved) ||
		len(ing.Status.LoadBalancer.Ingress) != 0 {
		t.Fatal("published without the port")
	}
	h.create(&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "echo"},
		Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 9000}}}})
	h.reconcileIngress(r, ing)
	if apps := h.apps("team-a"); len(apps) != 1 || apps[0].Spec.Target.Port != 9000 || len(ing.Status.LoadBalancer.Ingress) != 1 {
		t.Fatalf("apps %v, status %+v", apps, ing.Status.LoadBalancer)
	}
}

// TestIngressPortUnresolvedHostReplaced_FR_ADM_09_FR_ACC_02: a rule whose
// host is replaced while the new backend's named port is unresolved
// unpublishes the old host at once; an unresolved port never freezes the
// rest of the Ingress.
func TestIngressPortUnresolvedHostReplaced_FR_ADM_09_FR_ACC_02(t *testing.T) {
	ing := ingress("team-a", "web", "wiki."+testBaseDomain)
	h := ingressHarness(t, ing)
	r := h.ingressReconciler()
	h.reconcileIngress(r, ing)
	if apps := h.apps("team-a"); len(apps) != 1 || apps[0].Name != "web-wiki" {
		t.Fatalf("not published: %v", apps)
	}
	h.events()
	ing.Spec.Rules[0].Host = "docs." + testBaseDomain
	ing.Spec.Rules[0].HTTP.Paths[0].Backend.Service = &networkingv1.IngressServiceBackend{
		Name: "docs", Port: networkingv1.ServiceBackendPort{Name: "http"}}
	h.update(ing)
	h.reconcileIngress(r, ing)
	evs := h.events()
	if apps := h.apps("team-a"); len(apps) != 0 {
		t.Fatalf("after replacing the host: %v", apps)
	}
	if !hasTypedEvent(evs, "Warning", v1alpha1.EventIngressServicePortUnresolved) ||
		!hasTypedEvent(evs, "Normal", v1alpha1.EventIngressApplicationRemoved) {
		t.Fatalf("events %v", evs)
	}
	// A later rule's guard still rejects while the first port is unresolved.
	bad := ing.Spec.Rules[0].DeepCopy()
	bad.Host = "*." + testBaseDomain
	ing.Spec.Rules = append(ing.Spec.Rules, *bad)
	h.update(ing)
	h.reconcileIngress(r, ing)
	if !hasTypedEvent(h.events(), "Warning", v1alpha1.EventIngressRejectedHost) {
		t.Fatal("a later rule's guard is held back by an unresolved port")
	}
}

// TestIngressPortUnresolvedPolicyChanged_FR_ADM_09: a policy change made
// together with a backend change to an unresolved named port is applied, and
// the generated Application keeps its current port until the new one
// resolves.
func TestIngressPortUnresolvedPolicyChanged_FR_ADM_09(t *testing.T) {
	ing := ingress("team-a", "web", "wiki."+testBaseDomain)
	h := ingressHarness(t, ing, accessPolicy("team-a", "engineering"))
	r := h.ingressReconciler()
	h.reconcileIngress(r, ing)
	ing.Annotations[v1alpha1.AnnotationPolicy] = "engineering"
	ing.Spec.Rules[0].HTTP.Paths[0].Backend.Service.Port = networkingv1.ServiceBackendPort{Name: "http"}
	h.update(ing)
	h.events()
	h.reconcileIngress(r, ing)
	apps := h.apps("team-a")
	if len(apps) != 1 {
		t.Fatalf("apps %v", apps)
	}
	s := apps[0].Spec
	if s.PolicyRef == nil || *s.PolicyRef != (v1alpha1.PolicyReference{Kind: KindAccessPolicy, Name: "engineering"}) ||
		s.Target.Port != 8080 || s.Target.Host != "echo.team-a.svc.cluster.local" {
		t.Fatalf("spec %+v", s)
	}
	if !hasTypedEvent(h.events(), "Warning", v1alpha1.EventIngressServicePortUnresolved) {
		t.Fatal("no ServicePortUnresolved event")
	}
	if len(ing.Status.LoadBalancer.Ingress) != 1 {
		t.Fatalf("status %+v", ing.Status.LoadBalancer)
	}
	h.create(&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "echo"},
		Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 9000}}}})
	h.reconcileIngress(r, ing)
	if apps := h.apps("team-a"); apps[0].Spec.Target.Port != 9000 {
		t.Fatalf("port %d after the Service appeared", apps[0].Spec.Target.Port)
	}
}

// TestIngressPortUnresolvedBackendSwap_FR_ADM_09: when the backend Service
// changes to one whose named port does not resolve, the Application keeps
// its whole old target; the new Service is never published on the old
// Service's port number. The other changes still apply.
func TestIngressPortUnresolvedBackendSwap_FR_ADM_09(t *testing.T) {
	ing := ingress("team-a", "web", "wiki."+testBaseDomain)
	h := ingressHarness(t, ing, accessPolicy("team-a", "engineering"))
	r := h.ingressReconciler()
	h.reconcileIngress(r, ing)
	h.create(&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "admin"},
		Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "debug", Port: 8080}, {Name: "ui", Port: 80}}}})
	ing.Annotations[v1alpha1.AnnotationPolicy] = "engineering"
	ing.Spec.Rules[0].HTTP.Paths[0].Backend.Service.Name = "admin"
	ing.Spec.Rules[0].HTTP.Paths[0].Backend.Service.Port = networkingv1.ServiceBackendPort{Name: "web"}
	h.update(ing)
	h.reconcileIngress(r, ing)
	apps := h.apps("team-a")
	if len(apps) != 1 {
		t.Fatalf("apps %v", apps)
	}
	s := apps[0].Spec
	if s.Target.Host != "echo.team-a.svc.cluster.local" || s.Target.Port != 8080 {
		t.Fatalf("target %+v, want the old target kept whole", s.Target)
	}
	if s.PolicyRef == nil || s.PolicyRef.Name != "engineering" {
		t.Fatalf("policy %+v not applied", s.PolicyRef)
	}
	ing.Spec.Rules[0].HTTP.Paths[0].Backend.Service.Port = networkingv1.ServiceBackendPort{Name: "ui"}
	h.update(ing)
	h.reconcileIngress(r, ing)
	if s := h.apps("team-a")[0].Spec; s.Target.Host != "admin.team-a.svc.cluster.local" || s.Target.Port != 80 {
		t.Fatalf("target %+v once the port resolves", s.Target)
	}
}

// TestIngressConflictRetriesSoon_FR_ADM_09: RejectedConflict is checked
// again soon, because removing the other Application raises no event for
// the Ingress; once it is gone the Ingress publishes.
func TestIngressConflictRetriesSoon_FR_ADM_09(t *testing.T) {
	ing := ingress("team-a", "web", "wiki."+testBaseDomain)
	other := application("team-a", "web-wiki", "edge")
	h := ingressHarness(t, ing, other)
	r := h.ingressReconciler()
	res, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ing)})
	if err != nil || res.RequeueAfter != conflictRetry || !hasTypedEvent(h.events(), "Warning", v1alpha1.EventIngressRejectedConflict) {
		t.Fatalf("result %+v, error %v", res, err)
	}
	h.delete(other)
	h.reconcileIngress(r, ing)
	if apps := h.apps("team-a"); len(apps) != 1 || !metav1.IsControlledBy(&apps[0], ing) {
		t.Fatalf("apps %v", apps)
	}
}

// TestIngressLeavesClassClearsStatus_FR_ADM_09: an Ingress that leaves the
// class, or whose IngressClass is deleted, loses the status address that the
// adapter wrote; entries of other controllers stay.
func TestIngressLeavesClassClearsStatus_FR_ADM_09(t *testing.T) {
	ing := ingress("team-a", "web", "wiki."+testBaseDomain)
	h := ingressHarness(t, ing)
	r := h.ingressReconciler()
	h.reconcileIngress(r, ing)
	if len(ing.Status.LoadBalancer.Ingress) != 1 {
		t.Fatal("not published")
	}
	h.delete(ingressClass("zeroray", "zeroray"))
	h.reconcileIngress(r, ing)
	if len(ing.Status.LoadBalancer.Ingress) != 0 || len(h.apps("team-a")) != 0 {
		t.Fatalf("after deleting the IngressClass: status %+v", ing.Status.LoadBalancer)
	}

	h.create(ingressClass("zeroray", "zeroray"))
	h.reconcileIngress(r, ing)
	ing.Status.LoadBalancer.Ingress = append(ing.Status.LoadBalancer.Ingress, networkingv1.IngressLoadBalancerIngress{IP: "192.0.2.7"})
	if err := h.k8s.Status().Update(context.Background(), ing); err != nil {
		t.Fatal(err)
	}
	ing.Spec.IngressClassName = ptr("other")
	h.update(ing)
	h.reconcileIngress(r, ing)
	if lb := ing.Status.LoadBalancer.Ingress; len(lb) != 1 || lb[0].IP != "192.0.2.7" {
		t.Fatalf("after leaving the class: status %+v", ing.Status.LoadBalancer)
	}
}

// TestIngressTLSIgnoredOncePerGeneration_FR_ADM_09: TLSIgnored is emitted
// once per generation of the Ingress, not at every resync.
func TestIngressTLSIgnoredOncePerGeneration_FR_ADM_09(t *testing.T) {
	ing := ingress("team-a", "web", "wiki."+testBaseDomain)
	ing.Spec.TLS = []networkingv1.IngressTLS{{SecretName: "wiki-tls"}}
	h := ingressHarness(t, ing)
	r := h.ingressReconciler()
	count := func() int {
		n := 0
		for _, e := range h.events() {
			if strings.HasPrefix(e, "Warning "+v1alpha1.EventIngressTLSIgnored+" ") {
				n++
			}
		}
		return n
	}
	h.reconcileIngress(r, ing)
	h.reconcileIngress(r, ing)
	if n := count(); n != 1 {
		t.Fatalf("%d TLSIgnored events, want 1", n)
	}
	// The fake client does not count generations; the API server does.
	ing.Generation++
	ing.Spec.TLS[0].SecretName = "wiki-tls-2"
	h.update(ing)
	h.reconcileIngress(r, ing)
	if n := count(); n != 1 {
		t.Fatalf("%d TLSIgnored events after a new generation (%d), want 1", n, ing.Generation)
	}
}

// TestIngressApplicationNotSynced_FR_ADM_09_FR_ACC_02: a slug that another
// application already has fails with the API's 409 in the generated
// Application's Synced condition, and the Ingress gets one warning Event.
func TestIngressApplicationNotSynced_FR_ADM_09_FR_ACC_02(t *testing.T) {
	ing := ingress("team-a", "web", "wiki."+testBaseDomain)
	h := ingressHarness(t, ing)
	rg, pol := rayGroup("team-a", "edge"), accessPolicy("team-a", "sales")
	h.mustReconcile(rg)
	h.mustReconcile(pol)
	h.api.put(collApplications, object{"name": "Taken", "slug": "wiki", "protocol": "http",
		"target": object{"host": "x", "port": 80}, "ray_group_id": rg.Status.ID})
	r := h.ingressReconciler()
	h.reconcileIngress(r, ing)
	app := &h.apps("team-a")[0]
	_, _ = h.reconcile(app)
	wantCond(t, app, v1alpha1.ConditionSynced, metav1.ConditionFalse, v1alpha1.ReasonAPIError)
	h.events()
	h.reconcileIngress(r, ing)
	h.reconcileIngress(r, ing)
	n := 0
	for _, e := range h.events() {
		if strings.HasPrefix(e, "Warning "+v1alpha1.EventIngressApplicationNotSynced+" ") {
			n++
			if !strings.Contains(e, "409") {
				t.Errorf("event does not carry the API's answer: %s", e)
			}
		}
	}
	if n != 1 {
		t.Fatalf("%d ApplicationNotSynced events, want 1", n)
	}
}

func TestGeneratedName_FR_ADM_09(t *testing.T) {
	if got := generatedName("web", "wiki"); got != "web-wiki" {
		t.Fatalf("got %q", got)
	}
	long := strings.Repeat("a", 250)
	a, b := generatedName(long, "wiki"), generatedName(long, "docs")
	if a == b || len(a) > validation.DNS1123SubdomainMaxLength || len(validation.IsDNS1123Subdomain(a)) > 0 {
		t.Fatalf("long names %q %q", a, b)
	}
}
