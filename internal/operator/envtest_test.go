package operator

import (
	"context"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	eventsv1 "k8s.io/api/events/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"

	"github.com/zerorayhq/zeroray/api"
	"github.com/zerorayhq/zeroray/api/gen/go/crd/v1alpha1"
)

// startEnvtest starts a real API server and etcd with the generated CRDs.
// It skips the test when KUBEBUILDER_ASSETS does not name the envtest
// binaries (kube-apiserver, etcd), for example
// KUBEBUILDER_ASSETS=$(setup-envtest use -p path 1.37.x).
func startEnvtest(t *testing.T) (client.Client, *rest.Config) {
	t.Helper()
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("KUBEBUILDER_ASSETS is not set; envtest binaries (kube-apiserver, etcd) are needed")
	}
	var crds []*apiextensionsv1.CustomResourceDefinition
	err := fs.WalkDir(api.CRDs, "crd", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".yaml") {
			return err
		}
		raw, err := fs.ReadFile(api.CRDs, p)
		if err != nil {
			return err
		}
		var crd apiextensionsv1.CustomResourceDefinition
		if err := yaml.UnmarshalStrict(raw, &crd); err != nil {
			return err
		}
		crds = append(crds, &crd)
		return nil
	})
	if err != nil || len(crds) != 5 {
		t.Fatalf("CRDs: %d, %v", len(crds), err)
	}
	env := &envtest.Environment{CRDs: crds, ErrorIfCRDPathMissing: true}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("envtest: %v", err)
	}
	t.Cleanup(func() { _ = env.Stop() })
	scheme, _ := NewScheme()
	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	return c, cfg
}

// requestLog records the collection reads (list and watch) of Secrets and
// ConfigMaps that pass through a rest.Config's transport.
type requestLog struct {
	mu      sync.Mutex
	entries []string // "<path>?<query> Accept: <accept>"
}

func (l *requestLog) wrap(rt http.RoundTripper) http.RoundTripper {
	return roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodGet && (strings.HasSuffix(req.URL.Path, "/secrets") || strings.HasSuffix(req.URL.Path, "/configmaps")) {
			l.mu.Lock()
			l.entries = append(l.entries, req.URL.Path+"?"+req.URL.RawQuery+" Accept: "+req.Header.Get("Accept"))
			l.mu.Unlock()
		}
		return rt.RoundTrip(req)
	})
}

// checkMetadataOnly: every list or watch of Secrets and ConfigMaps asked
// for metadata only (PartialObjectMetadata), and both kinds were watched.
func (l *requestLog) checkMetadataOnly(t *testing.T) {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	seen := map[string]bool{}
	for _, e := range l.entries {
		if !strings.Contains(e, "as=PartialObjectMetadata") {
			t.Errorf("the operator read Secret or ConfigMap data through a list or watch: %s", e)
		}
		for _, kind := range []string{"/secrets?", "/configmaps?"} {
			if strings.Contains(e, kind) {
				seen[kind] = true
			}
		}
	}
	if !seen["/secrets?"] || !seen["/configmaps?"] {
		t.Errorf("Secrets and ConfigMaps are not both watched (metadata): %q", l.entries)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func eventually(t *testing.T, what string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// TestOperatorEnvtest_FR_ADM_08 runs the whole manager against a real API
// server with the generated CRDs: finalizers, status subresource,
// conditions, dependency watches, drift correction by resync, and deletion.
func TestOperatorEnvtest_FR_ADM_08(t *testing.T) {
	c, cfg := startEnvtest(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, o := range []client.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "zeroray-operator"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team-a", Labels: map[string]string{"team": "a"}}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "zeroray-operator", Name: "sys"}, Data: map[string][]byte{"token": []byte(sysToken)}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "zeroray-operator", Name: "pol"}, Data: map[string][]byte{"token": []byte(policyToken)}},
	} {
		if err := c.Create(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	fa := startFakeAdmin(t)
	t.Cleanup(func() { fa.checkCalls(t) })
	s := Defaults().Operator
	s.Instance, s.Namespace, s.InstanceSuffix = "envtest", "zeroray-operator", SuffixKubeSystemUID
	s.AdminAPI.URL = fa.URL
	s.Tokens.SystemAdministrator.Secret, s.Tokens.PolicyAdministrator.Secret = "sys", "pol"
	s.ResyncPeriod = 2 * time.Second
	s.LeaderElection.Enabled = false
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	// The manager's requests for Secrets and ConfigMaps are recorded, to
	// check that it never lists or watches their data (issue #327).
	reqs := &requestLog{}
	mcfg := rest.CopyConfig(cfg)
	mcfg.Wrap(reqs.wrap)
	mgr, tokens, err := NewManager(ctx, Options{Settings: s, RestConfig: mcfg, Logger: log,
		Metrics: NewMetrics(prometheus.NewRegistry()), HTTPClient: fa.Client, SkipNameValidation: true})
	if err != nil {
		t.Fatal(err)
	}
	tokens.Refresh(ctx)
	done := make(chan error, 1)
	go func() { done <- mgr.Start(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Log(err)
		}
	}()

	app := application("team-a", "crm", "edge")
	app.Spec.PolicyRef = &v1alpha1.PolicyReference{Name: "sales"}
	app.Spec.ValuesFrom = map[string]v1alpha1.ValueSource{
		"http.ca_bundle_pem": {ConfigMapKeyRef: &v1alpha1.KeySelector{Name: "crm-ca", Key: "ca.crt"}}}
	caMap := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "crm-ca"}, Data: map[string]string{"ca.crt": "first"}}
	if err := c.Create(ctx, caMap); err != nil {
		t.Fatal(err)
	}
	// Created in reverse order: the application waits for its dependencies.
	for _, o := range []client.Object{app, accessPolicy("team-a", "sales"), rayGroup("team-a", "edge")} {
		if err := c.Create(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	get := func(o client.Object) client.Object {
		_ = c.Get(ctx, client.ObjectKeyFromObject(o), o)
		return o
	}
	eventually(t, "Application Ready", func() bool {
		return meta.IsStatusConditionTrue(get(app).(*v1alpha1.Application).Status.Conditions, v1alpha1.ConditionReady)
	})
	if len(app.Finalizers) != 1 || app.Finalizers[0] != v1alpha1.Finalizer || app.Status.ObservedGeneration != app.Generation {
		t.Fatalf("metadata %v status %+v", app.Finalizers, app.Status)
	}
	cur := fa.obj(collApplications, app.Status.ID)
	if _, id, _ := markerOf(cur); !strings.HasPrefix(id, "envtest-") || !strings.HasSuffix(id, "/team-a/Application/crm") {
		t.Fatalf("marker id %q (want the kube-system UID suffix)", id)
	}
	if cur["policy_id"] == nil {
		t.Fatal("policy not assigned")
	}

	// A value from a ConfigMap is read from the API server (the cache
	// holds only metadata) and follows a change of the ConfigMap.
	if v, _ := getPath(cur, "http.ca_bundle_pem"); v != "first" {
		t.Fatalf("http.ca_bundle_pem %v", v)
	}
	caMap.Data["ca.crt"] = "second"
	if err := c.Update(ctx, caMap); err != nil {
		t.Fatal(err)
	}
	eventually(t, "ConfigMap change applied", func() bool {
		v, _ := getPath(fa.obj(collApplications, app.Status.ID), "http.ca_bundle_pem")
		return v == "second"
	})
	reqs.checkMetadataOnly(t)

	// Drift is corrected by the periodic resync.
	fa.edit(collApplications, app.Status.ID, func(o object) { setPath(o, "target.host", "evil.example.com") })
	eventually(t, "drift corrected", func() bool {
		h, _ := getPath(fa.obj(collApplications, app.Status.ID), "target.host")
		return h == "echo.team-a.svc.cluster.local"
	})

	// Withdrawn consent: relabelling the namespace clears the assignment
	// of an application that uses a ClusterAccessPolicy (ADR-0085,
	// amendments of 2026-12-19, item 9.1).
	cp := clusterPolicy("shared", &metav1.LabelSelector{MatchLabels: map[string]string{"team": "a"}})
	erp := application("team-a", "erp", "edge")
	erp.Spec.PolicyRef = &v1alpha1.PolicyReference{Kind: KindClusterAccessPolicy, Name: "shared"}
	for _, o := range []client.Object{cp, erp} {
		if err := c.Create(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	eventually(t, "second Application Ready", func() bool {
		return meta.IsStatusConditionTrue(get(erp).(*v1alpha1.Application).Status.Conditions, v1alpha1.ConditionReady)
	})
	var ns corev1.Namespace
	if err := c.Get(ctx, client.ObjectKey{Name: "team-a"}, &ns); err != nil {
		t.Fatal(err)
	}
	ns.Labels["team"] = "x"
	if err := c.Update(ctx, &ns); err != nil {
		t.Fatal(err)
	}
	eventually(t, "assignment cleared after the namespace lost its label", func() bool {
		cond := meta.FindStatusCondition(get(erp).(*v1alpha1.Application).Status.Conditions, v1alpha1.ConditionSynced)
		return cond != nil && cond.Reason == v1alpha1.ReasonPolicyNotAllowed && fa.obj(collApplications, erp.Status.ID)["policy_id"] == nil
	})

	// Deleting removes the resources and the finalizers.
	ids := map[string]string{collApplications: app.Status.ID, collApplications + "/erp": erp.Status.ID}
	pol := get(accessPolicy("team-a", "sales")).(*v1alpha1.AccessPolicy)
	rg := get(rayGroup("team-a", "edge")).(*v1alpha1.RayGroup)
	cp = get(cp).(*v1alpha1.ClusterAccessPolicy)
	ids[collPolicies], ids[collRayGroups], ids[collPolicies+"/shared"] = pol.Status.ID, rg.Status.ID, cp.Status.ID
	for _, o := range []client.Object{app, erp, pol, cp, rg} {
		if err := c.Delete(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	eventually(t, "custom resources gone", func() bool {
		for _, o := range []client.Object{application("team-a", "crm", ""), application("team-a", "erp", ""), accessPolicy("team-a", "sales"),
			clusterPolicy("shared", nil), rayGroup("team-a", "edge")} {
			if err := c.Get(ctx, client.ObjectKeyFromObject(o), o); err == nil {
				return false
			}
		}
		return true
	})
	for key, id := range ids {
		coll, _, _ := strings.Cut(key, "/")
		if fa.obj(coll, id) != nil {
			t.Errorf("%s %s left in the Admin API", key, id)
		}
	}
}

// TestInClusterRaysEnvtest_FR_ADM_08_FR_CON_01_NFR_SEC_03 runs a RayGroup with an
// in-cluster ray against a real API server, which validates the
// StatefulSet, Secret and NetworkPolicy the operator writes, its owner
// references, the status.rays schema and the pinned CA fingerprints
// (ADR-0085 decision 3.4, ADR-0094 decision 1.2).
func TestInClusterRaysEnvtest_FR_ADM_08_FR_CON_01_NFR_SEC_03(t *testing.T) {
	c, cfg := startEnvtest(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, o := range []client.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "zeroray-operator"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team-a"}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "zeroray-operator", Name: "sys"}, Data: map[string][]byte{"token": []byte(sysToken)}},
	} {
		if err := c.Create(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	fa := startFakeAdmin(t)
	t.Cleanup(func() { fa.checkCalls(t) })
	s := Defaults().Operator
	s.Instance, s.Namespace = "envtest", "zeroray-operator"
	s.AdminAPI.URL = fa.URL
	s.Tokens.SystemAdministrator.Secret = "sys"
	s.LeaderElection.Enabled = false
	s.Rays.Image, s.Rays.DataPlaneURL, s.Rays.PollInterval = "ghcr.io/zerorayhq/zeroray/ray:1.0.0", "https://tunnel.access.example.com", time.Second
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	mgr, tokens, err := NewManager(ctx, Options{Settings: s, RestConfig: cfg, Logger: log,
		Metrics: NewMetrics(prometheus.NewRegistry()), HTTPClient: fa.Client, SkipNameValidation: true})
	if err != nil {
		t.Fatal(err)
	}
	tokens.Refresh(ctx)
	done := make(chan error, 1)
	go func() { done <- mgr.Start(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Log(err)
		}
	}()

	// The token carries CA fingerprints (ADR-0094): the pod pins them.
	fa.caFingerprints = []any{testFingerprintA}
	rg := rayGroup("team-a", "edge")
	rg.Spec.Rays = &v1alpha1.InClusterRays{Replicas: 1,
		DataPlaneCA: &v1alpha1.InClusterRayDataPlaneCA{ConfigMapKeyRef: v1alpha1.KeySelector{Name: "dp-ca", Key: "ca.crt"}}}
	if err := c.Create(ctx, rg); err != nil {
		t.Fatal(err)
	}
	var sec corev1.Secret
	eventually(t, "enrollment token in the Secret", func() bool {
		err := c.Get(ctx, client.ObjectKey{Namespace: "team-a", Name: "edge-ray-enrollment"}, &sec)
		return err == nil && len(sec.Data["edge-ray-0"]) > 0
	})
	if got := string(sec.Data["edge-ray-0.ca-fingerprints"]); got != testFingerprintA {
		t.Fatalf("CA fingerprints in the Secret %q (NFR-SEC-03)", got)
	}
	// The reconciler writes the Secret before the StatefulSet, the
	// NetworkPolicy and the Service: wait for each of them as well.
	var sts appsv1.StatefulSet
	eventually(t, "StatefulSet", func() bool {
		return c.Get(ctx, client.ObjectKey{Namespace: "team-a", Name: "edge-ray"}, &sts) == nil
	})
	var np networkingv1.NetworkPolicy
	eventually(t, "NetworkPolicy", func() bool {
		return c.Get(ctx, client.ObjectKey{Namespace: "team-a", Name: "edge-ray"}, &np) == nil
	})
	var svc corev1.Service
	eventually(t, "headless Service", func() bool {
		return c.Get(ctx, client.ObjectKey{Namespace: "team-a", Name: "edge-ray"}, &svc) == nil
	})
	if rayEnv(&sts)["ZERORAY_ENROLLMENT_CA_FINGERPRINTS_FILE"] != "/etc/zeroray/enrollment/$(POD_NAME).ca-fingerprints" {
		t.Fatalf("ray env %v: no CA fingerprints file (NFR-SEC-03)", rayEnv(&sts))
	}
	if svc.Spec.ClusterIP != corev1.ClusterIPNone || sts.Spec.ServiceName != "edge-ray" {
		t.Fatalf("Service clusterIP %q, StatefulSet serviceName %q", svc.Spec.ClusterIP, sts.Spec.ServiceName)
	}
	if metav1.GetControllerOf(&sts) == nil || metav1.GetControllerOf(&sec) == nil || metav1.GetControllerOf(&np) == nil ||
		metav1.GetControllerOf(&svc) == nil {
		t.Fatal("objects without the RayGroup as controller")
	}
	fa.enroll(string(sec.Data["edge-ray-0"]), "edge-ray-0")
	get := func() *v1alpha1.RayGroup {
		var o v1alpha1.RayGroup
		_ = c.Get(ctx, client.ObjectKeyFromObject(rg), &o)
		return &o
	}
	eventually(t, "RayGroup Ready with its ray online", func() bool {
		o := get()
		return meta.IsStatusConditionTrue(o.Status.Conditions, v1alpha1.ConditionReady) && len(o.Status.Rays) == 1 &&
			o.Status.Rays[0].State == rayStateOnline
	})
	eventually(t, "used token removed from the Secret", func() bool {
		err := c.Get(ctx, client.ObjectKey{Namespace: "team-a", Name: "edge-ray-enrollment"}, &sec)
		v, ok := sec.Data["edge-ray-0"]
		return err == nil && ok && len(v) == 0
	})
	// A StatefulSet deleted elsewhere is put back.
	if err := c.Delete(ctx, &sts); err != nil {
		t.Fatal(err)
	}
	eventually(t, "StatefulSet recreated", func() bool {
		var again appsv1.StatefulSet
		return c.Get(ctx, client.ObjectKey{Namespace: "team-a", Name: "edge-ray"}, &again) == nil && again.UID != sts.UID
	})
	groupID := get().Status.ID
	if err := c.Delete(ctx, rg); err != nil {
		t.Fatal(err)
	}
	eventually(t, "RayGroup gone", func() bool { return c.Get(ctx, client.ObjectKeyFromObject(rg), &v1alpha1.RayGroup{}) != nil })
	if fa.obj(collRayGroups, groupID) != nil || fa.count(collRays) != 0 || len(fa.revoked) != 1 {
		t.Fatalf("after delete: group %v, rays %d, revoked %v", fa.obj(collRayGroups, groupID), fa.count(collRays), fa.revoked)
	}
	if err := c.Get(ctx, client.ObjectKey{Namespace: "team-a", Name: "edge-ray-enrollment"}, &sec); err == nil {
		t.Fatal("the enrollment Secret is left")
	}
}

// TestIngressEnvtest_FR_ADM_09_FR_ACC_02 runs the Ingress adapter in the
// manager against a real API server: a stock networking.k8s.io/v1 Ingress of
// the class zeroray becomes an Application controlled by it, which the
// Application reconciler publishes; the status names the parameters'
// statusHostname; an Ingress without zeroray.io/policy and one in a
// namespace the parameters do not admit publish nothing and get a warning
// Event; removing the annotation later removes the Application and the
// application in ZeroRay (ADR-0085 decision 11).
func TestIngressEnvtest_FR_ADM_09_FR_ACC_02(t *testing.T) {
	c, cfg := startEnvtest(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, o := range []client.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "zeroray-operator"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team-a", Labels: map[string]string{"team": "a"}}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team-b"}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "zeroray-operator", Name: "sys"}, Data: map[string][]byte{"token": []byte(sysToken)}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "zeroray-operator", Name: "pol"}, Data: map[string][]byte{"token": []byte(policyToken)}},
		ingressClass("zeroray", "zeroray"), ingressParams("zeroray"),
		rayGroup("team-a", "edge"), accessPolicy("team-a", "sales"), accessPolicy("team-b", "sales"),
	} {
		if err := c.Create(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	fa := startFakeAdmin(t)
	t.Cleanup(func() { fa.checkCalls(t) })
	s := Defaults().Operator
	s.Instance, s.Namespace, s.InstanceSuffix = "envtest", "zeroray-operator", SuffixNone
	s.AdminAPI.URL = fa.URL
	s.Tokens.SystemAdministrator.Secret, s.Tokens.PolicyAdministrator.Secret = "sys", "pol"
	s.LeaderElection.Enabled = false
	s.Rays.Enabled = false
	s.Ingress.Enabled = true
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	mgr, tokens, err := NewManager(ctx, Options{Settings: s, RestConfig: cfg, Logger: log,
		Metrics: NewMetrics(prometheus.NewRegistry()), HTTPClient: fa.Client, SkipNameValidation: true})
	if err != nil {
		t.Fatal(err)
	}
	tokens.Refresh(ctx)
	done := make(chan error, 1)
	go func() { done <- mgr.Start(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Log(err)
		}
	}()

	newIngress := func(ns, name, host string) *networkingv1.Ingress {
		i := ingress(ns, name, host)
		i.UID = ""
		return i
	}
	ing := newIngress("team-a", "web", "wiki."+testBaseDomain)
	noPolicy := newIngress("team-a", "open", "open."+testBaseDomain)
	delete(noPolicy.Annotations, v1alpha1.AnnotationPolicy)
	otherNS := newIngress("team-b", "web", "other."+testBaseDomain)
	for _, o := range []client.Object{ing, noPolicy, otherNS} {
		if err := c.Create(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	app := &v1alpha1.Application{}
	key := client.ObjectKey{Namespace: "team-a", Name: "web-wiki"}
	eventually(t, "generated Application Ready", func() bool {
		return c.Get(ctx, key, app) == nil && meta.IsStatusConditionTrue(app.Status.Conditions, v1alpha1.ConditionReady)
	})
	if !metav1.IsControlledBy(app, ing) {
		t.Fatalf("owner references %v", app.OwnerReferences)
	}
	appID := app.Status.ID
	if cur := fa.obj(collApplications, appID); cur["slug"] != "wiki" || cur["policy_id"] == nil {
		t.Fatalf("application in ZeroRay %v", cur)
	}
	eventually(t, "Ingress status", func() bool {
		_ = c.Get(ctx, client.ObjectKeyFromObject(ing), ing)
		lb := ing.Status.LoadBalancer.Ingress
		return len(lb) == 1 && lb[0].Hostname == "dp.example.com"
	})
	warned := func(ns, name, reason string) bool {
		var evs eventsv1.EventList
		if err := c.List(ctx, &evs, client.InNamespace(ns)); err != nil {
			return false
		}
		for _, e := range evs.Items {
			if e.Regarding.Kind == "Ingress" && e.Regarding.Name == name && e.Type == corev1.EventTypeWarning && e.Reason == reason {
				return true
			}
		}
		return false
	}
	eventually(t, "warnings for the rejected Ingresses", func() bool {
		return warned("team-a", "open", v1alpha1.EventIngressRejectedPolicy) && warned("team-b", "web", v1alpha1.EventIngressRejectedNamespace)
	})
	for _, k := range []client.ObjectKey{{Namespace: "team-a", Name: "open-open"}, {Namespace: "team-b", Name: "web-other"}} {
		if err := c.Get(ctx, k, &v1alpha1.Application{}); err == nil {
			t.Fatalf("rejected Ingress generated Application %s", k)
		}
	}

	// Removing the policy annotation unpublishes the application.
	if err := c.Get(ctx, client.ObjectKeyFromObject(ing), ing); err != nil {
		t.Fatal(err)
	}
	delete(ing.Annotations, v1alpha1.AnnotationPolicy)
	if err := c.Update(ctx, ing); err != nil {
		t.Fatal(err)
	}
	eventually(t, "Application and application gone", func() bool {
		return c.Get(ctx, key, &v1alpha1.Application{}) != nil && fa.obj(collApplications, appID) == nil
	})
	eventually(t, "status cleared", func() bool {
		_ = c.Get(ctx, client.ObjectKeyFromObject(ing), ing)
		return len(ing.Status.LoadBalancer.Ingress) == 0
	})
}
