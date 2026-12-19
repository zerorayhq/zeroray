package operator

import (
	"context"
	"io/fs"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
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
	if err != nil || len(crds) != 4 {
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

	app := application("team-a", "crm", "edge")
	app.Spec.PolicyRef = &v1alpha1.PolicyReference{Name: "sales"}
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
