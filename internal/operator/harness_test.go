package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/zerorayhq/zeroray/api/gen/go/crd/v1alpha1"
)

const testInstance = "test-instance"

// harness runs the reconcilers against the stateful Admin API fake and a
// fake Kubernetes client.
type harness struct {
	t       *testing.T
	api     *fakeAdmin
	k8s     client.Client
	rec     *events.FakeRecorder
	tokens  *TokenStore
	metrics *Metrics
	logs    *bytes.Buffer
	set     Settings
	now     time.Time
	// recs keeps one reconciler per kind, as the manager does, so their
	// in-memory state survives between reconciles.
	recs map[string]*Reconciler
}

func newHarness(t *testing.T, objs ...client.Object) *harness {
	t.Helper()
	scheme, err := NewScheme()
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, api: startFakeAdmin(t), rec: events.NewFakeRecorder(200), logs: &bytes.Buffer{},
		metrics: NewMetrics(prometheus.NewRegistry()), now: time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)}
	base := []client.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team-a", Labels: map[string]string{"team": "a"}}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team-b", Labels: map[string]string{"team": "b"}}},
	}
	h.k8s = fake.NewClientBuilder().WithScheme(scheme).
		WithObjects(append(base, objs...)...).
		WithStatusSubresource(&v1alpha1.Application{}, &v1alpha1.AccessPolicy{}, &v1alpha1.ClusterAccessPolicy{}, &v1alpha1.RayGroup{},
			&networkingv1.Ingress{}).
		Build()
	h.set = Defaults().Operator
	h.set.Instance, h.set.Namespace = testInstance, "zeroray-operator"
	h.set.AdminAPI.URL = h.api.URL
	log := slog.New(slog.NewJSONHandler(h.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	h.tokens = NewTokenStore(h.k8s, h.set.Namespace, h.set.Tokens, log, h.metrics)
	h.tokens.tokens[RoleSystemAdministrator] = sysToken
	h.tokens.tokens[RolePolicyAdministrator] = policyToken
	t.Cleanup(func() { h.api.checkCalls(t) })
	return h
}

func (h *harness) reconciler(k kindHandler) *Reconciler {
	if r, ok := h.recs[k.Kind()]; ok && r.Tokens == h.tokens {
		r.Settings = h.set
		return r
	}
	hc := *h.api.Client
	hc.Transport = mutatingTransport{base: h.api.Client.Transport, f: h.api}
	api, err := NewAdminAPI(h.api.URL, &hc, h.tokens)
	if err != nil {
		h.t.Fatal(err)
	}
	log := slog.New(slog.NewJSONHandler(h.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	r := &Reconciler{Client: h.k8s, Reader: h.k8s, Recorder: h.rec, API: api, Tokens: h.tokens,
		Settings: h.set, Instance: testInstance, Metrics: h.metrics, Log: log, Now: func() time.Time { return h.now }, kind: k}
	if h.recs == nil {
		h.recs = map[string]*Reconciler{}
	}
	h.recs[k.Kind()] = r
	return r
}

func handlerFor(o client.Object) kindHandler {
	switch o.(type) {
	case *v1alpha1.Application:
		return applicationKind{}
	case *v1alpha1.AccessPolicy:
		return policyKind{}
	case *v1alpha1.ClusterAccessPolicy:
		return policyKind{cluster: true}
	case *v1alpha1.RayGroup:
		return rayGroupKind{}
	}
	panic("unknown kind")
}

// reconcile runs one reconcile of o and reloads it; err is returned for
// tests that expect a retry.
func (h *harness) reconcile(o client.Object) (ctrl.Result, error) {
	h.t.Helper()
	key := client.ObjectKeyFromObject(o)
	res, err := h.reconciler(handlerFor(o)).Reconcile(context.Background(), ctrl.Request{NamespacedName: key})
	if gerr := h.k8s.Get(context.Background(), key, o); gerr != nil && !strings.Contains(gerr.Error(), "not found") {
		h.t.Fatal(gerr)
	}
	return res, err
}

// mustReconcile reconciles and fails on a returned error.
func (h *harness) mustReconcile(o client.Object) ctrl.Result {
	h.t.Helper()
	res, err := h.reconcile(o)
	if err != nil {
		h.t.Fatalf("reconcile %s: %v", o.GetName(), err)
	}
	return res
}

func (h *harness) create(o client.Object) {
	h.t.Helper()
	if err := h.k8s.Create(context.Background(), o); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) update(o client.Object) {
	h.t.Helper()
	if err := h.k8s.Update(context.Background(), o); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) delete(o client.Object) {
	h.t.Helper()
	if err := h.k8s.Delete(context.Background(), o); err != nil {
		h.t.Fatal(err)
	}
	_ = h.k8s.Get(context.Background(), client.ObjectKeyFromObject(o), o)
}

func (h *harness) gone(o client.Object) bool {
	err := h.k8s.Get(context.Background(), client.ObjectKeyFromObject(o), o.DeepCopyObject().(client.Object))
	return err != nil && strings.Contains(err.Error(), "not found")
}

// events drains the recorded events.
func (h *harness) events() []string {
	var out []string
	for {
		select {
		case e := <-h.rec.Events:
			out = append(out, e)
		default:
			return out
		}
	}
}

func conds(o client.Object) []metav1.Condition {
	return *handlerFor(o).Status(o).Conditions
}

// wantCond checks a condition's status and reason and its observedGeneration.
func wantCond(t *testing.T, o client.Object, typ string, status metav1.ConditionStatus, reason string) {
	t.Helper()
	c := meta.FindStatusCondition(conds(o), typ)
	if c == nil {
		t.Fatalf("%s: no %s condition", o.GetName(), typ)
	}
	if c.Status != status || c.Reason != reason {
		t.Fatalf("%s: %s = %s/%s (%s), want %s/%s", o.GetName(), typ, c.Status, c.Reason, c.Message, status, reason)
	}
	if c.ObservedGeneration != o.GetGeneration() {
		t.Fatalf("%s: %s observedGeneration %d, want %d", o.GetName(), typ, c.ObservedGeneration, o.GetGeneration())
	}
}

func ptr[T any](v T) *T { return &v }

func rayGroup(ns, name string) *v1alpha1.RayGroup {
	return &v1alpha1.RayGroup{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec: v1alpha1.RayGroupSpec{Description: ptr("test group")}}
}

const testDocument = `{"schema":"zeroray.policy/v1","root":{"all":[{"rule":"group","idp":"0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a71","in":["grp-sales"]}]}}`

func accessPolicy(ns, name string) *v1alpha1.AccessPolicy {
	return &v1alpha1.AccessPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec: v1alpha1.AccessPolicySpec{Kind: "policy", Document: runtime.RawExtension{Raw: []byte(testDocument)}}}
}

func clusterPolicy(name string, sel *metav1.LabelSelector) *v1alpha1.ClusterAccessPolicy {
	return &v1alpha1.ClusterAccessPolicy{ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: v1alpha1.ClusterAccessPolicySpec{Kind: "policy", Document: runtime.RawExtension{Raw: []byte(testDocument)}, AllowedNamespaces: sel}}
}

func application(ns, name, rg string) *v1alpha1.Application {
	return &v1alpha1.Application{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec: v1alpha1.ApplicationSpec{Name: "Echo " + name, Slug: name, Protocol: "http",
			Target:      v1alpha1.ApplicationTarget{Host: "echo." + ns + ".svc.cluster.local", Port: 8080},
			RayGroupRef: v1alpha1.RayGroupReference{Name: rg}}}
}

func markerFor(kind, ns, name string) string {
	return testInstance + "/" + ns + "/" + kind + "/" + name
}

// mutatingTransport applies fakeAdmin.mutate to JSON object responses.
type mutatingTransport struct {
	base http.RoundTripper
	f    *fakeAdmin
}

func (m mutatingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	base := m.base
	if base == nil {
		base = http.DefaultTransport
	}
	resp, err := base.RoundTrip(r)
	if err != nil || m.f.mutate == nil {
		return resp, err
	}
	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}
	var body object
	if json.Unmarshal(raw, &body) == nil && body != nil {
		m.f.mutate(r, body)
		if out, err := json.Marshal(body); err == nil {
			raw = out
		}
	}
	resp.Body = io.NopCloser(bytes.NewReader(raw))
	resp.ContentLength = int64(len(raw))
	resp.Header.Del("Content-Length")
	return resp, nil
}
