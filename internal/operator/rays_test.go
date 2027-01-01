package operator

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/zerorayhq/zeroray/api/gen/go/crd/v1alpha1"
)

const testDataPlane = "https://tunnel.access.example.com"

func rayHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t)
	h.set.Rays.Image = "ghcr.io/zerorayhq/zeroray/ray:1.0.0"
	h.set.Rays.DataPlaneURL = testDataPlane
	h.api.now = func() time.Time { return h.now }
	return h
}

func inClusterGroup(name string, replicas int64) *v1alpha1.RayGroup {
	rg := rayGroup("team-a", name)
	rg.UID = types.UID("uid-" + name)
	rg.Spec.Rays = &v1alpha1.InClusterRays{Replicas: replicas}
	return rg
}

func (h *harness) secretKeys(rg *v1alpha1.RayGroup) map[string][]byte {
	h.t.Helper()
	var s corev1.Secret
	if err := h.k8s.Get(context.Background(), types.NamespacedName{Namespace: rg.Namespace, Name: rg.Name + "-ray-enrollment"}, &s); err != nil {
		h.t.Fatalf("enrollment Secret: %v", err)
	}
	return s.Data
}

func (h *harness) statefulSet(rg *v1alpha1.RayGroup) *appsv1.StatefulSet {
	var sts appsv1.StatefulSet
	if err := h.k8s.Get(context.Background(), types.NamespacedName{Namespace: rg.Namespace, Name: rg.Name + "-ray"}, &sts); err != nil {
		return nil
	}
	return &sts
}

// pvc creates (or replaces) the identity volume of a pod with a uid.
func (h *harness) pvc(rg *v1alpha1.RayGroup, ordinal int64, uid string) {
	h.t.Helper()
	p := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Namespace: rg.Namespace, Name: rayPVCName(rg, ordinal)}}
	_ = h.k8s.Delete(context.Background(), p)
	p = &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Namespace: rg.Namespace, Name: rayPVCName(rg, ordinal), UID: types.UID(uid)}}
	h.create(p)
}

func record(t *testing.T, rg *v1alpha1.RayGroup, ordinal int64) v1alpha1.InClusterRayStatus {
	t.Helper()
	for _, r := range rg.Status.Rays {
		if r.Ordinal == ordinal {
			return r
		}
	}
	t.Fatalf("no status.rays entry for ordinal %d: %+v", ordinal, rg.Status.Rays)
	return v1alpha1.InClusterRayStatus{}
}

// noTokenLeak fails when an issued enrollment token appears in the logs,
// the events or the status (ADR-0085 decision 3.4).
func (h *harness) noTokenLeak(rg *v1alpha1.RayGroup, evs []string) {
	h.t.Helper()
	status, _ := json.Marshal(rg.Status)
	h.api.mu.Lock()
	defer h.api.mu.Unlock()
	for _, v := range h.api.tokenValues {
		if strings.Contains(h.logs.String(), v) || strings.Contains(string(status), v) || strings.Contains(strings.Join(evs, "\n"), v) {
			h.t.Fatal("an enrollment token appears in the logs, events or status")
		}
	}
}

func hasEvent(evs []string, reason string) bool {
	for _, e := range evs {
		if strings.Contains(e, " "+reason+" ") {
			return true
		}
	}
	return false
}

// TestInClusterRays_Lifecycle_FR_ADM_08_FR_CON_01 runs a RayGroup with two
// in-cluster rays through enrollment, scale-down and deletion (ADR-0085
// decision 3.4, issue 314).
func TestInClusterRays_Lifecycle_FR_ADM_08_FR_CON_01(t *testing.T) {
	h := rayHarness(t)
	rg := inClusterGroup("web", 2)
	h.create(rg)
	res := h.mustReconcile(rg)
	wantCond(t, rg, v1alpha1.ConditionSynced, metav1.ConditionTrue, v1alpha1.ReasonSynced)
	wantCond(t, rg, v1alpha1.ConditionReady, metav1.ConditionFalse, v1alpha1.ReasonNoRayOnline)
	if res.RequeueAfter != h.set.Rays.PollInterval {
		t.Fatalf("requeue %v, want the poll interval while rays enroll", res.RequeueAfter)
	}
	keys := h.secretKeys(rg)
	if len(keys) != 2 || len(keys["web-ray-0"]) == 0 || len(keys["web-ray-1"]) == 0 {
		t.Fatalf("Secret keys %v, want a token for web-ray-0 and web-ray-1", len(keys))
	}
	for i := range int64(2) {
		rec := record(t, rg, i)
		if rec.TokenID == "" || rec.State != rayStateEnrolling || rec.RayID != "" || rec.TokenExpiresAt == nil {
			t.Fatalf("ordinal %d: %+v", i, rec)
		}
		if got := rec.TokenExpiresAt.Sub(h.now); got != time.Hour {
			t.Fatalf("token lifetime %v, want 1h (section 4.5)", got)
		}
		tok := h.api.obj(collTokens, rec.TokenID)
		if tok["ray_group_id"] != rg.Status.ID || tok["description"] != "kubernetes-operator: in-cluster ray team-a/web-ray-"+string(rune('0'+i))+" (RayGroup uid-web)" {
			t.Fatalf("token %v", tok)
		}
	}
	sts := h.statefulSet(rg)
	if sts == nil || *sts.Spec.Replicas != 2 || sts.Spec.PodManagementPolicy != appsv1.ParallelPodManagement ||
		sts.Spec.PersistentVolumeClaimRetentionPolicy.WhenScaled != appsv1.DeletePersistentVolumeClaimRetentionPolicyType {
		t.Fatalf("StatefulSet %+v", sts)
	}
	c := sts.Spec.Template.Spec.Containers[0]
	env := map[string]string{}
	for _, e := range c.Env {
		env[e.Name] = e.Value
	}
	if env["ZERORAY_ENROLLMENT_TOKEN_FILE"] != "/etc/zeroray/enrollment/$(POD_NAME)" || env["ZERORAY_ENROLLMENT_DATAPLANE_URL"] != testDataPlane ||
		c.Image != h.set.Rays.Image || !*c.SecurityContext.ReadOnlyRootFilesystem || !*sts.Spec.Template.Spec.SecurityContext.RunAsNonRoot ||
		*sts.Spec.Template.Spec.AutomountServiceAccountToken {
		t.Fatalf("ray container %+v env %v", c, env)
	}
	if ref := metav1.GetControllerOf(sts); ref == nil || ref.Kind != KindRayGroup || ref.Name != "web" {
		t.Fatalf("StatefulSet owner %v", ref)
	}
	var np networkingv1.NetworkPolicy
	if err := h.k8s.Get(context.Background(), types.NamespacedName{Namespace: "team-a", Name: "web-ray"}, &np); err != nil {
		t.Fatal(err)
	}
	var svc corev1.Service
	if err := h.k8s.Get(context.Background(), types.NamespacedName{Namespace: "team-a", Name: "web-ray"}, &svc); err != nil {
		t.Fatal(err)
	}
	if sts.Spec.ServiceName != "web-ray" || svc.Spec.ClusterIP != corev1.ClusterIPNone || len(svc.Spec.Ports) != 0 ||
		metav1.GetControllerOf(&svc) == nil {
		t.Fatalf("headless Service %+v, serviceName %q", svc.Spec, sts.Spec.ServiceName)
	}
	if len(np.Spec.Egress) != 3 || len(np.Spec.Ingress) != 0 || len(np.Spec.PolicyTypes) != 2 {
		t.Fatalf("NetworkPolicy %+v", np.Spec)
	}

	// Both pods enroll with their own tokens.
	h.pvc(rg, 0, "pvc-0")
	h.pvc(rg, 1, "pvc-1")
	ray0 := h.api.enroll(string(keys["web-ray-0"]), "web-ray-0")
	ray1 := h.api.enroll(string(keys["web-ray-1"]), "web-ray-1")
	h.mustReconcile(rg)
	wantCond(t, rg, v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)
	if r0, r1 := record(t, rg, 0), record(t, rg, 1); r0.RayID != ray0 || r1.RayID != ray1 || r0.State != rayStateOnline ||
		r0.TokenID != "" || r0.VolumeUID != "pvc-0" {
		t.Fatalf("status.rays %+v", rg.Status.Rays)
	}
	keys = h.secretKeys(rg)
	if len(keys) != 2 || len(keys["web-ray-0"]) != 0 || len(keys["web-ray-1"]) != 0 {
		t.Fatal("used tokens are still in the enrollment Secret")
	}
	evs := h.events()
	if !hasEvent(evs, v1alpha1.EventRayEnrolled) {
		t.Fatalf("no RayEnrolled event: %v", evs)
	}
	h.noTokenLeak(rg, evs)
	if res := h.mustReconcile(rg); res.RequeueAfter != onlinePollInterval {
		t.Fatalf("requeue %v with every ray online, want the slower poll %v", res.RequeueAfter, onlinePollInterval)
	}
	// A ray that goes offline shows at the next poll.
	h.api.setRayState(ray1, "offline")
	if res := h.mustReconcile(rg); record(t, rg, 1).State != "offline" || res.RequeueAfter != h.set.Rays.PollInterval {
		t.Fatalf("offline ray: %+v, requeue %v", record(t, rg, 1), res.RequeueAfter)
	}
	h.api.setRayState(ray1, rayStateOnline)
	h.mustReconcile(rg)

	// Scale-down revokes and deletes the ray of the removed ordinal.
	rg.Spec.Rays.Replicas = 1
	h.update(rg)
	h.mustReconcile(rg)
	if *h.statefulSet(rg).Spec.Replicas != 1 || len(rg.Status.Rays) != 1 || h.api.obj(collRays, ray1) != nil ||
		len(h.api.revoked) != 1 || h.api.revoked[0] != ray1 {
		t.Fatalf("scale-down: replicas %d, status %+v, revoked %v", *h.statefulSet(rg).Spec.Replicas, rg.Status.Rays, h.api.revoked)
	}
	if _, ok := h.secretKeys(rg)["web-ray-1"]; ok {
		t.Fatal("the removed ordinal keeps its Secret key")
	}
	wantCond(t, rg, v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)

	// Deleting the RayGroup revokes the remaining ray and deletes the group.
	groupID := rg.Status.ID
	h.delete(rg)
	h.mustReconcile(rg)
	if !h.gone(rg) || h.api.obj(collRayGroups, groupID) != nil || h.api.obj(collRays, ray0) != nil || h.statefulSet(rg) != nil {
		t.Fatalf("after delete: CR gone %v, group %v, ray0 %v", h.gone(rg), h.api.obj(collRayGroups, groupID), h.api.obj(collRays, ray0))
	}
	h.noTokenLeak(rg, h.events())
}

// TestInClusterRays_MismatchRevoked_FR_CON_01: a pod that used another
// ordinal's token is revoked and deleted, a warning Event is emitted and
// the ordinal gets a new token (ADR-0085 decision 3.4).
func TestInClusterRays_MismatchRevoked_FR_CON_01(t *testing.T) {
	h := rayHarness(t)
	rg := inClusterGroup("web", 2)
	h.create(rg)
	h.mustReconcile(rg)
	old := record(t, rg, 0).TokenID
	keys := h.secretKeys(rg)
	rogue := h.api.enroll(string(keys["web-ray-0"]), "web-ray-1")
	h.events()
	h.mustReconcile(rg)
	if h.api.obj(collRays, rogue) != nil || len(h.api.revoked) != 1 {
		t.Fatal("the ray that used another ordinal's token was not revoked and deleted")
	}
	evs := h.events()
	if !hasEvent(evs, v1alpha1.EventRayRejected) || !strings.Contains(strings.Join(evs, "\n"), "Warning") {
		t.Fatalf("no RayRejected warning: %v", evs)
	}
	rec := record(t, rg, 0)
	if rec.TokenID == "" || rec.TokenID == old || rec.RayID != "" {
		t.Fatalf("ordinal 0 after the mismatch: %+v", rec)
	}
	if string(h.secretKeys(rg)["web-ray-0"]) == string(keys["web-ray-0"]) || len(h.secretKeys(rg)["web-ray-0"]) == 0 {
		t.Fatal("ordinal 0 did not get a new token")
	}
	h.noTokenLeak(rg, evs)
}

// TestInClusterRays_ExpiredTokenReplaced_FR_CON_01: an unused token is
// replaced once it expired.
func TestInClusterRays_ExpiredTokenReplaced_FR_CON_01(t *testing.T) {
	h := rayHarness(t)
	rg := inClusterGroup("web", 1)
	h.create(rg)
	h.mustReconcile(rg)
	old := record(t, rg, 0).TokenID
	h.now = h.now.Add(61 * time.Minute)
	h.mustReconcile(rg)
	rec := record(t, rg, 0)
	if rec.TokenID == old || rec.TokenID == "" {
		t.Fatalf("expired token %s not replaced: %+v", old, rec)
	}
	if st := h.api.obj(collTokens, old)["state"]; st != "revoked" {
		t.Fatalf("expired token state %v, want revoked", st)
	}
}

// TestInClusterRays_LostVolume_FR_CON_01: a replaced identity volume
// revokes the old ray before a new token is issued.
func TestInClusterRays_LostVolume_FR_CON_01(t *testing.T) {
	h := rayHarness(t)
	rg := inClusterGroup("web", 1)
	h.create(rg)
	h.mustReconcile(rg)
	h.pvc(rg, 0, "pvc-a")
	ray := h.api.enroll(string(h.secretKeys(rg)["web-ray-0"]), "web-ray-0")
	h.mustReconcile(rg)
	if record(t, rg, 0).RayID != ray {
		t.Fatal("ray not accepted")
	}
	h.pvc(rg, 0, "pvc-b")
	h.mustReconcile(rg)
	rec := record(t, rg, 0)
	if h.api.obj(collRays, ray) != nil || rec.RayID != "" || rec.TokenID == "" || len(h.secretKeys(rg)["web-ray-0"]) == 0 {
		t.Fatalf("after the volume was replaced: %+v", rec)
	}
	// A ray revoked in ZeroRay is replaced as well.
	ray2 := h.api.enroll(string(h.secretKeys(rg)["web-ray-0"]), "web-ray-0")
	h.mustReconcile(rg)
	h.api.setRayState(ray2, "revoked")
	h.mustReconcile(rg)
	if rec := record(t, rg, 0); rec.RayID != "" || rec.TokenID == "" || h.api.obj(collRays, ray2) != nil {
		t.Fatalf("after the ray was revoked elsewhere: %+v", rec)
	}
}

// TestInClusterRays_LostStatus: a token whose record was lost (the
// operator stopped before the status write) is revoked once it is old, and
// a used one whose ray matches is accepted.
func TestInClusterRays_LostStatus_FR_CON_01(t *testing.T) {
	h := rayHarness(t)
	rg := inClusterGroup("web", 2)
	h.create(rg)
	h.mustReconcile(rg)
	lost0, lost1 := record(t, rg, 0).TokenID, record(t, rg, 1).TokenID
	ray1 := h.api.enroll(string(h.secretKeys(rg)["web-ray-1"]), "web-ray-1")
	rg.Status.Rays = nil
	if err := h.k8s.Status().Update(context.Background(), rg); err != nil {
		t.Fatal(err)
	}
	h.mustReconcile(rg)
	if rec := record(t, rg, 1); rec.RayID != ray1 {
		t.Fatalf("ordinal 1 did not take its enrolled ray back: %+v", rec)
	}
	if rec := record(t, rg, 0); rec.TokenID == lost0 || rec.TokenID == "" {
		t.Fatalf("ordinal 0: %+v", rec)
	}
	if h.api.obj(collTokens, lost0)["state"] != "active" {
		t.Fatal("a fresh unrecorded token was revoked at once")
	}
	h.now = h.now.Add(3 * time.Minute)
	h.mustReconcile(rg)
	if h.api.obj(collTokens, lost0)["state"] != "revoked" || h.api.obj(collTokens, lost1)["state"] != "used" {
		t.Fatalf("unrecorded token %v, used %v", h.api.obj(collTokens, lost0)["state"], h.api.obj(collTokens, lost1)["state"])
	}
}

// TestInClusterRays_InvalidSpec_FR_ADM_08: no image or data plane default,
// a name too long for the pods, and a changed storage are refused before
// anything is written for the rays.
func TestInClusterRays_InvalidSpec_FR_ADM_08(t *testing.T) {
	h := rayHarness(t)
	h.set.Rays.Image = ""
	rg := inClusterGroup("web", 1)
	h.create(rg)
	h.mustReconcile(rg)
	wantCond(t, rg, v1alpha1.ConditionSynced, metav1.ConditionFalse, v1alpha1.ReasonInvalidSpec)
	if h.api.count(collTokens) != 0 || h.statefulSet(rg) != nil {
		t.Fatal("tokens or StatefulSet written without an image")
	}
	h.set.Rays.Image = "ray:1"
	long := inClusterGroup(strings.Repeat("a", 49), 1)
	h.create(long)
	h.mustReconcile(long)
	wantCond(t, long, v1alpha1.ConditionSynced, metav1.ConditionFalse, v1alpha1.ReasonInvalidSpec)

	h.mustReconcile(rg)
	wantCond(t, rg, v1alpha1.ConditionSynced, metav1.ConditionTrue, v1alpha1.ReasonSynced)
	size := resource.MustParse("1Gi")
	rg.Spec.Rays.Storage = &v1alpha1.InClusterRayStorage{Size: &size}
	h.update(rg)
	h.mustReconcile(rg)
	wantCond(t, rg, v1alpha1.ConditionSynced, metav1.ConditionFalse, v1alpha1.ReasonInvalidSpec)
	// replicas 0 removes the rays; then the new storage applies.
	rg.Spec.Rays.Replicas = 0
	h.update(rg)
	h.mustReconcile(rg)
	if h.statefulSet(rg) != nil || len(rg.Status.Rays) != 0 {
		t.Fatal("replicas 0 kept the StatefulSet or the records")
	}
	rg.Spec.Rays.Replicas = 1
	h.update(rg)
	h.mustReconcile(rg)
	wantCond(t, rg, v1alpha1.ConditionSynced, metav1.ConditionTrue, v1alpha1.ReasonSynced)
	var _ client.Object = rg
}

// TestInClusterRays_StaleTokenAdopted_FR_ADM_08_FR_CON_01: a pod that
// enrolls with an older token whose record was lost (the status write was
// lost and a second token issued) is adopted, the recorded token revoked,
// and scale-down and deletion revoke its ray, so the RayGroup's deletion
// completes (review of PR 328).
func TestInClusterRays_StaleTokenAdopted_FR_ADM_08_FR_CON_01(t *testing.T) {
	h := rayHarness(t)
	rg := inClusterGroup("web", 1)
	h.create(rg)
	h.mustReconcile(rg)
	stale := string(h.secretKeys(rg)["web-ray-0"])
	staleID := record(t, rg, 0).TokenID
	rg.Status.Rays = nil
	if err := h.k8s.Status().Update(context.Background(), rg); err != nil {
		t.Fatal(err)
	}
	h.mustReconcile(rg)
	second := record(t, rg, 0).TokenID
	if second == "" || second == staleID {
		t.Fatalf("no second token issued: %+v", record(t, rg, 0))
	}
	h.pvc(rg, 0, "pvc-0")
	ray := h.api.enroll(stale, "web-ray-0")
	h.api.setRayState(ray, rayStateOnline)
	for range 3 {
		h.mustReconcile(rg)
	}
	rec := record(t, rg, 0)
	if rec.RayID != ray || rec.State != rayStateOnline || rec.TokenID != "" || rec.VolumeUID != "pvc-0" {
		t.Fatalf("the ray of the stale token was not adopted: %+v", rec)
	}
	wantCond(t, rg, v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)
	if st := h.api.obj(collTokens, second)["state"]; st != "revoked" {
		t.Fatalf("the recorded token is %v, want revoked", st)
	}
	if len(h.secretKeys(rg)["web-ray-0"]) != 0 {
		t.Fatal("the replaced token is still in the enrollment Secret")
	}

	// replicas 0 revokes and deletes the adopted ray.
	rg.Spec.Rays.Replicas = 0
	h.update(rg)
	h.mustReconcile(rg)
	if h.api.obj(collRays, ray) != nil || len(h.api.revoked) != 1 || h.api.revoked[0] != ray {
		t.Fatalf("replicas 0 left the ray: revoked %v", h.api.revoked)
	}

	// The same ray enrolled again under a lost record: deletion still
	// revokes it, and the finalizer completes.
	rg.Spec.Rays.Replicas = 1
	h.update(rg)
	h.mustReconcile(rg)
	stale = string(h.secretKeys(rg)["web-ray-0"])
	rg.Status.Rays = nil
	if err := h.k8s.Status().Update(context.Background(), rg); err != nil {
		t.Fatal(err)
	}
	h.mustReconcile(rg)
	ray2 := h.api.enroll(stale, "web-ray-0")
	groupID := rg.Status.ID
	h.delete(rg)
	h.mustReconcile(rg)
	if !h.gone(rg) || h.api.obj(collRayGroups, groupID) != nil || h.api.obj(collRays, ray2) != nil {
		t.Fatalf("after delete: CR gone %v, group %v, ray %v", h.gone(rg), h.api.obj(collRayGroups, groupID), h.api.obj(collRays, ray2))
	}
	h.noTokenLeak(rg, h.events())
}

// TestInClusterRays_UnrecordedRayRevokedOnDelete_FR_ADM_08_FR_CON_01: a ray
// that enrolled with an unrecorded token while no status.rays entry exists
// (the RayGroup is deleted before the operator recorded anything) is
// revoked before the ray group is deleted.
func TestInClusterRays_UnrecordedRayRevokedOnDelete_FR_ADM_08_FR_CON_01(t *testing.T) {
	h := rayHarness(t)
	rg := inClusterGroup("web", 1)
	h.create(rg)
	h.mustReconcile(rg)
	ray := h.api.enroll(string(h.secretKeys(rg)["web-ray-0"]), "web-ray-0")
	rg.Spec.Rays = nil
	rg.Status.Rays = nil
	h.update(rg)
	if err := h.k8s.Status().Update(context.Background(), rg); err != nil {
		t.Fatal(err)
	}
	groupID := rg.Status.ID
	h.delete(rg)
	h.mustReconcile(rg)
	if !h.gone(rg) || h.api.obj(collRayGroups, groupID) != nil || h.api.obj(collRays, ray) != nil {
		t.Fatalf("after delete: CR gone %v, group %v, ray %v", h.gone(rg), h.api.obj(collRayGroups, groupID), h.api.obj(collRays, ray))
	}
}

// TestInClusterRays_OwnershipCheckedFirst_FR_ADM_08: a NetworkPolicy or a
// Service <name>-ray that the RayGroup does not own stops the rays before
// any token is issued.
func TestInClusterRays_OwnershipCheckedFirst_FR_ADM_08(t *testing.T) {
	for _, o := range []client.Object{
		&networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "web-ray"}},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "web-ray"}},
	} {
		h := rayHarness(t)
		h.create(o)
		rg := inClusterGroup("web", 1)
		h.create(rg)
		h.mustReconcile(rg)
		wantCond(t, rg, v1alpha1.ConditionSynced, metav1.ConditionFalse, v1alpha1.ReasonOwnershipConflict)
		if h.api.count(collTokens) != 0 || h.statefulSet(rg) != nil {
			t.Fatalf("%T: tokens or StatefulSet written despite the conflict", o)
		}
	}
}

// TestInClusterRays_Disabled_FR_ADM_08: with operator.rays.enabled false a
// RayGroup with spec.rays reports InvalidSpec and nothing is written.
func TestInClusterRays_Disabled_FR_ADM_08(t *testing.T) {
	h := rayHarness(t)
	h.set.Rays.Enabled = false
	rg := inClusterGroup("web", 1)
	h.create(rg)
	h.mustReconcile(rg)
	wantCond(t, rg, v1alpha1.ConditionSynced, metav1.ConditionFalse, v1alpha1.ReasonInvalidSpec)
	if h.api.count(collTokens) != 0 || h.statefulSet(rg) != nil {
		t.Fatal("tokens or StatefulSet written with in-cluster rays switched off")
	}
}

// staleCache answers Get for RayGroups from a snapshot, like an informer
// cache that has not seen the last status patch yet.
type staleCache struct {
	client.Client
	snapshot *v1alpha1.RayGroup
}

func (s staleCache) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if rg, ok := obj.(*v1alpha1.RayGroup); ok && key == client.ObjectKeyFromObject(s.snapshot) {
		s.snapshot.DeepCopyInto(rg)
		return nil
	}
	return s.Client.Get(ctx, key, obj, opts...)
}

// TestInClusterRays_StaleCacheIssuesOnce_FR_ADM_08_FR_CON_01: a reconcile
// that reads a cached RayGroup from before the last status patch must not
// issue a second enrollment token per pod (k3d run on 7074784).
func TestInClusterRays_StaleCacheIssuesOnce_FR_ADM_08_FR_CON_01(t *testing.T) {
	h := rayHarness(t)
	rg := inClusterGroup("web", 2)
	h.create(rg)
	before := rg.DeepCopy()
	if err := h.k8s.Get(context.Background(), client.ObjectKeyFromObject(rg), before); err != nil {
		t.Fatal(err)
	}
	r := h.reconciler(rayGroupKind{})
	r.Client = staleCache{Client: h.k8s, snapshot: before}
	t.Cleanup(func() { r.Client = h.k8s })
	h.mustReconcile(rg)
	h.mustReconcile(rg)
	h.api.mu.Lock()
	issued := len(h.api.tokenValues)
	h.api.mu.Unlock()
	if issued != 2 {
		t.Fatalf("%d enrollment tokens issued, want 2 (one per pod)", issued)
	}
	if record(t, rg, 0).TokenID == "" || record(t, rg, 1).TokenID == "" {
		t.Fatalf("status.rays %+v", rg.Status.Rays)
	}
}

// TestInClusterRays_NewestIdentityWins_FR_ADM_08_FR_CON_01: when a pod's
// recorded token and an unrecorded one were both used (a lost status
// write, then a replaced identity volume), the identity enrolled with the
// newer token is kept, whichever of the two is recorded, and the other ray
// is revoked and deleted with a RayRevoked Event (review of PR 328).
func TestInClusterRays_NewestIdentityWins_FR_ADM_08_FR_CON_01(t *testing.T) {
	for _, recordedNewer := range []bool{true, false} {
		name := "recorded token newer"
		if !recordedNewer {
			name = "unrecorded token newer"
		}
		t.Run(name, func(t *testing.T) {
			h := rayHarness(t)
			rg := inClusterGroup("web", 1)
			h.create(rg)
			h.mustReconcile(rg)
			older := string(h.secretKeys(rg)["web-ray-0"])
			firstStatus := append([]v1alpha1.InClusterRayStatus(nil), rg.Status.Rays...)
			rg.Status.Rays = nil
			if err := h.k8s.Status().Update(context.Background(), rg); err != nil {
				t.Fatal(err)
			}
			h.now = h.now.Add(time.Minute)
			h.mustReconcile(rg)
			newer := string(h.secretKeys(rg)["web-ray-0"])
			if newer == older {
				t.Fatal("no second token issued")
			}
			if !recordedNewer {
				// The write that recorded the newer token was lost.
				rg.Status.Rays = firstStatus
				if err := h.k8s.Status().Update(context.Background(), rg); err != nil {
					t.Fatal(err)
				}
			}
			stale := h.api.enroll(older, "web-ray-0")
			current := h.api.enroll(newer, "web-ray-0")
			h.events()
			h.mustReconcile(rg)
			if rec := record(t, rg, 0); rec.RayID != current {
				t.Fatalf("ordinal 0 kept %q, want the newest identity %q (stale %q)", rec.RayID, current, stale)
			}
			if h.api.obj(collRays, current) == nil || h.api.obj(collRays, stale) != nil {
				t.Fatalf("current ray %v, stale ray %v", h.api.obj(collRays, current), h.api.obj(collRays, stale))
			}
			evs := h.events()
			if !hasEvent(evs, v1alpha1.EventRayRevoked) {
				t.Fatalf("no RayRevoked Event for the retired identity: %v", evs)
			}
			h.noTokenLeak(rg, evs)
		})
	}
}

// TestInClusterRays_NewerForeignIdentityLoses_FR_ADM_08_FR_CON_01: a newer
// recorded token used under another hostname (a leaked token) does not make
// the operator retire the pod's own older identity; the foreign ray is
// refused instead (review of PR 344).
func TestInClusterRays_NewerForeignIdentityLoses_FR_ADM_08_FR_CON_01(t *testing.T) {
	h := rayHarness(t)
	rg := inClusterGroup("web", 1)
	h.create(rg)
	h.mustReconcile(rg)
	older := string(h.secretKeys(rg)["web-ray-0"])
	rg.Status.Rays = nil
	if err := h.k8s.Status().Update(context.Background(), rg); err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(time.Minute)
	h.mustReconcile(rg)
	newer := string(h.secretKeys(rg)["web-ray-0"])
	if newer == older {
		t.Fatal("no second token issued")
	}
	own := h.api.enroll(older, "web-ray-0")
	foreign := h.api.enroll(newer, "somewhere-else")
	h.events()
	h.mustReconcile(rg)
	if rec := record(t, rg, 0); rec.RayID != own {
		t.Fatalf("ordinal 0 kept %q, want the pod's own identity %q (foreign %q)", rec.RayID, own, foreign)
	}
	if h.api.obj(collRays, own) == nil {
		t.Fatal("the pod's own ray was retired for a foreign newer identity")
	}
}

// TestInClusterRays_SettledOrdinalSweep_FR_ADM_08_FR_CON_01: a live ray that
// enrolled with an unrecorded token for an ordinal that has already
// accepted another ray is revoked and deleted with a RayRevoked Event, so a
// running ordinal never keeps a second, unmanaged identity (review of PR
// 328).
func TestInClusterRays_SettledOrdinalSweep_FR_ADM_08_FR_CON_01(t *testing.T) {
	h := rayHarness(t)
	rg := inClusterGroup("web", 1)
	h.create(rg)
	h.mustReconcile(rg)
	lost := string(h.secretKeys(rg)["web-ray-0"])
	rg.Status.Rays = nil
	if err := h.k8s.Status().Update(context.Background(), rg); err != nil {
		t.Fatal(err)
	}
	h.mustReconcile(rg)
	accepted := h.api.enroll(string(h.secretKeys(rg)["web-ray-0"]), "web-ray-0")
	h.mustReconcile(rg)
	if rec := record(t, rg, 0); rec.RayID != accepted {
		t.Fatalf("ordinal 0 did not accept its ray: %+v", rec)
	}
	extra := h.api.enroll(lost, "web-ray-0")
	h.events()
	h.mustReconcile(rg)
	if rec := record(t, rg, 0); rec.RayID != accepted {
		t.Fatalf("ordinal 0 changed its ray: %+v", rec)
	}
	if h.api.obj(collRays, extra) != nil || h.api.obj(collRays, accepted) == nil {
		t.Fatalf("unrecorded ray %v, accepted ray %v", h.api.obj(collRays, extra), h.api.obj(collRays, accepted))
	}
	if evs := h.events(); !hasEvent(evs, v1alpha1.EventRayRevoked) {
		t.Fatalf("no RayRevoked Event: %v", evs)
	}
}

// TestInClusterRays_DeletionRevokesFreshTokens_FR_ADM_08_FR_CON_01: while
// the RayGroup is deleted, every unrecorded active token of its pods is
// revoked regardless of its age, so no pod can enroll after the deletion
// started (review of PR 328).
func TestInClusterRays_DeletionRevokesFreshTokens_FR_ADM_08_FR_CON_01(t *testing.T) {
	h := rayHarness(t)
	rg := inClusterGroup("web", 1)
	h.create(rg)
	h.mustReconcile(rg)
	fresh := record(t, rg, 0).TokenID
	rg.Spec.Rays = nil
	h.update(rg)
	rg.Status.Rays = nil
	if err := h.k8s.Status().Update(context.Background(), rg); err != nil {
		t.Fatal(err)
	}
	if len(rg.Status.Rays) != 0 {
		t.Fatal("status.rays not cleared")
	}
	h.delete(rg)
	h.mustReconcile(rg)
	if !h.gone(rg) {
		t.Fatal("the RayGroup was not deleted")
	}
	if st := h.api.obj(collTokens, fresh)["state"]; st != "revoked" {
		t.Fatalf("an unrecorded token younger than two minutes is %v after the deletion, want revoked", st)
	}
}

// Test CA fingerprints (hex SHA-256 of two made-up roots); public values.
const (
	testFingerprintA = "3f0c9a1b5e7d2c4a6f8e0b1d3c5a7e9f2b4d6c8a0e1f3a5c7e9b1d3f5a7c9e0b"
	testFingerprintB = "0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9"
)

func rayEnv(sts *appsv1.StatefulSet) map[string]string {
	env := map[string]string{}
	for _, e := range sts.Spec.Template.Spec.Containers[0].Env {
		env[e.Name] = e.Value
	}
	return env
}

// wantPinnedTemplate fails unless the pods read their token from the
// pinned key and the CA fingerprints file.
func wantPinnedTemplate(t *testing.T, sts *appsv1.StatefulSet) {
	t.Helper()
	env := rayEnv(sts)
	if env["ZERORAY_ENROLLMENT_CA_FINGERPRINTS_FILE"] != "/etc/zeroray/enrollment/$(POD_NAME).ca-fingerprints" ||
		env["ZERORAY_ENROLLMENT_TOKEN_FILE"] != "/etc/zeroray/enrollment/$(POD_NAME).token" || !templatePinned(&sts.Spec.Template) {
		t.Fatalf("ray env %v, want the pinned token key and the CA fingerprints file", env)
	}
}

// TestInClusterRays_CAFingerprintsPinned_FR_ADM_08_NFR_SEC_03: the operator
// writes each token's ca_fingerprints next to it in the enrollment Secret
// and the pods read them as ZERORAY_ENROLLMENT_CA_FINGERPRINTS (in its
// _FILE form), so an in-cluster ray pins the component CA at enrollment
// (ADR-0094 decision 1.2, issue 430). A pinned group keeps its tokens under
// <pod>.token and leaves <pod> empty. Once pinned, every ordinal has its
// keys, empty for a token without fingerprints, and a removed ordinal loses
// them.
func TestInClusterRays_CAFingerprintsPinned_FR_ADM_08_NFR_SEC_03(t *testing.T) {
	h := rayHarness(t)
	h.api.caFingerprints = []any{testFingerprintA, testFingerprintB}
	rg := inClusterGroup("web", 2)
	h.create(rg)
	h.mustReconcile(rg)
	keys := h.secretKeys(rg)
	for _, pod := range []string{"web-ray-0", "web-ray-1"} {
		if got := string(keys[pod+".ca-fingerprints"]); got != testFingerprintA+","+testFingerprintB {
			t.Fatalf("%s fingerprints %q", pod, got)
		}
		if v, ok := keys[pod]; len(keys[pod+".token"]) == 0 || !ok || len(v) != 0 {
			t.Fatalf("%s: token under the pinned key %v, unpinned key present %v and empty %v", pod, len(keys[pod+".token"]) > 0, ok, len(v) == 0)
		}
	}
	sts := h.statefulSet(rg)
	wantPinnedTemplate(t, sts)
	hash := sts.Annotations[annotationSpecHash]
	if hash != hashOf(sts.Spec.Template) {
		t.Fatal("the spec hash does not cover the pinned template")
	}

	// Enrolled rays keep their (public) fingerprints; nothing changes.
	h.pvc(rg, 0, "pvc-0")
	h.pvc(rg, 1, "pvc-1")
	h.api.enroll(string(keys["web-ray-0.token"]), "web-ray-0")
	h.api.enroll(string(keys["web-ray-1.token"]), "web-ray-1")
	h.mustReconcile(rg)
	wantCond(t, rg, v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)
	keys = h.secretKeys(rg)
	if len(keys["web-ray-0.token"]) != 0 || string(keys["web-ray-0.ca-fingerprints"]) != testFingerprintA+","+testFingerprintB {
		t.Fatal("enrolled ordinal: token not removed or fingerprints lost")
	}

	// A new token without fingerprints (a control plane downgraded) gets an
	// empty key, so its pod finds its file and enrolls unpinned; the
	// template does not change.
	h.api.caFingerprints = nil
	rg.Spec.Rays.Replicas = 3
	h.update(rg)
	h.mustReconcile(rg)
	keys = h.secretKeys(rg)
	if v, ok := keys["web-ray-2.ca-fingerprints"]; !ok || len(v) != 0 || len(keys["web-ray-2.token"]) == 0 {
		t.Fatalf("ordinal 2: fingerprints key present %v, length %d", ok, len(v))
	}
	if got := h.statefulSet(rg).Annotations[annotationSpecHash]; got != hash {
		t.Fatal("the StatefulSet template changed on scale-up")
	}

	// Scale-down removes the removed ordinals' keys.
	rg.Spec.Rays.Replicas = 1
	h.update(rg)
	h.mustReconcile(rg)
	keys = h.secretKeys(rg)
	if len(keys) != 3 || keys["web-ray-0"] == nil || keys["web-ray-0.token"] == nil || keys["web-ray-0.ca-fingerprints"] == nil {
		t.Fatalf("Secret has %d keys, want the three of web-ray-0", len(keys))
	}
	h.noTokenLeak(rg, h.events())
}

// TestInClusterRays_NoCAFingerprintsNoChurn_FR_ADM_08_NFR_SEC_03: without
// ca_fingerprints (a control plane before ADR-0094) the Secret holds only
// the tokens and the pods get no pin. A control plane upgraded later does
// not touch the StatefulSet of enrolled rays: the template changes only
// when a new token carries fingerprints.
func TestInClusterRays_NoCAFingerprintsNoChurn_FR_ADM_08_NFR_SEC_03(t *testing.T) {
	h := rayHarness(t)
	rg := inClusterGroup("web", 1)
	h.create(rg)
	h.mustReconcile(rg)
	keys := h.secretKeys(rg)
	if len(keys) != 1 {
		t.Fatalf("Secret has %d keys, want only the token", len(keys))
	}
	if templatePinned(&h.statefulSet(rg).Spec.Template) {
		t.Fatal("pods read CA fingerprints that no token has")
	}
	h.pvc(rg, 0, "pvc-0")
	h.api.enroll(string(keys["web-ray-0"]), "web-ray-0")
	h.mustReconcile(rg)
	version := h.statefulSet(rg).ResourceVersion

	h.api.caFingerprints = []any{testFingerprintA}
	h.mustReconcile(rg)
	h.mustReconcile(rg)
	if got := h.statefulSet(rg); got.ResourceVersion != version {
		t.Fatal("the StatefulSet of an enrolled ray changed after the control plane gained ca_fingerprints")
	}
	if len(h.secretKeys(rg)) != 1 {
		t.Fatal("fingerprints were written without a new token")
	}
}

// TestInClusterRays_PinnedTokenOnlyForPinnedPods_FR_ADM_08_NFR_SEC_03: the
// first token with fingerprints for a running StatefulSet never reaches a
// pod of the old, unpinned template, even one that restarts before the
// pinned template rolls out: old pods read only <pod>, which the operator
// empties, and the token goes to <pod>.token, which only the pinned
// template reads. An unpinned token still outstanding for another ordinal
// is revoked and replaced by a pinned one.
func TestInClusterRays_PinnedTokenOnlyForPinnedPods_FR_ADM_08_NFR_SEC_03(t *testing.T) {
	h := rayHarness(t)
	rg := inClusterGroup("web", 2)
	h.create(rg)
	h.mustReconcile(rg)
	keys := h.secretKeys(rg)
	h.pvc(rg, 0, "pvc-0")
	h.api.enroll(string(keys["web-ray-0"]), "web-ray-0")
	h.mustReconcile(rg)
	oldTemplate := rayEnv(h.statefulSet(rg))["ZERORAY_ENROLLMENT_TOKEN_FILE"]
	unpinned := record(t, rg, 1).TokenID
	if oldTemplate != "/etc/zeroray/enrollment/$(POD_NAME)" || unpinned == "" || len(h.secretKeys(rg)["web-ray-1"]) == 0 {
		t.Fatal("test setup: ordinal 1 should wait with an unpinned token")
	}

	// The control plane gains ca_fingerprints; a scale-up issues the first
	// token with them.
	h.api.caFingerprints = []any{testFingerprintA}
	rg.Spec.Rays.Replicas = 3
	h.update(rg)
	h.mustReconcile(rg)
	keys = h.secretKeys(rg)
	// What a pod of the old template reads: every <pod> key is empty.
	for _, pod := range []string{"web-ray-0", "web-ray-1", "web-ray-2"} {
		if v, ok := keys[pod]; !ok || len(v) != 0 {
			t.Fatalf("%s: the key the unpinned template reads holds a token or is missing", pod)
		}
	}
	if string(keys["web-ray-2.ca-fingerprints"]) != testFingerprintA || len(keys["web-ray-2.token"]) == 0 {
		t.Fatal("ordinal 2: no pinned token with its fingerprints")
	}
	if v, ok := keys["web-ray-0.ca-fingerprints"]; !ok || len(v) != 0 || keys["web-ray-0.token"] == nil {
		t.Fatal("ordinal 0 lacks its empty pinned keys, its pod could not start from the pinned template")
	}
	wantPinnedTemplate(t, h.statefulSet(rg))
	// The emptied unpinned token is replaced at the next poll.
	h.mustReconcile(rg)
	keys = h.secretKeys(rg)
	if st := h.api.obj(collTokens, unpinned)["state"]; st != "revoked" {
		t.Fatalf("the unpinned token of ordinal 1 is %v, want revoked", st)
	}
	rec := record(t, rg, 1)
	if rec.TokenID == unpinned || rec.TokenID == "" || string(keys["web-ray-1.ca-fingerprints"]) != testFingerprintA ||
		len(keys["web-ray-1.token"]) == 0 {
		t.Fatalf("ordinal 1 %+v: no pinned replacement token", rec)
	}
	if h.api.obj(collTokens, rec.TokenID)["ca_fingerprints"] == nil {
		t.Fatal("the replacement token has no fingerprints")
	}
	h.noTokenLeak(rg, h.events())
}

// TestInClusterRays_MalformedCAFingerprintsRevoked_FR_ADM_08_NFR_SEC_03: a
// token response whose ca_fingerprints break the Admin API schema is
// revoked, leaves no key in the Secret and is reported as APIError. The
// fake validates its own responses, so the response is changed on the
// way to the operator.
func TestInClusterRays_MalformedCAFingerprintsRevoked_FR_ADM_08_NFR_SEC_03(t *testing.T) {
	h := rayHarness(t)
	h.api.mutate = func(r *http.Request, body object) {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/enrollment-tokens") {
			body["ca_fingerprints"] = []any{"NOT-A-FINGERPRINT"}
		}
	}
	rg := inClusterGroup("web", 1)
	h.create(rg)
	if _, err := h.reconcile(rg); err != nil {
		t.Fatal(err)
	}
	wantCond(t, rg, v1alpha1.ConditionSynced, metav1.ConditionFalse, v1alpha1.ReasonAPIError)
	if rec := record(t, rg, 0); rec.TokenID != "" || rec.State != rayStatePending {
		t.Fatalf("status.rays %+v", rec)
	}
	h.api.mu.Lock()
	n := len(h.api.tokenValues)
	for id := range h.api.tokenValues {
		if st := h.api.store[collTokens][id]["state"]; st != "revoked" {
			t.Errorf("token state %v, want revoked", st)
		}
	}
	h.api.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d tokens created, want 1", n)
	}
	var sec corev1.Secret
	err := h.k8s.Get(context.Background(), types.NamespacedName{Namespace: "team-a", Name: "web-ray-enrollment"}, &sec)
	if err == nil && (len(sec.Data["web-ray-0"]) != 0 || sec.Data["web-ray-0.ca-fingerprints"] != nil) {
		t.Fatal("the Secret holds the token or fingerprints of the malformed response")
	}
	h.noTokenLeak(rg, h.events())
}

// TestTokenCAFingerprints_FR_ADM_08_NFR_SEC_03: ca_fingerprints outside
// the Admin API schema are refused, so no pod gets a pin it would refuse to
// start with; the operator then revokes the token (issue). The fake Admin
// API validates its responses, so this is checked on the parser.
func TestTokenCAFingerprints_FR_ADM_08_NFR_SEC_03(t *testing.T) {
	for name, tc := range map[string]struct {
		in   any
		want []string
		ok   bool
	}{
		"absent":     {in: nil, ok: true},
		"empty":      {in: []any{}, ok: true},
		"two":        {in: []any{testFingerprintA, testFingerprintB}, want: []string{testFingerprintA, testFingerprintB}, ok: true},
		"upper case": {in: []any{strings.ToUpper(testFingerprintA)}},
		"short":      {in: []any{"abcd"}},
		"three":      {in: []any{testFingerprintA, testFingerprintB, testFingerprintA}},
		"not text":   {in: []any{json.Number("1")}},
		"not a list": {in: testFingerprintA},
	} {
		tok := object{}
		if tc.in != nil {
			tok["ca_fingerprints"] = tc.in
		}
		got, ok := tokenCAFingerprints(tok)
		if ok != tc.ok || strings.Join(got, ",") != strings.Join(tc.want, ",") {
			t.Errorf("%s: got %v, %v; want %v, %v", name, got, ok, tc.want, tc.ok)
		}
	}
}
