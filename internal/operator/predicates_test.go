package operator

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"

	"github.com/zerorayhq/zeroray/api/gen/go/crd/v1alpha1"
)

// TestWatchPredicates_FR_ADM_08: Applications are reconciled again when a
// dependency's spec, ID, Ready or Synced status changes, or a namespace's
// labels change, and not on every status write.
func TestWatchPredicates_FR_ADM_08(t *testing.T) {
	cond := func(typ string, s metav1.ConditionStatus, msg string) metav1.Condition {
		return metav1.Condition{Type: typ, Status: s, Reason: "R", Message: msg}
	}
	base := rayGroup("team-a", "edge")
	base.Generation = 1
	base.Status.ID = "a"
	base.Status.Conditions = []metav1.Condition{cond(v1alpha1.ConditionReady, metav1.ConditionTrue, "x"), cond(v1alpha1.ConditionSynced, metav1.ConditionTrue, "x")}
	dep := dependencyPredicate()
	for _, tc := range []struct {
		name   string
		change func(*v1alpha1.RayGroup)
		want   bool
	}{
		{"nothing", func(*v1alpha1.RayGroup) {}, false},
		{"counts only", func(g *v1alpha1.RayGroup) { g.Status.RayCount = ptr(int64(3)) }, false},
		{"message only", func(g *v1alpha1.RayGroup) { g.Status.Conditions[0].Message = "y" }, false},
		{"generation", func(g *v1alpha1.RayGroup) { g.Generation = 2 }, true},
		{"id", func(g *v1alpha1.RayGroup) { g.Status.ID = "b" }, true},
		{"ready", func(g *v1alpha1.RayGroup) { g.Status.Conditions[0].Status = metav1.ConditionFalse }, true},
		{"synced", func(g *v1alpha1.RayGroup) { g.Status.Conditions[1].Status = metav1.ConditionFalse }, true},
	} {
		n := base.DeepCopy()
		tc.change(n)
		if got := dep.Update(event.UpdateEvent{ObjectOld: base, ObjectNew: n}); got != tc.want {
			t.Errorf("RayGroup %s: %v, want %v", tc.name, got, tc.want)
		}
	}

	nsp := namespaceLabelsPredicate()
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team-a", Labels: map[string]string{"team": "a"}}}
	relabelled := ns.DeepCopy()
	relabelled.Labels["team"] = "b"
	annotated := ns.DeepCopy()
	annotated.Annotations = map[string]string{"x": "y"}
	for _, tc := range []struct {
		name string
		got  bool
		want bool
	}{
		{"labels", nsp.Update(event.UpdateEvent{ObjectOld: ns, ObjectNew: relabelled}), true},
		{"annotations", nsp.Update(event.UpdateEvent{ObjectOld: ns, ObjectNew: annotated}), false},
		{"create", nsp.Create(event.CreateEvent{Object: client.Object(ns)}), false},
	} {
		if tc.got != tc.want {
			t.Errorf("Namespace %s: %v, want %v", tc.name, tc.got, tc.want)
		}
	}
}
