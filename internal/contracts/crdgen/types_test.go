package crdgen_test

import (
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/zerorayhq/zeroray/api/gen/go/crd/v1alpha1"
)

var (
	_ runtime.Object = &v1alpha1.Application{}
	_ runtime.Object = &v1alpha1.ApplicationList{}
	_ runtime.Object = &v1alpha1.AccessPolicy{}
	_ runtime.Object = &v1alpha1.AccessPolicyList{}
	_ runtime.Object = &v1alpha1.ClusterAccessPolicy{}
	_ runtime.Object = &v1alpha1.ClusterAccessPolicyList{}
	_ runtime.Object = &v1alpha1.RayGroup{}
	_ runtime.Object = &v1alpha1.RayGroupList{}
)

// TestSchemeRegistersKinds checks AddToScheme for the four kinds of ADR-0085
// decision 3 (FR-ADM-08).
func TestSchemeRegistersKinds(t *testing.T) {
	s := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"Application", "AccessPolicy", "ClusterAccessPolicy", "RayGroup"} {
		for _, k := range []string{kind, kind + "List"} {
			if !s.Recognizes(v1alpha1.GroupVersion.WithKind(k)) {
				t.Errorf("scheme does not recognise %s", k)
			}
		}
	}
}

// TestDeepCopyIsIndependent changes every kind of member of a copy and checks
// that the original keeps its values (FR-ADM-08).
func TestDeepCopyIsIndependent(t *testing.T) {
	name, days := "wiki", int64(30)
	now := metav1.Now()
	orig := &v1alpha1.Application{
		ObjectMeta: metav1.ObjectMeta{Name: "wiki", Labels: map[string]string{"a": "b"}},
		Spec: v1alpha1.ApplicationSpec{
			Description: &name,
			Remote:      &v1alpha1.ApplicationRemote{Recording: &v1alpha1.ApplicationRemoteRecording{RetentionDays: &days}},
			ValuesFrom: map[string]v1alpha1.ValueSource{
				"remote.credentials.password": {SecretKeyRef: &v1alpha1.KeySelector{Name: "s", Key: "k"}},
			},
		},
		Status: v1alpha1.ApplicationStatus{
			LastSyncTime: &now,
			Conditions:   []metav1.Condition{{Type: v1alpha1.ConditionReady, Status: metav1.ConditionTrue}},
			ValuesFromVersions: map[string]v1alpha1.ValuesFromVersion{
				"remote.credentials.password": {UID: "u", ResourceVersion: "1"},
			},
		},
	}
	c := orig.DeepCopy()
	*c.Spec.Description = "changed"
	*c.Spec.Remote.Recording.RetentionDays = 1
	c.Spec.ValuesFrom["remote.credentials.password"].SecretKeyRef.Name = "changed"
	c.Status.Conditions[0].Status = metav1.ConditionFalse
	c.Status.LastSyncTime.Time = c.Status.LastSyncTime.AddDate(1, 0, 0)
	c.Labels["a"] = "changed"
	switch {
	case *orig.Spec.Description != "wiki",
		*orig.Spec.Remote.Recording.RetentionDays != 30,
		orig.Spec.ValuesFrom["remote.credentials.password"].SecretKeyRef.Name != "s",
		orig.Status.Conditions[0].Status != metav1.ConditionTrue,
		!orig.Status.LastSyncTime.Equal(&now),
		orig.Labels["a"] != "b":
		t.Fatal("DeepCopy shares memory with the original")
	}
	if (*v1alpha1.Application)(nil).DeepCopy() != nil {
		t.Fatal("DeepCopy of nil must be nil")
	}
}
