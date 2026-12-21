package crdgen_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
	"time"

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
	_ runtime.Object = &v1alpha1.ZeroRayIngressParameters{}
	_ runtime.Object = &v1alpha1.ZeroRayIngressParametersList{}
)

// TestSchemeRegistersKinds checks AddToScheme for the four kinds of ADR-0085
// decision 3 and the Ingress parameters of decision 11 (FR-ADM-08, FR-ADM-09).
func TestSchemeRegistersKinds(t *testing.T) {
	s := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"Application", "AccessPolicy", "ClusterAccessPolicy", "RayGroup", "ZeroRayIngressParameters"} {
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

// kinds returns a new, empty object of every kind.
func kinds() map[string]any {
	return map[string]any{
		"Application":         &v1alpha1.Application{},
		"AccessPolicy":        &v1alpha1.AccessPolicy{},
		"ClusterAccessPolicy": &v1alpha1.ClusterAccessPolicy{},
		"RayGroup":            &v1alpha1.RayGroup{},
		// No status: the Ingress adapter's parameters (ADR-0085 decision 11).
		"ZeroRayIngressParameters": &v1alpha1.ZeroRayIngressParameters{},
	}
}

var fillTime = time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)

// fill sets every exported member of v, recursively: pointers are allocated,
// slices and maps get one element, scalars a value that is not the zero
// value. RawExtension gets a JSON document, metav1.Time a time in seconds.
func fill(v reflect.Value) {
	switch v.Type() {
	case reflect.TypeOf(time.Time{}):
		v.Set(reflect.ValueOf(fillTime))
		return
	case reflect.TypeOf(runtime.RawExtension{}):
		v.Set(reflect.ValueOf(runtime.RawExtension{Raw: []byte(`{"a":[1,"b"]}`)}))
		return
	}
	switch v.Kind() {
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(v.Elem())
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				fill(v.Field(i))
			}
		}
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fill(v.Index(0))
	case reflect.Map:
		v.Set(reflect.MakeMap(v.Type()))
		e := reflect.New(v.Type().Elem()).Elem()
		fill(e)
		v.SetMapIndex(reflect.ValueOf("k").Convert(v.Type().Key()), e)
	case reflect.String:
		v.SetString("s")
	case reflect.Int, reflect.Int32, reflect.Int64:
		v.SetInt(7)
	case reflect.Float64:
		v.SetFloat(1.5)
	case reflect.Bool:
		v.SetBool(true)
	default:
		// A new kind in the generated types must be filled too, or the
		// deep-copy and round-trip tests would pass without covering it.
		panic(fmt.Sprintf("fill: unhandled kind %s of %s", v.Kind(), v.Type()))
	}
}

// mutate changes every member of v in place, through pointers, slices and
// maps, so that a copy that shares memory with its original shows it.
func mutate(v reflect.Value) {
	switch v.Type() {
	case reflect.TypeOf(time.Time{}):
		v.Set(reflect.ValueOf(v.Interface().(time.Time).Add(time.Hour)))
		return
	case reflect.TypeOf(runtime.RawExtension{}):
		// Change the bytes in place and keep them valid JSON.
		raw := v.Addr().Interface().(*runtime.RawExtension).Raw
		for i, b := range raw {
			if b == '1' {
				raw[i] = '2'
			}
		}
		return
	}
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			mutate(v.Elem())
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				mutate(v.Field(i))
			}
		}
	case reflect.Slice:
		for i := range v.Len() {
			mutate(v.Index(i))
		}
	case reflect.Map:
		for _, k := range v.MapKeys() {
			e := reflect.New(v.Type().Elem()).Elem()
			e.Set(v.MapIndex(k))
			mutate(e)
			v.SetMapIndex(k, e)
		}
	case reflect.String:
		v.SetString(v.String() + "x")
	case reflect.Int, reflect.Int32, reflect.Int64:
		v.SetInt(v.Int() + 1)
	case reflect.Float64:
		v.SetFloat(v.Float() + 1)
	case reflect.Bool:
		v.SetBool(!v.Bool())
	default:
		panic(fmt.Sprintf("mutate: unhandled kind %s of %s", v.Kind(), v.Type()))
	}
}

// filled returns an object of the kind with spec and status filled.
func filled(obj any) any {
	v := reflect.ValueOf(obj).Elem()
	fill(v.FieldByName("Spec"))
	if st := v.FieldByName("Status"); st.IsValid() {
		fill(st)
	}
	meta := v.FieldByName("ObjectMeta").Addr().Interface().(*metav1.ObjectMeta)
	meta.Name, meta.Namespace, meta.Labels = "n", "ns", map[string]string{"a": "b"}
	return obj
}

func marshalJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// TestDeepCopyIsIndependentForAllKinds fills every member of spec and status
// of every kind, changes every member of the deep copy and checks that the
// original keeps its values (FR-ADM-08).
func TestDeepCopyIsIndependentForAllKinds(t *testing.T) {
	for kind, obj := range kinds() {
		t.Run(kind, func(t *testing.T) {
			orig := filled(obj)
			before := marshalJSON(t, orig)
			c := reflect.ValueOf(orig).MethodByName("DeepCopy").Call(nil)[0]
			if !bytes.Equal(marshalJSON(t, c.Interface()), before) {
				t.Fatal("the deep copy differs from the original")
			}
			mutate(c.Elem().FieldByName("Spec"))
			if st := c.Elem().FieldByName("Status"); st.IsValid() {
				mutate(st)
			}
			c.Elem().FieldByName("ObjectMeta").FieldByName("Labels").SetMapIndex(reflect.ValueOf("a"), reflect.ValueOf("changed"))
			if bytes.Equal(marshalJSON(t, c.Interface()), before) {
				t.Fatal("mutate changed nothing")
			}
			if after := marshalJSON(t, orig); !bytes.Equal(after, before) {
				t.Fatalf("DeepCopy shares memory with the original:\nbefore %s\nafter  %s", before, after)
			}
		})
	}
}

// TestJSONRoundTripForAllKinds encodes every kind with every member of spec
// and status set, decodes it strictly and checks that it encodes the same
// again (FR-ADM-08).
func TestJSONRoundTripForAllKinds(t *testing.T) {
	for kind, obj := range kinds() {
		t.Run(kind, func(t *testing.T) {
			data := marshalJSON(t, filled(obj))
			back := reflect.New(reflect.TypeOf(obj).Elem()).Interface()
			dec := json.NewDecoder(bytes.NewReader(data))
			dec.DisallowUnknownFields()
			if err := dec.Decode(back); err != nil {
				t.Fatal(err)
			}
			if again := marshalJSON(t, back); !bytes.Equal(again, data) {
				t.Fatalf("round trip differs:\n got %s\nwant %s", again, data)
			}
		})
	}
}

// TestExplicitNullIsAbsent documents that the Go types cannot tell an
// explicit null from an absent member: both decode to nil and encode as
// absent. That is why the generator refuses a nullable create member with a
// default, where the two would mean different things (FR-ADM-08, ADR-0085
// decision 4).
func TestExplicitNullIsAbsent(t *testing.T) {
	in := []byte(`{"spec":{"description":null,"remote":{"recording":{"retention_days":null}},"http":{"ca_bundle_pem":null}}}`)
	var app v1alpha1.Application
	if err := json.Unmarshal(in, &app); err != nil {
		t.Fatal(err)
	}
	if app.Spec.Description != nil || app.Spec.Remote.Recording.RetentionDays != nil || app.Spec.HTTP.CABundlePEM != nil {
		t.Fatal("an explicit null did not decode to nil")
	}
	var out map[string]any
	if err := json.Unmarshal(marshalJSON(t, app.Spec), &out); err != nil {
		t.Fatal(err)
	}
	if _, ok := out["description"]; ok {
		t.Fatal("an explicit null was encoded again")
	}
	for kind, obj := range kinds() {
		if err := json.Unmarshal([]byte(`{"spec":{"description":null},"status":{"lastSyncTime":null,"conditions":null}}`), obj); err != nil {
			t.Errorf("%s: explicit nulls rejected: %v", kind, err)
		}
	}
}
