package operator

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	"github.com/zerorayhq/zeroray/api/gen/go/crd/v1alpha1"
)

// TestRayGroupLifecycle_FR_ADM_08: finalizer before the first create,
// managed_by on the create, status and conditions with observedGeneration,
// an update with If-Match and a delete with If-Match.
func TestRayGroupLifecycle_FR_ADM_08(t *testing.T) {
	h := newHarness(t)
	rg := rayGroup("team-a", "edge")
	h.create(rg)
	res := h.mustReconcile(rg)
	if res.RequeueAfter != DefaultResyncPeriod {
		t.Fatalf("requeue after %v, want the resync period", res.RequeueAfter)
	}
	if !controllerutil.ContainsFinalizer(rg, v1alpha1.Finalizer) {
		t.Fatal("no finalizer")
	}
	wantCond(t, rg, v1alpha1.ConditionSynced, metav1.ConditionTrue, ReasonSynced)
	wantCond(t, rg, v1alpha1.ConditionReady, metav1.ConditionTrue, ReasonReady)
	if rg.Status.ObservedGeneration != rg.Generation || rg.Status.LastSyncTime == nil || rg.Status.ETag == "" {
		t.Fatalf("status %+v", rg.Status)
	}
	got := h.api.obj(collRayGroups, rg.Status.ID)
	if got["name"] != "team-a/edge" || got["description"] != "test group" {
		t.Fatalf("created %v", got)
	}
	if tool, id, _ := markerOf(got); tool != v1alpha1.ManagedByTool || id != markerFor("RayGroup", "team-a", "edge") {
		t.Fatalf("marker %q %q", tool, id)
	}
	if rg.Status.RayCount == nil || *rg.Status.RayCount != 0 {
		t.Fatalf("ray_count %v", rg.Status.RayCount)
	}

	// No change: no write.
	writes := h.api.writes()
	h.mustReconcile(rg)
	if h.api.writes() != writes {
		t.Fatal("a reconcile without changes wrote")
	}

	// Spec change: one merge patch with If-Match, no DriftCorrected.
	rg.Spec.Description = nil
	rg.Generation++
	h.update(rg)
	h.events()
	h.mustReconcile(rg)
	patches := h.api.patches[collRayGroups]
	if len(patches) != 1 || patches[0]["description"] != nil || len(patches[0]) != 1 {
		t.Fatalf("patches %v, want description: null", patches)
	}
	if _, ok := h.api.obj(collRayGroups, rg.Status.ID)["description"]; ok {
		t.Fatal("description not cleared")
	}
	for _, e := range h.events() {
		if strings.Contains(e, v1alpha1.EventDriftCorrected) {
			t.Fatalf("spec change reported as drift: %s", e)
		}
	}

	id := rg.Status.ID
	h.delete(rg)
	h.mustReconcile(rg)
	if h.api.obj(collRayGroups, id) != nil {
		t.Fatal("resource not deleted")
	}
	if !h.gone(rg) {
		t.Fatal("finalizer not removed")
	}
}

// TestDriftCorrection_FR_ADM_08: a change made through the Admin API is
// corrected with one merge patch, the marker is restored, absent members
// are sent as null or as the API default, and the Event names the paths
// but no values.
func TestDriftCorrection_FR_ADM_08(t *testing.T) {
	rg := rayGroup("team-a", "edge")
	app := application("team-a", "crm", "edge")
	app.Spec.Protocol = "https"
	app.Spec.HTTP = &v1alpha1.ApplicationHTTP{RequestTimeoutSeconds: ptr(int64(30))}
	h := newHarness(t, rg, app)
	h.mustReconcile(rg)
	h.mustReconcile(app)
	wantCond(t, app, v1alpha1.ConditionSynced, metav1.ConditionTrue, ReasonSynced)
	h.mustReconcile(app) // second pass: synced for this generation

	h.api.edit(collApplications, app.Status.ID, func(o object) {
		o["enabled"] = false
		o["description"] = "edited in the admin UI"
		setPath(o, "http.tls_server_name", "other.example.com")
		setPath(o, "http.identity_headers", true)
		setPath(o, "http.request_timeout_seconds", json.Number("90"))
		setPath(o, "target.port", json.Number("9999"))
		delete(o, "managed_by")
	})
	h.events()
	h.mustReconcile(app)
	patches := h.api.patches[collApplications]
	p := patches[len(patches)-1]
	want := map[string]any{
		"enabled": true, "description": nil, "http.tls_server_name": nil, "http.identity_headers": false,
		"http.request_timeout_seconds": json.Number("30"), "target.port": json.Number("8080"),
	}
	for path, w := range want {
		v, ok := getPath(p, path)
		if !ok || !jsonEqual(w, v) {
			t.Errorf("patch %s = %v (present %v), want %v", path, v, ok, w)
		}
	}
	if _, ok := p["managed_by"]; !ok {
		t.Error("marker not restored")
	}
	if _, ok := getPath(p, "http.tls_verify"); ok {
		t.Error("an unchanged member was sent")
	}
	cur := h.api.obj(collApplications, app.Status.ID)
	if _, id, _ := markerOf(cur); id != markerFor("Application", "team-a", "crm") {
		t.Fatalf("marker after correction: %q", id)
	}
	var drift string
	for _, e := range h.events() {
		if strings.Contains(e, v1alpha1.EventDriftCorrected) {
			drift = e
		}
	}
	if drift == "" || !strings.Contains(drift, "target.port") || !strings.Contains(drift, "managed_by") {
		t.Fatalf("DriftCorrected event %q", drift)
	}
	if strings.Contains(drift, "other.example.com") || strings.Contains(drift, "9999") {
		t.Fatalf("event carries values: %q", drift)
	}
	if v := testutil.ToFloat64(h.metrics.DriftCorrections.WithLabelValues(KindApplication)); v != 1 {
		t.Fatalf("drift metric %v", v)
	}
}

// TestRecreateAfterExternalDelete_FR_ADM_08: a resource deleted outside the
// operator is created again.
func TestRecreateAfterExternalDelete_FR_ADM_08(t *testing.T) {
	rg := rayGroup("team-a", "edge")
	h := newHarness(t, rg)
	h.mustReconcile(rg)
	old := rg.Status.ID
	h.api.mu.Lock()
	delete(h.api.store[collRayGroups], old)
	h.api.mu.Unlock()
	h.mustReconcile(rg)
	if rg.Status.ID == "" || rg.Status.ID == old || h.api.count(collRayGroups) != 1 {
		t.Fatalf("not recreated: %q", rg.Status.ID)
	}
}

// TestConcurrentChangeRetried_FR_ADM_08: a 412 is retried with a new read,
// which runs the ownership check again.
func TestConcurrentChangeRetried_FR_ADM_08(t *testing.T) {
	rg := rayGroup("team-a", "edge")
	h := newHarness(t, rg)
	h.mustReconcile(rg)
	rg.Spec.Description = ptr("new")
	rg.Generation++
	h.update(rg)
	n := 0
	h.api.beforeUpdate = func(coll, id string) {
		if n++; n == 1 {
			h.api.edit(coll, id, func(object) {}) // new ETag
		}
	}
	h.mustReconcile(rg)
	if got := h.api.obj(collRayGroups, rg.Status.ID)["description"]; got != "new" {
		t.Fatalf("description %v", got)
	}
	if len(h.api.CallsTo("updateRayGroup")) != 2 {
		t.Fatalf("updates %d, want 2", len(h.api.CallsTo("updateRayGroup")))
	}

	// After the 412 the resource now belongs to another tool: no write.
	rg.Spec.Description = ptr("newer")
	rg.Generation++
	h.update(rg)
	n = 0
	h.api.beforeUpdate = func(coll, id string) {
		if n++; n == 1 {
			h.api.edit(coll, id, func(o object) { o["managed_by"] = object{"tool": "opentofu", "id": "prod"} })
		}
	}
	h.mustReconcile(rg)
	wantCond(t, rg, v1alpha1.ConditionSynced, metav1.ConditionFalse, v1alpha1.ReasonOwnershipConflict)
	if got := h.api.obj(collRayGroups, rg.Status.ID)["description"]; got != "new" {
		t.Fatalf("description %v written to a resource of another tool", got)
	}
}

// TestPreCreateLookup_FR_ADM_08: a resource that already carries this
// object's marker (a crash after the create, or an administrator's
// hand-over, adoption case 1) is adopted instead of created again.
func TestPreCreateLookup_FR_ADM_08(t *testing.T) {
	rg := rayGroup("team-a", "edge")
	h := newHarness(t, rg)
	id := h.api.put(collRayGroups, object{"name": "handed over", "managed_by": object{"tool": "kubernetes-operator", "id": markerFor("RayGroup", "team-a", "edge")}})
	// An item with this id but another tool is ignored by the client check.
	h.mustReconcile(rg)
	if rg.Status.ID != id || h.api.count(collRayGroups) != 1 {
		t.Fatalf("status.id %q, want adopted %q", rg.Status.ID, id)
	}
	if got := h.api.obj(collRayGroups, id)["name"]; got != "team-a/edge" {
		t.Fatalf("name %v not corrected", got)
	}
	if len(h.api.CallsTo("createRayGroup")) != 0 {
		t.Fatal("created although a marked resource existed")
	}

	// Two resources with the same marker: a conflict, nothing written.
	rg2 := rayGroup("team-a", "twin")
	h.create(rg2)
	m := object{"tool": "kubernetes-operator", "id": markerFor("RayGroup", "team-a", "twin")}
	h.api.put(collRayGroups, object{"name": "t1", "managed_by": m})
	h.api.put(collRayGroups, object{"name": "t2", "managed_by": clone(m)})
	w := h.api.writes()
	h.mustReconcile(rg2)
	wantCond(t, rg2, v1alpha1.ConditionSynced, metav1.ConditionFalse, v1alpha1.ReasonOwnershipConflict)
	if h.api.writes() != w {
		t.Fatal("wrote despite two matches")
	}
}

// TestServerIgnoresFilters_FR_ADM_08: a list result with a foreign item
// proves that the server ignores the filters; nothing is written.
func TestServerIgnoresFilters_FR_ADM_08(t *testing.T) {
	rg := rayGroup("team-a", "edge")
	h := newHarness(t, rg)
	h.api.put(collRayGroups, object{"name": "someone else's"})
	h.api.ignoreFilters = true
	h.mustReconcile(rg)
	wantCond(t, rg, v1alpha1.ConditionSynced, metav1.ConditionFalse, v1alpha1.ReasonServerUnsupported)
	wantCond(t, rg, v1alpha1.ConditionReady, metav1.ConditionFalse, ReasonNotSynced)
	if h.api.writes() != 0 || rg.Status.ID != "" {
		t.Fatal("wrote to a server that ignores the filters")
	}
}

// TestServerDropsMarker_FR_ADM_08: a create response without the marker
// keeps the ID (never orphaned, never created twice) and stops writing
// until the next spec change or resync.
func TestServerDropsMarker_FR_ADM_08(t *testing.T) {
	rg := rayGroup("team-a", "edge")
	h := newHarness(t, rg)
	h.api.dropMarker = true
	h.mustReconcile(rg)
	wantCond(t, rg, v1alpha1.ConditionSynced, metav1.ConditionFalse, v1alpha1.ReasonServerUnsupported)
	if rg.Status.ID == "" {
		t.Fatal("ID of the created resource not kept")
	}
	calls := len(h.api.Calls())
	h.mustReconcile(rg)
	if len(h.api.Calls()) != calls {
		t.Fatal("retried before the next spec change or resync")
	}
	// Spec change: one attempt, still unsupported; never a second create.
	rg.Spec.Description = ptr("x")
	rg.Generation++
	h.update(rg)
	h.mustReconcile(rg)
	wantCond(t, rg, v1alpha1.ConditionSynced, metav1.ConditionFalse, v1alpha1.ReasonServerUnsupported)
	if h.api.count(collRayGroups) != 1 || len(h.api.CallsTo("createRayGroup")) != 1 {
		t.Fatal("created twice")
	}
	// The server learns the marker: the condition clears.
	h.api.dropMarker = false
	h.now = h.now.Add(DefaultResyncPeriod + 1)
	h.mustReconcile(rg)
	wantCond(t, rg, v1alpha1.ConditionSynced, metav1.ConditionTrue, ReasonSynced)
}

// TestOwnershipConflict_FR_ADM_08: a resource that another tool's marker
// claims is never written; a cleared marker of this object's own resource
// is put back.
func TestOwnershipConflict_FR_ADM_08(t *testing.T) {
	rg := rayGroup("team-a", "edge")
	h := newHarness(t, rg)
	h.mustReconcile(rg)
	h.api.edit(collRayGroups, rg.Status.ID, func(o object) {
		o["managed_by"] = object{"tool": "opentofu", "id": "prod"}
		o["description"] = "taken over"
	})
	w := h.api.writes()
	h.mustReconcile(rg)
	wantCond(t, rg, v1alpha1.ConditionSynced, metav1.ConditionFalse, v1alpha1.ReasonOwnershipConflict)
	if h.api.writes() != w {
		t.Fatal("wrote a resource that another tool claims")
	}
	// Another id of the same tool is a conflict too.
	h.api.edit(collRayGroups, rg.Status.ID, func(o object) {
		o["managed_by"] = object{"tool": "kubernetes-operator", "id": markerFor("RayGroup", "team-b", "edge")}
	})
	h.mustReconcile(rg)
	wantCond(t, rg, v1alpha1.ConditionSynced, metav1.ConditionFalse, v1alpha1.ReasonOwnershipConflict)
	if h.api.writes() != w {
		t.Fatal("wrote a resource of another custom resource")
	}
}

// TestAdoptIDAnnotation_FR_ADM_08: adopt-id is honoured only for an ID
// listed for this object, and only for an unmarked resource or one marked
// for it (ADR-0085 decision 6, adoption case 2).
func TestAdoptIDAnnotation_FR_ADM_08(t *testing.T) {
	h := newHarness(t)
	unmarked := h.api.put(collRayGroups, object{"name": "legacy"})
	foreign := h.api.put(collRayGroups, object{"name": "tofu", "managed_by": object{"tool": "opentofu", "id": "prod"}})
	h.set.Adoption = []AdoptionEntry{
		{ID: unmarked, Kind: KindRayGroup, Namespace: "team-a", Name: "listed"},
		{ID: foreign, Kind: KindRayGroup, Namespace: "team-a", Name: "foreign"},
	}

	notListed := rayGroup("team-a", "sneaky")
	notListed.Annotations = map[string]string{v1alpha1.AnnotationAdoptID: unmarked}
	h.create(notListed)
	h.mustReconcile(notListed)
	wantCond(t, notListed, v1alpha1.ConditionSynced, metav1.ConditionFalse, v1alpha1.ReasonOwnershipConflict)

	claimed := rayGroup("team-a", "foreign")
	claimed.Annotations = map[string]string{v1alpha1.AnnotationAdoptID: foreign}
	h.create(claimed)
	h.mustReconcile(claimed)
	wantCond(t, claimed, v1alpha1.ConditionSynced, metav1.ConditionFalse, v1alpha1.ReasonOwnershipConflict)
	if h.api.writes() != 0 {
		t.Fatal("wrote while refusing adoption")
	}

	listed := rayGroup("team-a", "listed")
	listed.Annotations = map[string]string{v1alpha1.AnnotationAdoptID: unmarked}
	h.create(listed)
	h.mustReconcile(listed)
	wantCond(t, listed, v1alpha1.ConditionSynced, metav1.ConditionTrue, ReasonSynced)
	if listed.Status.ID != unmarked {
		t.Fatalf("adopted %q, want %q", listed.Status.ID, unmarked)
	}
	if _, id, _ := markerOf(h.api.obj(collRayGroups, unmarked)); id != markerFor("RayGroup", "team-a", "listed") {
		t.Fatalf("marker %q after adoption", id)
	}
}

// TestDeleteReleasesTakenOverResource_FR_ADM_08: at deletion a resource
// whose marker names someone else, or was cleared, is neither deleted nor
// cleared; the finalizer is removed and the release is counted and logged.
func TestDeleteReleasesTakenOverResource_FR_ADM_08(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		marker       any
	}{
		{"claimed", releaseClaimedElsewhere, object{"tool": "opentofu", "id": "prod"}},
		{"cleared", releaseMarkerCleared, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rg := rayGroup("team-a", "edge")
			h := newHarness(t, rg)
			h.mustReconcile(rg)
			id := rg.Status.ID
			h.api.edit(collRayGroups, id, func(o object) {
				if tc.marker == nil {
					delete(o, "managed_by")
				} else {
					o["managed_by"] = tc.marker
				}
			})
			h.delete(rg)
			h.events()
			h.mustReconcile(rg)
			if h.api.obj(collRayGroups, id) == nil || len(h.api.CallsTo("deleteRayGroup")) != 0 || len(h.api.CallsTo("updateRayGroup")) != 0 {
				t.Fatal("a released resource was written")
			}
			if !h.gone(rg) {
				t.Fatal("finalizer kept")
			}
			if v := testutil.ToFloat64(h.metrics.Released.WithLabelValues(KindRayGroup, tc.reason)); v != 1 {
				t.Fatalf("released metric %v", v)
			}
			if !strings.Contains(h.logs.String(), `"level":"WARN"`) || !strings.Contains(h.logs.String(), id) {
				t.Fatalf("no warn log with the resource ID: %s", h.logs.String())
			}
			found := false
			for _, e := range h.events() {
				found = found || strings.HasPrefix(e, "Warning "+v1alpha1.ReasonOwnershipConflict)
			}
			if !found {
				t.Fatal("no warning Event")
			}
		})
	}
}

// TestDeleteRetain_FR_ADM_08: the Retain deletion policy clears the marker
// with If-Match instead of deleting.
func TestDeleteRetain_FR_ADM_08(t *testing.T) {
	rg := rayGroup("team-a", "edge")
	rg.Annotations = map[string]string{v1alpha1.AnnotationDeletionPolicy: v1alpha1.DeletionPolicyRetain}
	h := newHarness(t, rg)
	h.mustReconcile(rg)
	id := rg.Status.ID
	h.delete(rg)
	h.mustReconcile(rg)
	o := h.api.obj(collRayGroups, id)
	if o == nil {
		t.Fatal("deleted despite Retain")
	}
	if _, ok := o["managed_by"]; ok {
		t.Fatal("marker not cleared")
	}
	if !h.gone(rg) {
		t.Fatal("finalizer kept")
	}
	if v := testutil.ToFloat64(h.metrics.Released.WithLabelValues(KindRayGroup, releaseRetained)); v != 1 {
		t.Fatalf("released metric %v", v)
	}
}

// TestDeleteRefusedKeepsFinalizer_FR_ADM_08: a 409 keeps the finalizer and
// backs off; a 412 on the DELETE re-reads before the next attempt.
func TestDeleteRefusedKeepsFinalizer_FR_ADM_08(t *testing.T) {
	rg := rayGroup("team-a", "edge")
	h := newHarness(t, rg)
	h.mustReconcile(rg)
	id := rg.Status.ID
	h.api.deleteConflict = true
	h.delete(rg)
	if _, err := h.reconcile(rg); err == nil {
		t.Fatal("no error for backoff")
	}
	if h.gone(rg) || h.api.obj(collRayGroups, id) == nil {
		t.Fatal("finalizer removed although the delete was refused")
	}
	wantCond(t, rg, v1alpha1.ConditionSynced, metav1.ConditionFalse, v1alpha1.ReasonAPIError)
	h.api.deleteConflict = false
	h.mustReconcile(rg)
	if !h.gone(rg) || h.api.obj(collRayGroups, id) != nil {
		t.Fatal("not deleted after the conflict cleared")
	}
}

// TestDeleteWithoutRecordedID_FR_ADM_08: without .status.id the resource
// is found by the checked marker list and deleted.
func TestDeleteWithoutRecordedID_FR_ADM_08(t *testing.T) {
	rg := rayGroup("team-a", "edge")
	rg.Finalizers = []string{v1alpha1.Finalizer}
	h := newHarness(t, rg)
	mine := h.api.put(collRayGroups, object{"name": "mine", "managed_by": object{"tool": "kubernetes-operator", "id": markerFor("RayGroup", "team-a", "edge")}})
	other := h.api.put(collRayGroups, object{"name": "other"})
	h.api.ignoreFilters = true // the client check must still protect other
	h.delete(rg)
	h.mustReconcile(rg)
	if h.api.obj(collRayGroups, mine) != nil || h.api.obj(collRayGroups, other) == nil {
		t.Fatal("wrong resources deleted")
	}
	if !h.gone(rg) {
		t.Fatal("finalizer kept")
	}
}

// TestNameRules_FR_ADM_08: defaulted names, names over 100 characters and
// names that claim another namespace's default (ADR-0085 amendments 4-6).
func TestNameRules_FR_ADM_08(t *testing.T) {
	long := strings.Repeat("a", 63)
	h := newHarness(t, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: long}})
	tooLong := rayGroup(long, long)
	h.create(tooLong)
	h.mustReconcile(tooLong)
	wantCond(t, tooLong, v1alpha1.ConditionSynced, metav1.ConditionFalse, v1alpha1.ReasonInvalidSpec)

	squat := accessPolicy("team-a", "web")
	squat.Spec.Name = ptr("team-b/web")
	h.create(squat)
	h.mustReconcile(squat)
	wantCond(t, squat, v1alpha1.ConditionSynced, metav1.ConditionFalse, v1alpha1.ReasonInvalidSpec)

	own := accessPolicy("team-a", "own")
	own.Spec.Name = ptr("team-a/custom")
	h.create(own)
	h.mustReconcile(own)
	wantCond(t, own, v1alpha1.ConditionSynced, metav1.ConditionTrue, ReasonSynced)

	plain := accessPolicy("team-a", "plain")
	plain.Spec.Name = ptr("Sales access")
	h.create(plain)
	h.mustReconcile(plain)
	wantCond(t, plain, v1alpha1.ConditionSynced, metav1.ConditionTrue, ReasonSynced)

	cp := clusterPolicy("global", nil)
	h.create(cp)
	h.mustReconcile(cp)
	if got := h.api.obj(collPolicies, cp.Status.ID)["name"]; got != "global" {
		t.Fatalf("cluster policy name %v", got)
	}
	if _, id, _ := markerOf(h.api.obj(collPolicies, cp.Status.ID)); id != testInstance+"//ClusterAccessPolicy/global" {
		t.Fatalf("cluster marker %q", id)
	}
	if h.api.writes() != 3 {
		t.Fatalf("writes %d, want 3 creates", h.api.writes())
	}
}
