package operator

import (
	"encoding/json"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/zerorayhq/zeroray/api/gen/go/crd/v1alpha1"
)

// TestApplicationWithPolicy_FR_ADM_08: an Application resolves its RayGroup
// and AccessPolicy through their .status.id, is created with the System
// Administrator token and assigned with the Policy Administrator token
// (separation of duties, section 5.9), and is Ready only when both are.
func TestApplicationWithPolicy_FR_ADM_08(t *testing.T) {
	rg := rayGroup("team-a", "edge")
	pol := accessPolicy("team-a", "sales")
	app := application("team-a", "crm", "edge")
	app.Spec.PolicyRef = &v1alpha1.PolicyReference{Name: "sales"}
	h := newHarness(t, rg, pol, app)

	h.mustReconcile(app)
	wantCond(t, app, v1alpha1.ConditionSynced, metav1.ConditionFalse, v1alpha1.ReasonDependencyNotReady)
	if h.api.writes() != 0 {
		t.Fatal("wrote before the dependencies exist")
	}
	h.mustReconcile(rg)
	h.mustReconcile(pol)
	h.mustReconcile(app)
	wantCond(t, app, v1alpha1.ConditionSynced, metav1.ConditionTrue, v1alpha1.ReasonSynced)
	wantCond(t, app, v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)
	cur := h.api.obj(collApplications, app.Status.ID)
	if cur["ray_group_id"] != rg.Status.ID || cur["policy_id"] != pol.Status.ID {
		t.Fatalf("application %v", cur)
	}
	if app.Status.Hostname == nil || *app.Status.Hostname != "crm.access.example.com" || app.Status.PolicyID == nil {
		t.Fatalf("status %+v", app.Status)
	}
	if pol.Status.Version == nil || *pol.Status.Version != 1 {
		t.Fatalf("policy version %v", pol.Status.Version)
	}

	for _, c := range h.api.Calls() {
		tok := strings.TrimPrefix(c.Request.Header.Get("Authorization"), "Bearer ")
		want := sysToken
		if c.Operation == "createPolicy" || c.Operation == "updatePolicy" || c.Operation == "assignApplicationPolicy" ||
			c.Operation == "getPolicy" || c.Operation == "listPolicies" || c.Operation == "deletePolicy" {
			want = policyToken
		}
		if tok != want {
			t.Errorf("%s used the wrong token", c.Operation)
		}
	}

	// Assignment changed through the admin UI: corrected.
	h.mustReconcile(app)
	other := h.api.put(collPolicies, object{"name": "other", "kind": "policy", "enabled": true, "document": decodeObj([]byte(testDocument))})
	h.api.edit(collApplications, app.Status.ID, func(o object) { o["policy_id"] = other })
	h.events()
	h.mustReconcile(app)
	if got := h.api.obj(collApplications, app.Status.ID)["policy_id"]; got != pol.Status.ID {
		t.Fatalf("policy_id %v not corrected", got)
	}
	drift := false
	for _, e := range h.events() {
		drift = drift || strings.Contains(e, v1alpha1.EventDriftCorrected+" Corrected changes made outside the operator: policy_id")
	}
	if !drift {
		t.Fatal("no DriftCorrected event for policy_id")
	}

	// A disabled policy: the policy is not Ready, nor is the application.
	pol.Spec.Enabled = ptr(false)
	pol.Generation++
	h.update(pol)
	h.mustReconcile(pol)
	wantCond(t, pol, v1alpha1.ConditionReady, metav1.ConditionFalse, v1alpha1.ReasonDisabled)
	h.mustReconcile(app)
	wantCond(t, app, v1alpha1.ConditionReady, metav1.ConditionFalse, v1alpha1.ReasonDependencyNotReady)

	// Without policyRef the application is denied and not Ready.
	plain := application("team-a", "plain", "edge")
	h.create(plain)
	h.mustReconcile(plain)
	wantCond(t, plain, v1alpha1.ConditionReady, metav1.ConditionFalse, v1alpha1.ReasonNoPolicy)
	if got := h.api.obj(collApplications, plain.Status.ID)["policy_id"]; got != nil {
		t.Fatalf("policy_id %v without policyRef", got)
	}
}

// TestSeparationOfDuties_FR_ADM_08: without the Policy Administrator token
// policies and policy assignment report Forbidden and nothing is written.
func TestSeparationOfDuties_FR_ADM_08(t *testing.T) {
	rg := rayGroup("team-a", "edge")
	pol := accessPolicy("team-a", "sales")
	pol.Status.ID = newID()
	app := application("team-a", "crm", "edge")
	app.Spec.PolicyRef = &v1alpha1.PolicyReference{Name: "sales"}
	h := newHarness(t, rg, pol, app)
	delete(h.tokens.tokens, RolePolicyAdministrator)
	h.mustReconcile(rg)
	writes := h.api.writes()
	h.mustReconcile(pol)
	wantCond(t, pol, v1alpha1.ConditionSynced, metav1.ConditionFalse, v1alpha1.ReasonForbidden)
	h.mustReconcile(app)
	wantCond(t, app, v1alpha1.ConditionSynced, metav1.ConditionFalse, v1alpha1.ReasonForbidden)
	if h.api.writes() != writes {
		t.Fatal("wrote without the Policy Administrator token")
	}

	// A token without the role is refused by the API: Forbidden.
	h.tokens.tokens[RolePolicyAdministrator] = sysToken
	if _, err := h.reconcile(pol); err == nil {
		t.Fatal("no backoff after 403")
	}
	wantCond(t, pol, v1alpha1.ConditionSynced, metav1.ConditionFalse, v1alpha1.ReasonForbidden)
}

// TestExternalRayGroupAllowlist_FR_ADM_08: an external ray group is used
// only from the namespaces its configuration entry admits.
func TestExternalRayGroupAllowlist_FR_ADM_08(t *testing.T) {
	h := newHarness(t)
	ext := h.api.put(collRayGroups, object{"name": "datacenter"})
	app := application("team-a", "crm", "")
	app.Spec.RayGroupRef = v1alpha1.RayGroupReference{ID: ext}
	h.create(app)
	h.mustReconcile(app)
	wantCond(t, app, v1alpha1.ConditionSynced, metav1.ConditionFalse, v1alpha1.ReasonRayGroupNotAllowed)

	h.set.ExternalRayGroups = []ExternalRayGroup{{ID: ext, AllowedNamespaces: &NamespaceSelector{MatchLabels: map[string]string{"team": "b"}}}}
	h.mustReconcile(app)
	wantCond(t, app, v1alpha1.ConditionSynced, metav1.ConditionFalse, v1alpha1.ReasonRayGroupNotAllowed)
	h.set.ExternalRayGroups = []ExternalRayGroup{{ID: ext}} // no selector: no namespace
	h.mustReconcile(app)
	wantCond(t, app, v1alpha1.ConditionSynced, metav1.ConditionFalse, v1alpha1.ReasonRayGroupNotAllowed)
	if h.api.writes() != 0 {
		t.Fatal("wrote through a ray group not allowed")
	}

	h.set.ExternalRayGroups = []ExternalRayGroup{{ID: ext, AllowedNamespaces: &NamespaceSelector{MatchLabels: map[string]string{"team": "a"}}}}
	h.mustReconcile(app)
	wantCond(t, app, v1alpha1.ConditionSynced, metav1.ConditionTrue, v1alpha1.ReasonSynced)
	if h.api.obj(collApplications, app.Status.ID)["ray_group_id"] != ext {
		t.Fatal("wrong ray group")
	}
}

// TestClusterPolicyConsent_FR_ADM_08: a ClusterAccessPolicy is assigned
// only in namespaces its allowedNamespaces admits; absent admits none.
func TestClusterPolicyConsent_FR_ADM_08(t *testing.T) {
	rg := rayGroup("team-a", "edge")
	none := clusterPolicy("none", nil)
	teamA := clusterPolicy("team-a-only", &metav1.LabelSelector{MatchLabels: map[string]string{"team": "a"}})
	everyone := clusterPolicy("everyone", &metav1.LabelSelector{})
	h := newHarness(t, rg, none, teamA, everyone)
	for _, o := range []*v1alpha1.ClusterAccessPolicy{none, teamA, everyone} {
		h.mustReconcile(o)
	}
	h.mustReconcile(rg)
	for _, tc := range []struct {
		policy string
		reason string
	}{
		{"none", v1alpha1.ReasonPolicyNotAllowed},
		{"team-a-only", v1alpha1.ReasonSynced},
		{"everyone", v1alpha1.ReasonSynced},
	} {
		app := application("team-a", "app-"+tc.policy, "edge")
		app.Spec.PolicyRef = &v1alpha1.PolicyReference{Kind: KindClusterAccessPolicy, Name: tc.policy}
		h.create(app)
		w := h.api.writes()
		h.mustReconcile(app)
		c := conds(app)
		var synced metav1.Condition
		for _, x := range c {
			if x.Type == v1alpha1.ConditionSynced {
				synced = x
			}
		}
		if synced.Reason != tc.reason {
			t.Fatalf("%s: Synced reason %s (%s), want %s", tc.policy, synced.Reason, synced.Message, tc.reason)
		}
		if tc.reason == v1alpha1.ReasonPolicyNotAllowed && h.api.writes() != w {
			t.Fatalf("%s: wrote although the policy is not allowed", tc.policy)
		}
	}
	rgB := rayGroup("team-b", "edge")
	h.create(rgB)
	h.mustReconcile(rgB)
	other := application("team-b", "other", "edge")
	other.Spec.PolicyRef = &v1alpha1.PolicyReference{Kind: KindClusterAccessPolicy, Name: "team-a-only"}
	h.create(other)
	h.mustReconcile(other)
	wantCond(t, other, v1alpha1.ConditionSynced, metav1.ConditionFalse, v1alpha1.ReasonPolicyNotAllowed)
}

// TestValuesFromSecrets_FR_ADM_08: write-only values come from Secrets,
// are sent on create, again only when the Secret's uid or resourceVersion
// changes or the API reports *_set false, and never appear in the status,
// Events or logs. A non-secret member may come from a ConfigMap.
func TestValuesFromSecrets_FR_ADM_08(t *testing.T) {
	const password = "s3cr3t-value-for-test"
	const caPEM = "-----BEGIN CERTIFICATE-----\nMIIBtest\n-----END CERTIFICATE-----\n"
	rg := rayGroup("team-a", "edge")
	sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "rdp", UID: "u1"}, Data: map[string][]byte{"password": []byte(password)}}
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "ca", UID: "u2"}, Data: map[string]string{"ca.crt": caPEM}}
	app := application("team-a", "desk", "edge")
	app.Spec.Protocol = "rdp"
	app.Spec.Remote = &v1alpha1.ApplicationRemote{Credentials: &v1alpha1.ApplicationRemoteCredentials{Mode: "stored", Username: ptr("admin")}}
	app.Spec.ValuesFrom = map[string]v1alpha1.ValueSource{
		"remote.credentials.password": {SecretKeyRef: &v1alpha1.KeySelector{Name: "rdp", Key: "password"}},
	}
	web := application("team-a", "web", "edge")
	web.Spec.Protocol = "https"
	web.Spec.ValuesFrom = map[string]v1alpha1.ValueSource{
		"http.ca_bundle_pem": {ConfigMapKeyRef: &v1alpha1.KeySelector{Name: "ca", Key: "ca.crt"}},
	}
	h := newHarness(t, rg, sec, cm, app, web)
	h.mustReconcile(rg)
	h.mustReconcile(app)
	wantCond(t, app, v1alpha1.ConditionSynced, metav1.ConditionTrue, v1alpha1.ReasonSynced)
	creates := h.api.CallsTo("createApplication")
	if len(creates) != 1 || !strings.Contains(string(creates[0].Request.Body), password) {
		t.Fatal("password not sent on create")
	}
	if v := app.Status.ValuesFromVersions["remote.credentials.password"]; v.UID != "u1" || v.ResourceVersion == "" {
		t.Fatalf("valuesFromVersions %+v", app.Status.ValuesFromVersions)
	}
	if cur := h.api.obj(collApplications, app.Status.ID); cur["remote"].(object)["credentials"].(object)["password_set"] != true {
		t.Fatal("password_set not true")
	}

	updates := func() int { return len(h.api.CallsTo("updateApplication")) }
	h.mustReconcile(app)
	if updates() != 0 {
		t.Fatal("resent an unchanged secret")
	}
	// Secret rotated: resent.
	sec.Data["password"] = []byte(password + "-2")
	h.update(sec)
	h.mustReconcile(app)
	if updates() != 1 || !strings.Contains(string(h.api.CallsTo("updateApplication")[0].Request.Body), password+"-2") {
		t.Fatal("rotated secret not resent")
	}
	// The stored value was lost (password_set false): resent.
	h.api.edit(collApplications, app.Status.ID, func(o object) {
		o["remote"].(object)["credentials"].(object)["password_set"] = false
	})
	h.mustReconcile(app)
	if updates() != 2 {
		t.Fatal("secret not resent for password_set false")
	}

	h.mustReconcile(web)
	wantCond(t, web, v1alpha1.ConditionSynced, metav1.ConditionTrue, v1alpha1.ReasonSynced)
	if got, _ := getPath(h.api.obj(collApplications, web.Status.ID), "http.ca_bundle_pem"); got != caPEM {
		t.Fatalf("ca_bundle_pem %v", got)
	}

	var all strings.Builder
	all.WriteString(h.logs.String())
	for _, e := range h.events() {
		all.WriteString(e)
	}
	for _, o := range []*v1alpha1.Application{app, web} {
		for _, c := range o.Status.Conditions {
			all.WriteString(c.Message)
		}
	}
	if strings.Contains(all.String(), password) {
		t.Fatal("a secret value reached logs, Events or status")
	}
}

// TestValuesFromErrors_FR_ADM_08: a missing Secret or key is SecretNotFound,
// a write-only value from a ConfigMap is InvalidSpec; nothing is written.
func TestValuesFromErrors_FR_ADM_08(t *testing.T) {
	rg := rayGroup("team-a", "edge")
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "cm"}, Data: map[string]string{"k": "v"}}
	h := newHarness(t, rg, cm)
	h.mustReconcile(rg)
	w := h.api.writes()
	for _, tc := range []struct {
		name   string
		src    v1alpha1.ValueSource
		reason string
	}{
		{"missing", v1alpha1.ValueSource{SecretKeyRef: &v1alpha1.KeySelector{Name: "nope", Key: "k"}}, v1alpha1.ReasonSecretNotFound},
		{"fromcm", v1alpha1.ValueSource{ConfigMapKeyRef: &v1alpha1.KeySelector{Name: "cm", Key: "k"}}, v1alpha1.ReasonInvalidSpec},
	} {
		app := application("team-a", tc.name, "edge")
		app.Spec.Protocol = "ssh"
		app.Spec.Remote = &v1alpha1.ApplicationRemote{Credentials: &v1alpha1.ApplicationRemoteCredentials{Mode: "stored"}}
		app.Spec.ValuesFrom = map[string]v1alpha1.ValueSource{"remote.credentials.password": tc.src}
		h.create(app)
		h.mustReconcile(app)
		wantCond(t, app, v1alpha1.ConditionSynced, metav1.ConditionFalse, tc.reason)
	}
	if h.api.writes() != w {
		t.Fatal("wrote despite a valuesFrom error")
	}
}

// TestPolicyRefRemovedClearsAssignment_FR_ADM_08: without policyRef the
// operator clears the assignment with the Policy Administrator token and
// If-Match, so the application is denied and reports NoPolicy; without
// that token it reports Forbidden (ADR-0085, amendments of 2026-12-19,
// item 9.1).
func TestPolicyRefRemovedClearsAssignment_FR_ADM_08(t *testing.T) {
	rg := rayGroup("team-a", "edge")
	pol := accessPolicy("team-a", "sales")
	app := application("team-a", "crm", "edge")
	app.Spec.PolicyRef = &v1alpha1.PolicyReference{Name: "sales"}
	h := newHarness(t, rg, pol, app)
	h.mustReconcile(rg)
	h.mustReconcile(pol)
	h.mustReconcile(app)
	wantCond(t, app, v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)

	app.Spec.PolicyRef = nil
	app.Generation++
	h.update(app)
	h.mustReconcile(app)
	wantCond(t, app, v1alpha1.ConditionSynced, metav1.ConditionTrue, v1alpha1.ReasonSynced)
	wantCond(t, app, v1alpha1.ConditionReady, metav1.ConditionFalse, v1alpha1.ReasonNoPolicy)
	if got := h.api.obj(collApplications, app.Status.ID)["policy_id"]; got != nil {
		t.Fatalf("policy_id %v not cleared", got)
	}
	if app.Status.PolicyID != nil {
		t.Fatalf("status.policyID %v", *app.Status.PolicyID)
	}
	assigns := h.api.CallsTo("assignApplicationPolicy")
	last := assigns[len(assigns)-1]
	if last.Request.Header.Get("If-Match") == "" || strings.TrimPrefix(last.Request.Header.Get("Authorization"), "Bearer ") != policyToken {
		t.Fatal("assignment cleared without If-Match or with the wrong token")
	}

	// An assignment made elsewhere is cleared again; without the Policy
	// Administrator token the operator cannot and reports Forbidden.
	h.api.edit(collApplications, app.Status.ID, func(o object) { o["policy_id"] = pol.Status.ID })
	delete(h.tokens.tokens, RolePolicyAdministrator)
	res := h.mustReconcile(app)
	wantCond(t, app, v1alpha1.ConditionSynced, metav1.ConditionFalse, v1alpha1.ReasonForbidden)
	if res.RequeueAfter != h.set.Tokens.RefreshInterval {
		t.Fatalf("requeue after %v, want the token refresh interval", res.RequeueAfter)
	}
	if got := h.api.obj(collApplications, app.Status.ID)["policy_id"]; got != pol.Status.ID {
		t.Fatalf("policy_id %v changed without the token", got)
	}
	h.tokens.tokens[RolePolicyAdministrator] = policyToken
	h.mustReconcile(app)
	if got := h.api.obj(collApplications, app.Status.ID)["policy_id"]; got != nil {
		t.Fatalf("policy_id %v not cleared", got)
	}
}

// TestConsentWithdrawn_FR_ADM_08: when a ClusterAccessPolicy no longer
// admits the application's namespace (its allowedNamespaces or the
// namespace's labels change), the assignment is cleared and the
// application reports PolicyNotAllowed; nothing else is written (ADR-0085,
// amendments of 2026-12-19, item 9.1).
func TestConsentWithdrawn_FR_ADM_08(t *testing.T) {
	for _, via := range []string{"namespace labels", "allowedNamespaces"} {
		t.Run(via, func(t *testing.T) {
			rg := rayGroup("team-a", "edge")
			cp := clusterPolicy("shared", &metav1.LabelSelector{MatchLabels: map[string]string{"team": "a"}})
			app := application("team-a", "crm", "edge")
			app.Spec.PolicyRef = &v1alpha1.PolicyReference{Kind: KindClusterAccessPolicy, Name: "shared"}
			h := newHarness(t, rg, cp, app)
			h.mustReconcile(rg)
			h.mustReconcile(cp)
			h.mustReconcile(app)
			wantCond(t, app, v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)

			if via == "namespace labels" {
				var ns corev1.Namespace
				if err := h.k8s.Get(t.Context(), client.ObjectKey{Name: "team-a"}, &ns); err != nil {
					t.Fatal(err)
				}
				ns.Labels = map[string]string{"team": "x"}
				h.update(&ns)
			} else {
				cp.Spec.AllowedNamespaces = &metav1.LabelSelector{MatchLabels: map[string]string{"team": "b"}}
				cp.Generation++
				h.update(cp)
			}
			app.Spec.Target.Port = 9090 // not written while consent is missing
			app.Generation++
			h.update(app)
			h.mustReconcile(app)
			wantCond(t, app, v1alpha1.ConditionSynced, metav1.ConditionFalse, v1alpha1.ReasonPolicyNotAllowed)
			cur := h.api.obj(collApplications, app.Status.ID)
			if cur["policy_id"] != nil {
				t.Fatalf("policy_id %v not cleared after consent was withdrawn", cur["policy_id"])
			}
			if port, _ := getPath(cur, "target.port"); port != json.Number("8080") {
				t.Fatalf("target.port %v written while the policy is not allowed", port)
			}
			if len(h.api.CallsTo("updateApplication")) != 0 {
				t.Fatal("application patched while the policy is not allowed")
			}
		})
	}
}

// TestForgedStatusIDRefused_FR_ADM_08: a referenced RayGroup's or policy's
// .status.id is used only when that resource carries the referenced
// custom resource's marker (ADR-0085, amendments of 2026-12-19, item 9.1a).
func TestForgedStatusIDRefused_FR_ADM_08(t *testing.T) {
	h := newHarness(t)
	foreignRG := h.api.put(collRayGroups, object{"name": "datacenter"})
	foreignPol := h.api.put(collPolicies, object{"name": "admins", "kind": "policy", "enabled": true, "document": decodeObj([]byte(testDocument)),
		"managed_by": object{"tool": v1alpha1.ManagedByTool, "id": markerFor(KindAccessPolicy, "team-b", "admins")}})
	ready := []metav1.Condition{{Type: v1alpha1.ConditionReady, Status: metav1.ConditionTrue, Reason: v1alpha1.ReasonReady, LastTransitionTime: metav1.Now()}}

	rg := rayGroup("team-a", "edge")
	h.create(rg)
	rg.Status.ID, rg.Status.Conditions = foreignRG, ready
	if err := h.k8s.Status().Update(t.Context(), rg); err != nil {
		t.Fatal(err)
	}
	app := application("team-a", "crm", "edge")
	h.create(app)
	h.mustReconcile(app)
	wantCond(t, app, v1alpha1.ConditionSynced, metav1.ConditionFalse, v1alpha1.ReasonDependencyNotReady)
	if !strings.Contains(meta.FindStatusCondition(app.Status.Conditions, v1alpha1.ConditionSynced).Message, "not marked for it") {
		t.Fatal("message does not name the marker")
	}

	// The ray group is genuine; the policy's status.id points elsewhere.
	genuine := rayGroup("team-a", "real")
	h.create(genuine)
	h.mustReconcile(genuine)
	pol := accessPolicy("team-a", "sales")
	h.create(pol)
	pol.Status.ID, pol.Status.Conditions = foreignPol, ready
	if err := h.k8s.Status().Update(t.Context(), pol); err != nil {
		t.Fatal(err)
	}
	app2 := application("team-a", "erp", "real")
	app2.Spec.PolicyRef = &v1alpha1.PolicyReference{Name: "sales"}
	h.create(app2)
	w := h.api.writes()
	h.mustReconcile(app2)
	wantCond(t, app2, v1alpha1.ConditionSynced, metav1.ConditionFalse, v1alpha1.ReasonDependencyNotReady)
	if h.api.writes() != w {
		t.Fatal("wrote through a forged status.id")
	}
}

// TestConsentWithdrawnUnmarked_FR_ADM_08: the withdrawal path clears only
// the assignment of an application that carries this object's marker; an
// unmarked application with the CR's .status.id keeps its assignment and
// the condition says why (ADR-0085, amendments of 2026-12-19, item 9.1).
func TestConsentWithdrawnUnmarked_FR_ADM_08(t *testing.T) {
	rg := rayGroup("team-a", "edge")
	cp := clusterPolicy("shared", &metav1.LabelSelector{MatchLabels: map[string]string{"team": "a"}})
	app := application("team-a", "crm", "edge")
	app.Spec.PolicyRef = &v1alpha1.PolicyReference{Kind: KindClusterAccessPolicy, Name: "shared"}
	h := newHarness(t, rg, cp, app)
	h.mustReconcile(rg)
	h.mustReconcile(cp)
	h.mustReconcile(app)
	wantCond(t, app, v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)

	h.api.edit(collApplications, app.Status.ID, func(o object) { delete(o, "managed_by") })
	cp.Spec.AllowedNamespaces = &metav1.LabelSelector{MatchLabels: map[string]string{"team": "b"}}
	cp.Generation++
	h.update(cp)
	assigns := len(h.api.CallsTo("assignApplicationPolicy"))
	h.mustReconcile(app)
	wantCond(t, app, v1alpha1.ConditionSynced, metav1.ConditionFalse, v1alpha1.ReasonPolicyNotAllowed)
	if msg := meta.FindStatusCondition(app.Status.Conditions, v1alpha1.ConditionSynced).Message; !strings.Contains(msg, "no managed_by marker") {
		t.Fatalf("message %q does not say why the assignment stays", msg)
	}
	if got := h.api.obj(collApplications, app.Status.ID)["policy_id"]; got != cp.Status.ID {
		t.Fatalf("policy_id %v of an unmarked application changed", got)
	}
	if len(h.api.CallsTo("assignApplicationPolicy")) != assigns || len(h.api.CallsTo("updateApplication")) != 0 {
		t.Fatal("wrote an unmarked application on the withdrawal path")
	}
}

// TestExternalRayGroupConsentWithdrawn_FR_ADM_08: when the operator
// configuration no longer admits the namespace for an external ray group
// (or no longer lists it), an application published through it has its
// policy assignment cleared, so it is denied instead of staying live on that
// ray group; nothing else is written (ADR-0085, amendments of 2026-12-19,
// item 9.1b).
func TestExternalRayGroupConsentWithdrawn_FR_ADM_08(t *testing.T) {
	for _, via := range []string{"selector", "unlisted"} {
		t.Run(via, func(t *testing.T) {
			h := newHarness(t)
			ext := h.api.put(collRayGroups, object{"name": "datacenter"})
			h.set.ExternalRayGroups = []ExternalRayGroup{{ID: ext, AllowedNamespaces: &NamespaceSelector{MatchLabels: map[string]string{"team": "a"}}}}
			pol := accessPolicy("team-a", "sales")
			app := application("team-a", "crm", "")
			app.Spec.RayGroupRef = v1alpha1.RayGroupReference{ID: ext}
			app.Spec.PolicyRef = &v1alpha1.PolicyReference{Name: "sales"}
			h.create(pol)
			h.create(app)
			h.mustReconcile(pol)
			h.mustReconcile(app)
			wantCond(t, app, v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)

			if via == "selector" {
				h.set.ExternalRayGroups[0].AllowedNamespaces = &NamespaceSelector{MatchLabels: map[string]string{"team": "b"}}
			} else {
				h.set.ExternalRayGroups = nil
			}
			app.Spec.Target.Port = 9090 // not written while consent is missing
			app.Generation++
			h.update(app)
			h.mustReconcile(app)
			wantCond(t, app, v1alpha1.ConditionSynced, metav1.ConditionFalse, v1alpha1.ReasonRayGroupNotAllowed)
			cur := h.api.obj(collApplications, app.Status.ID)
			if cur["policy_id"] != nil {
				t.Fatalf("policy_id %v not cleared after the ray group consent was withdrawn", cur["policy_id"])
			}
			if app.Status.PolicyID != nil {
				t.Fatalf("status.policyID %v", *app.Status.PolicyID)
			}
			if port, _ := getPath(cur, "target.port"); port != json.Number("8080") {
				t.Fatalf("target.port %v written while the ray group is not allowed", port)
			}
			if len(h.api.CallsTo("updateApplication")) != 0 {
				t.Fatal("application patched while the ray group is not allowed")
			}
		})
	}
}
