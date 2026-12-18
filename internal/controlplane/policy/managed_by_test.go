package policy

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/oapi-codegen/nullable"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/coretest"
)

// The tests in this file cover the ownership marker managed_by of policies
// (contract change #311, issue #312, ADR-0085 decision 8, FR-ADM-03) in
// both stores: stored and returned on create, read, list and update; null
// clears it; an object replaces it as a whole; a change of the marker alone
// creates no new policy version; the list filters match exactly and
// combine with AND; and every change is audited with before and after
// values. Request validation of a partial marker (422) is the Admin API
// server's, covered in internal/controlplane/core/adminapi.

func marker(tool string, id ...string) *adminapi.ManagedBy {
	m := &adminapi.ManagedBy{Tool: tool}
	if len(id) > 0 {
		m.Id = ptr(id[0])
	}
	return m
}

func markerJSON(m *adminapi.ManagedBy) string {
	b, _ := json.Marshal(m)
	return string(b)
}

// createManaged creates a policy with the marker m and returns the 201 body.
func createManaged(t *testing.T, h *harness, name string, m *adminapi.ManagedBy) adminapi.Policy {
	t.Helper()
	r, err := h.svc.AdminHandlers().CreatePolicy(adminCtx, adminapi.CreatePolicyRequestObject{Body: &adminapi.PolicyCreate{
		Name: name, Kind: adminapi.PolicyCreateKindPolicy, Document: docOf(t, groupRule("grp-ops")), ManagedBy: m,
	}})
	if err != nil {
		t.Fatal(err)
	}
	c, ok := r.(adminapi.CreatePolicy201JSONResponse)
	if !ok {
		t.Fatalf("create %s: %s", name, problemDetail(r))
	}
	return c.Body
}

func getPolicy(t *testing.T, h *harness, id string) adminapi.Policy {
	t.Helper()
	r, err := h.svc.AdminHandlers().GetPolicy(adminCtx, adminapi.GetPolicyRequestObject{Id: uuid.MustParse(id)})
	if err != nil {
		t.Fatal(err)
	}
	g, ok := r.(adminapi.GetPolicy200JSONResponse)
	if !ok {
		t.Fatalf("get %s: %s", id, problemDetail(r))
	}
	return g.Body
}

// patchPolicy applies body with the current ETag and checks that the write
// response equals the following read.
func patchPolicy(t *testing.T, h *harness, id string, body adminapi.PolicyUpdate) adminapi.Policy {
	t.Helper()
	cur := getPolicy(t, h, id)
	r, err := h.svc.AdminHandlers().UpdatePolicy(adminCtx, adminapi.UpdatePolicyRequestObject{
		Id: uuid.MustParse(id), Params: adminapi.UpdatePolicyParams{IfMatch: *cur.Etag}, Body: &body,
	})
	if err != nil {
		t.Fatal(err)
	}
	u, ok := r.(adminapi.UpdatePolicy200JSONResponse)
	if !ok {
		t.Fatalf("update %s: %s", id, problemDetail(r))
	}
	if w, g := problemDetail(u.Body), problemDetail(getPolicy(t, h, id)); w != g {
		t.Fatalf("write response differs from the read:\nwrite: %s\nread:  %s", w, g)
	}
	return u.Body
}

func versionCount(t *testing.T, h *harness, id string) int {
	t.Helper()
	vs, err := h.store.ListPolicyVersions(context.Background(), id, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	return len(vs)
}

// TestPolicyManagedBy_FR_ADM_03: create, read, update, whole-object
// replacement, clear, and the policy-version rule, in both stores.
func TestPolicyManagedBy_FR_ADM_03(t *testing.T) {
	forEachStore(t, func(t *testing.T, s Store) {
		h := newHarness(t, s)
		created := createManaged(t, h, "Managed", marker("kubernetes-operator", "prod/zeroray/AccessPolicy/a"))
		id := created.Id.String()
		if w, g := problemDetail(created), problemDetail(getPolicy(t, h, id)); w != g {
			t.Fatalf("create response differs from the read:\nwrite: %s\nread:  %s", w, g)
		}
		if got := markerJSON(created.ManagedBy); got != `{"id":"prod/zeroray/AccessPolicy/a","tool":"kubernetes-operator"}` {
			t.Fatalf("created marker %s", got)
		}

		// A patch without the marker keeps it.
		p := patchPolicy(t, h, id, adminapi.PolicyUpdate{Name: ptr("Managed 2")})
		if p.ManagedBy == nil || p.ManagedBy.Id == nil {
			t.Fatalf("marker lost: %s", markerJSON(p.ManagedBy))
		}

		// A marker change alone bumps the ETag but creates no new version
		// and keeps the document.
		etag, version := *p.Etag, *p.Version
		p = patchPolicy(t, h, id, adminapi.PolicyUpdate{ManagedBy: nullable.NewNullableWithValue(*marker("opentofu"))})
		if markerJSON(p.ManagedBy) != `{"tool":"opentofu"}` {
			t.Fatalf("whole-object replacement kept the old id: %s", markerJSON(p.ManagedBy))
		}
		if *p.Version != version || versionCount(t, h, id) != 1 {
			t.Fatalf("marker change created a version: version %d, %d versions", *p.Version, versionCount(t, h, id))
		}
		if *p.Etag == etag {
			t.Fatal("marker change kept the ETag")
		}

		p = patchPolicy(t, h, id, adminapi.PolicyUpdate{ManagedBy: nullable.NewNullableWithValue(*marker("opentofu", "module.p.zeroray_policy.a"))})
		if markerJSON(p.ManagedBy) != `{"id":"module.p.zeroray_policy.a","tool":"opentofu"}` || versionCount(t, h, id) != 1 {
			t.Fatalf("set id: %s, %d versions", markerJSON(p.ManagedBy), versionCount(t, h, id))
		}

		// null clears it, again without a new version.
		p = patchPolicy(t, h, id, adminapi.PolicyUpdate{ManagedBy: nullable.NewNullNullable[adminapi.ManagedBy]()})
		if p.ManagedBy != nil || versionCount(t, h, id) != 1 {
			t.Fatalf("clear: %s, %d versions", markerJSON(p.ManagedBy), versionCount(t, h, id))
		}

		// A document change together with a marker still creates exactly
		// one version, and the API does not refuse changes to a managed
		// policy.
		p = patchPolicy(t, h, id, adminapi.PolicyUpdate{
			ManagedBy: nullable.NewNullableWithValue(*marker("kubernetes-operator", "prod/zeroray/AccessPolicy/a")),
			Document:  ptr(docOf(t, groupRule("grp-dev"))),
		})
		if *p.Version != version+1 || versionCount(t, h, id) != 2 || p.ManagedBy == nil {
			t.Fatalf("document change: version %d, %d versions, marker %s", *p.Version, versionCount(t, h, id), markerJSON(p.ManagedBy))
		}
		dr, err := h.svc.AdminHandlers().DeletePolicy(adminCtx, adminapi.DeletePolicyRequestObject{Id: uuid.MustParse(id), Params: adminapi.DeletePolicyParams{IfMatch: *p.Etag}})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := dr.(adminapi.DeletePolicy204Response); !ok {
			t.Fatalf("delete managed policy: %s", problemDetail(dr))
		}
	})
}

// TestPolicyManagedByListFilters_FR_ADM_03: managed_by_tool and
// managed_by_id match exactly, combine with AND, and either may be used
// alone, in both stores.
func TestPolicyManagedByListFilters_FR_ADM_03(t *testing.T) {
	forEachStore(t, func(t *testing.T, s Store) {
		h := newHarness(t, s)
		opA := createManaged(t, h, "op-a", marker("kubernetes-operator", "prod/ns/AccessPolicy/a")).Id.String()
		opB := createManaged(t, h, "op-b", marker("kubernetes-operator", "prod/ns/AccessPolicy/b")).Id.String()
		opNoID := createManaged(t, h, "op-noid", marker("kubernetes-operator")).Id.String()
		tofuA := createManaged(t, h, "tofu-a", marker("opentofu", "prod/ns/AccessPolicy/a")).Id.String()
		plain := createManaged(t, h, "plain", nil).Id.String()

		list := func(tool, id *string) []string {
			t.Helper()
			r, err := h.svc.AdminHandlers().ListPolicies(adminCtx, adminapi.ListPoliciesRequestObject{Params: adminapi.ListPoliciesParams{
				ManagedByTool: tool, ManagedById: id,
			}})
			if err != nil {
				t.Fatal(err)
			}
			out := []string{}
			for _, p := range r.(adminapi.ListPolicies200JSONResponse).Items {
				out = append(out, p.Id.String())
			}
			slices.Sort(out)
			return out
		}
		sorted := func(ids ...string) []string { slices.Sort(ids); return ids }
		for _, tc := range []struct {
			name     string
			tool, id *string
			want     []string
		}{
			{"none", nil, nil, sorted(opA, opB, opNoID, tofuA, plain)},
			{"tool alone", ptr("kubernetes-operator"), nil, sorted(opA, opB, opNoID)},
			{"id alone", nil, ptr("prod/ns/AccessPolicy/a"), sorted(opA, tofuA)},
			{"tool and id", ptr("kubernetes-operator"), ptr("prod/ns/AccessPolicy/a"), []string{opA}},
			{"exact, not prefix", nil, ptr("prod/ns/AccessPolicy"), []string{}},
			{"exact, case-sensitive", ptr("Kubernetes-operator"), nil, []string{}},
			{"no match", ptr("opentofu"), ptr("prod/ns/AccessPolicy/b"), []string{}},
		} {
			if got := list(tc.tool, tc.id); !slices.Equal(got, tc.want) {
				t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
			}
		}
	})
}

// TestPolicyManagedByAudited_FR_ADM_03: a change of the marker is audited
// with its before and after values in the same transaction (FR-AUD-02).
func TestPolicyManagedByAudited_FR_ADM_03(t *testing.T) {
	pgMu.Lock()
	defer pgMu.Unlock()
	_, app := coretest.StartAppDB(t)
	h := newHarness(t, &PGStore{Pool: app})
	t.Cleanup(h.svc.webhooks.close)
	id := createManaged(t, h, "Audited", marker("kubernetes-operator", "prod/zeroray/AccessPolicy/a")).Id.String()
	patchPolicy(t, h, id, adminapi.PolicyUpdate{ManagedBy: nullable.NewNullableWithValue(*marker("opentofu"))})
	patchPolicy(t, h, id, adminapi.PolicyUpdate{ManagedBy: nullable.NewNullNullable[adminapi.ManagedBy]()})

	evs := outbox(t, app)
	if len(evs) != 3 {
		t.Fatalf("%d events, want 3", len(evs))
	}
	mb := func(ev outboxEvent, side string) string {
		obj, _ := ev.Details[side].(map[string]any)
		if obj == nil {
			return "<no " + side + ">"
		}
		b, _ := json.Marshal(obj["managed_by"])
		return string(b)
	}
	for i, want := range [][2]string{
		{"<no before>", `{"id":"prod/zeroray/AccessPolicy/a","tool":"kubernetes-operator"}`},
		{`{"id":"prod/zeroray/AccessPolicy/a","tool":"kubernetes-operator"}`, `{"tool":"opentofu"}`},
		{`{"tool":"opentofu"}`, `null`},
	} {
		if b, a := mb(evs[i], "before"), mb(evs[i], "after"); b != want[0] || a != want[1] {
			t.Errorf("event %d: before %s after %s, want %s / %s", i, b, a, want[0], want[1])
		}
	}
}
