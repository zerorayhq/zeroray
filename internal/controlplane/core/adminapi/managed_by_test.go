package adminapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"testing"
)

// The tests in this file cover the ownership marker managed_by of
// applications and ray groups (contract change #311, issue #312, ADR-0085
// decision 8, FR-ADM-03): it is stored and returned on create, read, list
// and update; null clears it; an object replaces it as a whole (the
// exception to ADR-0075 decision 3); a partial object is 422; the list
// filters managed_by_tool and managed_by_id match exactly and combine with
// AND; every change is audited with before and after values; and the API
// does not restrict writes to a managed resource.

const operatorTool = "kubernetes-operator"

// lastAuditDetails returns the details of the newest admin audit event.
func lastAuditDetails(t *testing.T, h *harness) map[string]any {
	t.Helper()
	var raw []byte
	if err := h.pool.QueryRow(context.Background(), `SELECT event_json FROM audit_outbox ORDER BY seq DESC LIMIT 1`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var ev struct {
		Details map[string]any `json:"details"`
	}
	if err := json.Unmarshal(raw, &ev); err != nil {
		t.Fatal(err)
	}
	return ev.Details
}

// listIDs returns the IDs a list operation returns for the query q.
func listIDs(t *testing.T, h *harness, collection string, q url.Values) []string {
	t.Helper()
	path := collection
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	resp, b := h.do(t, http.MethodGet, path, "", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: %d %s", path, resp.StatusCode, b)
	}
	var page struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(b, &page); err != nil {
		t.Fatal(err)
	}
	ids := []string{}
	for _, it := range page.Items {
		ids = append(ids, it["id"].(string))
	}
	slices.Sort(ids)
	return ids
}

func sorted(ids ...string) []string {
	out := slices.Clone(ids)
	slices.Sort(out)
	return out
}

// managedByLifecycle drives one resource through create, read, update,
// whole-object replacement, partial object and clear, and checks the audit
// event of each change.
func managedByLifecycle(t *testing.T, h *harness, collection, createBody string) {
	t.Helper()
	f := &patchFlow{t: t, h: h}
	created := f.create(collection, createBody)
	wantValue(t, created, "managed_by", map[string]any{"tool": operatorTool, "id": "prod/zeroray/Kind/a"})
	if d := lastAuditDetails(t, h); d["before"] != nil {
		t.Errorf("create audit has before: %v", d["before"])
	} else {
		wantValue(t, d, "after.managed_by", map[string]any{"tool": operatorTool, "id": "prod/zeroray/Kind/a"})
	}

	// Read (create already compared with a GET) and list return it.
	wantValue(t, mustGetJSON(t, h, f.path), "managed_by.id", "prod/zeroray/Kind/a")

	// A patch without managed_by keeps it.
	got := f.patch(`{"description":"kept marker"}`, http.StatusOK)
	wantValue(t, got, "managed_by", map[string]any{"tool": operatorTool, "id": "prod/zeroray/Kind/a"})

	// Another tool takes the resource over and leaves out id: the marker is
	// replaced as a whole, so the old id does not survive.
	got = f.patch(`{"managed_by":{"tool":"opentofu"}}`, http.StatusOK)
	wantValue(t, got, "managed_by", map[string]any{"tool": "opentofu"})
	d := lastAuditDetails(t, h)
	wantValue(t, d, "before.managed_by", map[string]any{"tool": operatorTool, "id": "prod/zeroray/Kind/a"})
	wantValue(t, d, "after.managed_by", map[string]any{"tool": "opentofu"})

	got = f.patch(`{"managed_by":{"tool":"opentofu","id":"module.apps.zeroray_x.a"}}`, http.StatusOK)
	wantValue(t, got, "managed_by", map[string]any{"tool": "opentofu", "id": "module.apps.zeroray_x.a"})

	// A partial or malformed marker is refused by the contract and changes
	// nothing.
	for _, body := range []string{
		`{"managed_by":{"id":"no-tool"}}`, `{"managed_by":{"tool":""}}`, `{"managed_by":{"tool":"Upper"}}`,
		`{"managed_by":{"tool":"opentofu","id":""}}`, `{"managed_by":{"tool":"opentofu","extra":1}}`,
	} {
		if p := f.patch(body, http.StatusUnprocessableEntity); p["code"] != "validation_failed" {
			t.Errorf("%s: code %v", body, p["code"])
		}
	}
	wantValue(t, mustGetJSON(t, h, f.path), "managed_by.id", "module.apps.zeroray_x.a")

	// null clears it, and the audit event shows the marker before.
	got = f.patch(`{"managed_by":null}`, http.StatusOK)
	wantAbsent(t, got, "managed_by")
	d = lastAuditDetails(t, h)
	wantValue(t, d, "before.managed_by", map[string]any{"tool": "opentofu", "id": "module.apps.zeroray_x.a"})
	wantAbsent(t, d, "after.managed_by")
	// Clearing an absent marker is not an error.
	f.patch(`{"managed_by":null}`, http.StatusOK)

	// The API does not restrict writes to a managed resource: an
	// administrator can still change and delete it.
	f.patch(`{"managed_by":{"tool":"kubernetes-operator","id":"prod/zeroray/Kind/a"}}`, http.StatusOK)
	f.patch(`{"description":"changed by an administrator"}`, http.StatusOK)
	resp, b := h.do(t, http.MethodDelete, f.path, "", "", "If-Match", f.etag)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE managed %s: %d %s", f.path, resp.StatusCode, b)
	}
	wantValue(t, lastAuditDetails(t, h), "before.managed_by.tool", operatorTool)
}

func mustGetJSON(t *testing.T, h *harness, path string) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(mustGet(t, h, path), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestApplicationManagedBy_FR_ADM_03 covers the marker on applications.
func TestApplicationManagedBy_FR_ADM_03(t *testing.T) {
	h := newHarness(t)
	seedExamples(t, h.pool)
	managedByLifecycle(t, h, "/applications", `{"name":"Wiki","slug":"wiki","protocol":"https",
		"target":{"host":"wiki.internal.example.com","port":443},"ray_group_id":"`+exampleGroupID+`",
		"managed_by":{"tool":"kubernetes-operator","id":"prod/zeroray/Kind/a"}}`)

	// A create without the marker returns none.
	f := &patchFlow{t: t, h: h}
	wantAbsent(t, f.create("/applications", wikiBody), "managed_by")
	// A create with a partial marker is 422.
	resp, b := h.do(t, http.MethodPost, "/applications", "application/json", `{"name":"Bad","slug":"bad","protocol":"https",
		"target":{"host":"bad.internal.example.com","port":443},"ray_group_id":"`+exampleGroupID+`","managed_by":{"id":"x"}}`)
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("create with partial marker: %d %s", resp.StatusCode, b)
	}
}

// TestRayGroupManagedBy_FR_ADM_03 covers the marker on ray groups.
func TestRayGroupManagedBy_FR_ADM_03(t *testing.T) {
	h := newHarness(t)
	seedExamples(t, h.pool)
	managedByLifecycle(t, h, "/ray-groups",
		`{"name":"prg-managed","managed_by":{"tool":"kubernetes-operator","id":"prod/zeroray/Kind/a"}}`)

	resp, b := h.do(t, http.MethodPost, "/ray-groups", "application/json", `{"name":"prg-bad","managed_by":{"tool":"opentofu","id":""}}`)
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("create with empty id: %d %s", resp.StatusCode, b)
	}
}

// TestManagedByListFilters_FR_ADM_03: managed_by_tool and managed_by_id
// match exactly, combine with AND, and either may be used alone, on
// listApplications and listRayGroups.
func TestManagedByListFilters_FR_ADM_03(t *testing.T) {
	h := newHarness(t)
	seedExamples(t, h.pool)
	create := func(collection, body string) string {
		t.Helper()
		f := &patchFlow{t: t, h: h}
		return f.create(collection, body)["id"].(string)
	}
	app := func(slug, marker string) string {
		body := `{"name":"` + slug + `","slug":"` + slug + `","protocol":"https","target":{"host":"` + slug + `.internal.example.com","port":443},"ray_group_id":"` + exampleGroupID + `"`
		if marker != "" {
			body += `,"managed_by":` + marker
		}
		return create("/applications", body+`}`)
	}
	group := func(name, marker string) string {
		body := `{"name":"` + name + `"`
		if marker != "" {
			body += `,"managed_by":` + marker
		}
		return create("/ray-groups", body+`}`)
	}
	for _, c := range []struct {
		collection string
		make       func(name, marker string) string
	}{
		{"/applications", app},
		{"/ray-groups", group},
	} {
		t.Run(c.collection, func(t *testing.T) {
			opA := c.make("op-a", `{"tool":"kubernetes-operator","id":"prod/ns/Kind/a"}`)
			opB := c.make("op-b", `{"tool":"kubernetes-operator","id":"prod/ns/Kind/b"}`)
			opNoID := c.make("op-noid", `{"tool":"kubernetes-operator"}`)
			tofuA := c.make("tofu-a", `{"tool":"opentofu","id":"prod/ns/Kind/a"}`)
			c.make("plain", "")

			for _, tc := range []struct {
				name string
				q    url.Values
				want []string
			}{
				{"tool alone", url.Values{"managed_by_tool": {operatorTool}}, sorted(opA, opB, opNoID)},
				{"id alone", url.Values{"managed_by_id": {"prod/ns/Kind/a"}}, sorted(opA, tofuA)},
				{"tool and id", url.Values{"managed_by_tool": {operatorTool}, "managed_by_id": {"prod/ns/Kind/a"}}, sorted(opA)},
				{"exact, not prefix", url.Values{"managed_by_id": {"prod/ns/Kind"}}, []string{}},
				{"exact, case-sensitive", url.Values{"managed_by_id": {"PROD/ns/Kind/a"}}, []string{}},
				{"no match", url.Values{"managed_by_tool": {"opentofu"}, "managed_by_id": {"prod/ns/Kind/b"}}, []string{}},
			} {
				if got := listIDs(t, h, c.collection, tc.q); !slices.Equal(got, tc.want) {
					t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
				}
			}
			// Without filters every resource is listed, marked or not.
			if all := listIDs(t, h, c.collection, nil); len(all) < 5 {
				t.Errorf("unfiltered list: %v", all)
			}
			// List items carry the marker like a read.
			for _, it := range listItems(t, h, c.collection+"?managed_by_tool=opentofu") {
				wantValue(t, it, "managed_by", map[string]any{"tool": "opentofu", "id": "prod/ns/Kind/a"})
			}
		})
	}
}

func listItems(t *testing.T, h *harness, path string) []map[string]any {
	t.Helper()
	var page struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(mustGet(t, h, path), &page); err != nil {
		t.Fatal(err)
	}
	return page.Items
}

// TestPolicyManagedByPartialRejected_FR_ADM_03: request validation refuses
// a partial or malformed marker on the policy operations too, before WS3's
// handlers run (422).
func TestPolicyManagedByPartialRejected_FR_ADM_03(t *testing.T) {
	h := newHarness(t)
	doc := `"kind":"policy","document":{"schema":"zeroray.policy/v1","root":{"rule":"group","idp":"` + exampleGroupID + `","in":["a"]}}`
	for _, m := range []string{`{"id":"x"}`, `{"tool":"Bad Tool"}`, `{"tool":"opentofu","id":""}`} {
		resp, b := h.do(t, http.MethodPost, "/policies", "application/json", `{"name":"P",`+doc+`,"managed_by":`+m+`}`)
		if resp.StatusCode != http.StatusUnprocessableEntity {
			t.Errorf("POST /policies with %s: %d %s", m, resp.StatusCode, b)
		}
		resp, b = h.do(t, http.MethodPatch, "/policies/"+examplePathID, "application/merge-patch+json", `{"managed_by":`+m+`}`, "If-Match", `"r1"`)
		if resp.StatusCode != http.StatusUnprocessableEntity {
			t.Errorf("PATCH /policies with %s: %d %s", m, resp.StatusCode, b)
		}
	}
	// Control: a whole marker passes validation (WS3 is not plugged in
	// here, so the request then fails elsewhere, but not with 422).
	resp, b := h.do(t, http.MethodPatch, "/policies/"+examplePathID, "application/merge-patch+json", `{"managed_by":{"tool":"opentofu"}}`, "If-Match", `"r1"`)
	if resp.StatusCode == http.StatusUnprocessableEntity {
		t.Errorf("PATCH /policies with a whole marker: %d %s", resp.StatusCode, b)
	}
}
