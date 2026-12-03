package api

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
)

// The tests in this file cover the approver identity provider rule of
// ADR-0069 decision 5 (amendment of issue #147, FR-ADM-05): the setting
// Settings.policy.access_approver_idp_id, the 403 codes of approve and
// reject, and AccessRequestList.decisions_blocked_reason.

const approverIdpID = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a71"

// TestSettingsUpdateAccessApproverIdpTriState_FR_ADM_05: a Go client that
// patches another setting never sends access_approver_idp_id, so it cannot
// clear the approver provider by accident, while an explicit null (clear)
// and an ID (set) survive a round trip.
func TestSettingsUpdateAccessApproverIdpTriState_FR_ADM_05(t *testing.T) {
	cases := []struct {
		name, in, want string
		absent         bool
	}{
		{name: "absent", in: `{"policy":{"access_request_pending_timeout_seconds":7200}}`, absent: true},
		{name: "null clears", in: `{"policy":{"access_approver_idp_id":null}}`, want: `"access_approver_idp_id":null`},
		{name: "id sets", in: `{"policy":{"access_approver_idp_id":"` + approverIdpID + `"}}`,
			want: `"access_approver_idp_id":"` + approverIdpID + `"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var u adminapi.SettingsUpdate
			if err := json.Unmarshal([]byte(tc.in), &u); err != nil {
				t.Fatal(err)
			}
			out, err := json.Marshal(u)
			if err != nil {
				t.Fatal(err)
			}
			got := string(out)
			if tc.absent {
				if strings.Contains(got, "access_approver_idp_id") {
					t.Fatalf("unset access_approver_idp_id was sent: %s", got)
				}
				return
			}
			if !strings.Contains(got, tc.want) {
				t.Fatalf("got %s, want it to contain %s", got, tc.want)
			}
		})
	}
}

// TestAccessApproverIdpSchemas_FR_ADM_05 validates instances against the
// Admin API schemas: the setting is a UUIDv7 or null in Settings and
// SettingsUpdate, and decisions_blocked_reason takes exactly the three
// caller-wide refusal codes or null and stays optional (additive change).
func TestAccessApproverIdpSchemas_FR_ADM_05(t *testing.T) {
	doc := loadModel(t, "openapi/admin.yaml")
	compile := func(name string) *jsonschema.Schema {
		t.Helper()
		sp, ok := doc.Components.Schemas.Get(name)
		if !ok {
			t.Fatalf("admin.yaml has no schema %s", name)
		}
		s, err := compileMediaSchema(sp, "approver-idp-"+name+".json")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return s
	}
	settingsBase := `{"base_domain":"access.example.com","session":{},"recording":{},"audit":{},"break_glass":{},` +
		`"updated_at":"2026-12-03T09:00:00Z","etag":"\"s1\"","policy":`
	listBase := `{"items":[],"next_cursor":null,"pending_count":0`
	cases := []struct {
		schema, name, instance string
		valid                  bool
	}{
		{"SettingsUpdate", "set", `{"policy":{"access_approver_idp_id":"` + approverIdpID + `"}}`, true},
		{"SettingsUpdate", "clear", `{"policy":{"access_approver_idp_id":null}}`, true},
		{"SettingsUpdate", "not a UUIDv7", `{"policy":{"access_approver_idp_id":"0193a3e5-6c1e-4a40-9b6e-2f1c4d5e6a71"}}`, false},
		{"SettingsUpdate", "not a string", `{"policy":{"access_approver_idp_id":7}}`, false},
		{"Settings", "set", settingsBase + `{"access_approver_idp_id":"` + approverIdpID + `"}}`, true},
		{"Settings", "null", settingsBase + `{"access_approver_idp_id":null}}`, true},
		{"Settings", "absent", settingsBase + `{}}`, true},
		{"Settings", "malformed", settingsBase + `{"access_approver_idp_id":"company-login"}}`, false},
		{"AccessRequestList", "absent", listBase + `}`, true},
		{"AccessRequestList", "null", listBase + `,"decisions_blocked_reason":null}`, true},
		{"AccessRequestList", "mismatch", listBase + `,"decisions_blocked_reason":"approver_idp_mismatch"}`, true},
		{"AccessRequestList", "not configured", listBase + `,"decisions_blocked_reason":"approver_idp_not_configured"}`, true},
		{"AccessRequestList", "person key", listBase + `,"decisions_blocked_reason":"person_key_missing"}`, true},
		{"AccessRequestList", "request-specific code", listBase + `,"decisions_blocked_reason":"self_decision_forbidden"}`, false},
	}
	schemas := map[string]*jsonschema.Schema{}
	for _, c := range cases {
		t.Run(c.schema+"/"+c.name, func(t *testing.T) {
			s, ok := schemas[c.schema]
			if !ok {
				s = compile(c.schema)
				schemas[c.schema] = s
			}
			inst, err := jsonschema.UnmarshalJSON(strings.NewReader(c.instance))
			if err != nil {
				t.Fatal(err)
			}
			err = s.Validate(inst)
			if c.valid && err != nil {
				t.Fatalf("want valid: %v", err)
			}
			if !c.valid && err == nil {
				t.Fatal("want invalid, got valid")
			}
		})
	}
	for _, name := range []string{"AccessRequestList", "Settings"} {
		sp, _ := doc.Components.Schemas.Get(name)
		if slices.Contains(sp.Schema().Required, "decisions_blocked_reason") ||
			slices.Contains(sp.Schema().Required, "access_approver_idp_id") {
			t.Errorf("%s: the new field must stay optional (additive change)", name)
		}
	}
}

// TestApproverIdpProblemCodesDocumented_FR_ADM_05: approve carries a 403
// example for each code of the rule, and approve and reject both name the
// codes, so the generated clients and the admin UI see them; deleting an
// identity provider documents the conflict with the setting.
func TestApproverIdpProblemCodesDocumented_FR_ADM_05(t *testing.T) {
	doc := loadModel(t, "openapi/admin.yaml")
	codes := []string{"approver_idp_not_configured", "approver_idp_mismatch"}

	approve, ok := doc.Paths.PathItems.Get("/access-requests/{id}:approve")
	if !ok || approve.Post == nil {
		t.Fatal("no POST /access-requests/{id}:approve")
	}
	r403, ok := approve.Post.Responses.Codes.Get("403")
	if !ok {
		t.Fatal("approve has no 403 response")
	}
	mt, ok := r403.Content.Get("application/problem+json")
	if !ok || mt.Examples == nil {
		t.Fatal("approve 403 has no named examples")
	}
	seen := map[string]bool{}
	for name, ex := range mt.Examples.FromOldest() {
		v, err := decodeNode(ex.Value)
		if err != nil {
			t.Fatalf("example %s: %v", name, err)
		}
		m, _ := v.(map[string]any)
		code, _ := m["code"].(string)
		if code != name {
			t.Errorf("approve 403 example %q carries code %q; name each example after its code", name, code)
		}
		if m["status"] == nil || m["type"] != "urn:zeroray:problem:forbidden" {
			t.Errorf("approve 403 example %q is not a forbidden problem: %v", name, m)
		}
		seen[code] = true
	}
	for _, c := range append(codes, "self_decision_forbidden") {
		if !seen[c] {
			t.Errorf("approve 403 has no example with code %s", c)
		}
	}

	reject, ok := doc.Paths.PathItems.Get("/access-requests/{id}:reject")
	if !ok || reject.Post == nil {
		t.Fatal("no POST /access-requests/{id}:reject")
	}
	for _, c := range codes {
		if !strings.Contains(approve.Post.Description, "`"+c+"`") {
			t.Errorf("approve description does not name %s", c)
		}
		if !strings.Contains(reject.Post.Description, "`"+c+"`") {
			t.Errorf("reject description does not name %s", c)
		}
		if !strings.Contains(r403.Description, "`"+c+"`") {
			t.Errorf("approve 403 description does not name %s", c)
		}
	}

	idp, ok := doc.Paths.PathItems.Get("/identity-providers/{id}")
	if !ok || idp.Delete == nil {
		t.Fatal("no DELETE /identity-providers/{id}")
	}
	if !strings.Contains(idp.Delete.Description, "access_approver_idp_id") {
		t.Error("deleteIdentityProvider does not document the conflict with Settings.policy.access_approver_idp_id")
	}
	if _, ok := idp.Delete.Responses.Codes.Get("409"); !ok {
		t.Error("deleteIdentityProvider has no 409 response")
	}
}
