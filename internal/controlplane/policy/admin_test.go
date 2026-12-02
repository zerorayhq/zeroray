package policy

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/contracts"
)

func docOf(t *testing.T, root string) adminapi.PolicyDocument {
	t.Helper()
	var d adminapi.PolicyDocument
	if err := json.Unmarshal([]byte(`{"schema":"zeroray.policy/v1","root":`+root+`}`), &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func create(t *testing.T, h *harness, name, kind, root string) adminapi.CreatePolicyResponseObject {
	t.Helper()
	r, err := h.svc.AdminHandlers().CreatePolicy(context.Background(), adminapi.CreatePolicyRequestObject{
		Body: &adminapi.PolicyCreate{Name: name, Kind: adminapi.PolicyCreateKind(kind), Document: docOf(t, root)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func problemDetail(r any) string {
	b, _ := json.Marshal(r)
	return string(b)
}

// TestSaveValidation: saving rejects schema violations, webhook rules until
// webhook endpoints exist, parameter values the schema cannot check,
// references to missing, disabled or non-sub-policies, cycles and depth
// above 8 (section 7.4 item 5, FR-POL-01, FR-POL-02, issue #109).
func TestSaveValidation(t *testing.T) {
	h := newHarness(t, nil)
	sub := h.createPolicy(t, "Sub", KindSubPolicy, groupRule("grp-ops"))
	pol := h.createPolicy(t, "Pol", KindPolicy, groupRule("grp-ops"))
	deep := groupRule("grp-ops")
	for range 8 {
		deep = `{"all":[` + deep + `]}`
	}
	for name, c := range map[string]struct{ root, want string }{
		"webhook rule":         {`{"rule":"webhook","endpoint":"0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a85"}`, `rule type \"webhook\"`},
		"cidr host bits":       {`{"rule":"ip_range","in":["10.0.0.1/8"]}`, `host bits`},
		"date range reversed":  {`{"rule":"date_range","from":"2026-12-31","to":"2026-01-01"}`, `from is after to`},
		"unknown time zone":    {`{"rule":"user","idp":"` + exIDP + `","in":["a"]}`, `unknown time zone`},
		"bad time":             {`{"rule":"time_period","days":["mon"],"from":"25:00","to":"26:00"}`, `validation_failed`},
		"schema violation":     {`{"rule":"group","in":["x"]}`, `validation_failed`},
		"unknown rule":         {`{"rule":"device","in":["x"]}`, `validation_failed`},
		"missing sub-policy":   {`{"ref":"0193a3e5-6c1e-7a40-9b6e-2f1c4d5effff"}`, `missing or disabled sub-policy`},
		"ref to a policy":      {`{"ref":"` + pol + `"}`, `missing or disabled sub-policy`},
		"depth 9":              {deep, `depth 9 exceeds 8`},
		"empty all (schema)":   {`{"all":[]}`, `validation_failed`},
		"bad ref id (schema)":  {`{"ref":"subpolicy-managed-browser"}`, `validation_failed`},
		"extra rule parameter": {`{"rule":"user","idp":"` + exIDP + `","in":["a"],"x":1}`, `validation_failed`},
	} {
		t.Run(name, func(t *testing.T) {
			root := c.root
			if name == "unknown time zone" {
				r := createDoc(t, h, "P "+name, KindPolicy, `{"schema":"zeroray.policy/v1","timezone":"Mars/Olympus","root":`+root+`}`)
				if _, ok := r.(adminapi.CreatePolicy422ApplicationProblemPlusJSONResponse); !ok || !strings.Contains(problemDetail(r), c.want) {
					t.Fatalf("got %T %s, want 422 with %q", r, problemDetail(r), c.want)
				}
				return
			}
			r := create(t, h, "P "+name, KindPolicy, root)
			bad, ok := r.(adminapi.CreatePolicy422ApplicationProblemPlusJSONResponse)
			if !ok {
				t.Fatalf("got %T %s, want 422", r, problemDetail(r))
			}
			if s := problemDetail(bad); !strings.Contains(s, c.want) {
				t.Fatalf("problem %s does not mention %q", s, c.want)
			}
		})
	}
	// A cycle: sub-policy A references B, then B is changed to reference A.
	a := h.createPolicy(t, "A", KindSubPolicy, `{"ref":"`+sub+`"}`)
	cur, _ := h.svc.AdminHandlers().GetPolicy(context.Background(), adminapi.GetPolicyRequestObject{Id: uuid.MustParse(sub)})
	etag := *cur.(adminapi.GetPolicy200JSONResponse).Body.Etag
	r, err := h.svc.AdminHandlers().UpdatePolicy(context.Background(), adminapi.UpdatePolicyRequestObject{
		Id: uuid.MustParse(sub), Params: adminapi.UpdatePolicyParams{IfMatch: etag},
		Body: &adminapi.PolicyUpdate{Document: ptr(docOf(t, `{"ref":"`+a+`"}`))},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := r.(adminapi.UpdatePolicy422ApplicationProblemPlusJSONResponse); !ok || !strings.Contains(problemDetail(r), "cycle") {
		t.Fatalf("cycle accepted: %s", problemDetail(r))
	}
	// Disabling a referenced sub-policy would invalidate A: rejected.
	r, _ = h.svc.AdminHandlers().UpdatePolicy(context.Background(), adminapi.UpdatePolicyRequestObject{
		Id: uuid.MustParse(sub), Params: adminapi.UpdatePolicyParams{IfMatch: etag}, Body: &adminapi.PolicyUpdate{Enabled: ptr(false)},
	})
	if _, ok := r.(adminapi.UpdatePolicy422ApplicationProblemPlusJSONResponse); !ok || !strings.Contains(problemDetail(r), "would become invalid") {
		t.Fatalf("disabling referenced sub-policy: %s", problemDetail(r))
	}
	// Duplicate names conflict.
	if r := create(t, h, "pol", KindPolicy, groupRule("x")); r == nil {
		t.Fatal("nil")
	} else if _, ok := r.(adminapi.CreatePolicy409ApplicationProblemPlusJSONResponse); !ok {
		t.Fatalf("duplicate name: %T", r)
	}
}

// identityStub reports one known identity provider.
type identityStub struct{}

func (identityStub) GetIdentityProvider(_ context.Context, id string) (adminapi.IdentityProvider, error) {
	if id == exIDP {
		return adminapi.IdentityProvider{}, nil
	}
	return adminapi.IdentityProvider{}, contracts.ErrNotFound
}

func (identityStub) ListIdentityProviders(context.Context, contracts.ListOptions) (contracts.Page[adminapi.IdentityProvider], error) {
	return contracts.Page[adminapi.IdentityProvider]{}, nil
}

func TestSaveRejectsUnknownIdentityProvider(t *testing.T) {
	h := newHarness(t, nil)
	h.svc.identities = identityStub{}
	if _, ok := create(t, h, "known", KindPolicy, groupRule("a")).(adminapi.CreatePolicy201JSONResponse); !ok {
		t.Fatal("known IdP rejected")
	}
	r := create(t, h, "unknown", KindPolicy, `{"rule":"group","idp":"0193a3e5-6c1e-7a40-9b6e-2f1c4d5e0000","in":["a"]}`)
	if _, ok := r.(adminapi.CreatePolicy422ApplicationProblemPlusJSONResponse); !ok {
		t.Fatalf("unknown IdP accepted: %T", r)
	}
}

// TestPolicyLifecycle covers versions, ETags, used_by, delete protection and
// the dry run (IF-1 policies resource, FR-POL-06).
func TestPolicyLifecycle(t *testing.T) {
	h := newHarness(t, nil)
	ctx := adminCtx
	hd := h.svc.AdminHandlers()
	sub := h.createPolicy(t, "Ops sub", KindSubPolicy, groupRule("grp-ops"))
	pid := h.createPolicy(t, "CRM", KindPolicy, `{"all":[{"ref":"`+sub+`"},`+userRule("alice")+`]}`)
	h.apps.put(app(exApp, "crm", pid))

	g, _ := hd.GetPolicy(ctx, adminapi.GetPolicyRequestObject{Id: uuid.MustParse(pid)})
	p := g.(adminapi.GetPolicy200JSONResponse).Body
	if *p.Version != 1 || p.UsedBy == nil || len(*p.UsedBy.Applications) != 1 || *p.UpdatedBy != "carol@example.org" {
		t.Fatalf("policy %+v", p)
	}
	gs, _ := hd.GetPolicy(ctx, adminapi.GetPolicyRequestObject{Id: uuid.MustParse(sub)})
	if u := gs.(adminapi.GetPolicy200JSONResponse).Body.UsedBy; len(*u.Policies) != 1 || (*u.Policies)[0].String() != pid {
		t.Fatalf("sub used_by %+v", u)
	}

	update := func(ifMatch string, body adminapi.PolicyUpdate) adminapi.UpdatePolicyResponseObject {
		r, err := hd.UpdatePolicy(ctx, adminapi.UpdatePolicyRequestObject{Id: uuid.MustParse(pid), Params: adminapi.UpdatePolicyParams{IfMatch: ifMatch}, Body: &body})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if _, ok := update("", adminapi.PolicyUpdate{Name: ptr("x")}).(adminapi.UpdatePolicy428ApplicationProblemPlusJSONResponse); !ok {
		t.Error("missing If-Match not 428")
	}
	if _, ok := update(`"r99"`, adminapi.PolicyUpdate{Name: ptr("x")}).(adminapi.UpdatePolicy412ApplicationProblemPlusJSONResponse); !ok {
		t.Error("stale If-Match not 412")
	}
	r := update(*p.Etag, adminapi.PolicyUpdate{Name: ptr("CRM access")})
	p = r.(adminapi.UpdatePolicy200JSONResponse).Body
	if *p.Version != 1 || p.Name != "CRM access" {
		t.Fatalf("rename changed version: %+v", p)
	}
	r = update(*p.Etag, adminapi.PolicyUpdate{Document: ptr(docOf(t, userRule("alice", "bob")))})
	p = r.(adminapi.UpdatePolicy200JSONResponse).Body
	if *p.Version != 2 {
		t.Fatalf("document change: version %d", *p.Version)
	}
	vl, _ := hd.ListPolicyVersions(ctx, adminapi.ListPolicyVersionsRequestObject{Id: uuid.MustParse(pid), Params: adminapi.ListPolicyVersionsParams{Limit: ptr(1)}})
	page := vl.(adminapi.ListPolicyVersions200JSONResponse)
	if len(page.Items) != 1 || page.Items[0].Version != 2 || page.NextCursor == nil {
		t.Fatalf("versions page %+v", page)
	}
	vl, _ = hd.ListPolicyVersions(ctx, adminapi.ListPolicyVersionsRequestObject{Id: uuid.MustParse(pid), Params: adminapi.ListPolicyVersionsParams{Cursor: page.NextCursor}})
	if page := vl.(adminapi.ListPolicyVersions200JSONResponse); len(page.Items) != 1 || page.Items[0].Version != 1 || page.NextCursor != nil {
		t.Fatalf("versions page 2 %+v", page)
	}
	if v, _ := hd.GetPolicyVersion(ctx, adminapi.GetPolicyVersionRequestObject{Id: uuid.MustParse(pid), Version: 1}); v == nil {
		t.Fatal("nil")
	} else if _, ok := v.(adminapi.GetPolicyVersion200JSONResponse); !ok {
		t.Fatalf("version 1: %T", v)
	}

	// Dry run: no audit, trace with the deciding node (FR-POL-06).
	ev, err := hd.EvaluatePolicy(ctx, adminapi.EvaluatePolicyRequestObject{Id: uuid.MustParse(pid), Body: &adminapi.EvaluationRequest{
		Subject: struct {
			Acr     *string             `json:"acr,omitempty"`
			Amr     *[]string           `json:"amr,omitempty"`
			Groups  *[]string           `json:"groups,omitempty"`
			IdpId   adminapi.ResourceId `json:"idp_id"`
			Subject string              `json:"subject"`
		}{IdpId: uuid.MustParse(exIDP), Subject: "carol"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	res := ev.(adminapi.EvaluatePolicy200JSONResponse)
	if res.Decision != adminapi.EvaluationResultDecisionDeny || res.Reason != adminapi.EvaluationResultReasonPolicyDenied ||
		*res.PolicyVersion != 2 || len(res.Trace) != 1 || *res.DecidingPath != "/root" {
		t.Fatalf("dry run %+v", res)
	}
	ev, _ = hd.EvaluatePolicy(ctx, adminapi.EvaluatePolicyRequestObject{Id: uuid.MustParse(pid), Body: &adminapi.EvaluationRequest{
		Subject: struct {
			Acr     *string             `json:"acr,omitempty"`
			Amr     *[]string           `json:"amr,omitempty"`
			Groups  *[]string           `json:"groups,omitempty"`
			IdpId   adminapi.ResourceId `json:"idp_id"`
			Subject string              `json:"subject"`
		}{IdpId: uuid.MustParse(exIDP), Subject: "bob"},
		Document: ptr(docOf(t, `{"any":[`+userRule("x")+`,{"rule":"country","in":["CZ"]}]}`)),
		Context: &struct {
			ClientHints *map[string]string `json:"client_hints,omitempty"`
			ClientIp    *string            `json:"client_ip,omitempty"`
			Country     *string            `json:"country,omitempty"`
			Time        *time.Time         `json:"time,omitempty"`
			UserAgent   *string            `json:"user_agent,omitempty"`
		}{Country: ptr("CZ")},
	}})
	if res := ev.(adminapi.EvaluatePolicy200JSONResponse); res.Decision != adminapi.EvaluationResultDecisionAllow ||
		res.Reason != adminapi.EvaluationResultReasonAllowed || res.PolicyVersion != nil {
		t.Fatalf("draft dry run %+v", res)
	}
	if len(h.audit.all()) != 0 {
		t.Error("dry run wrote audit entries")
	}

	// Delete is refused while referenced.
	gs, _ = hd.GetPolicy(ctx, adminapi.GetPolicyRequestObject{Id: uuid.MustParse(pid)})
	etag := *gs.(adminapi.GetPolicy200JSONResponse).Body.Etag
	dr, _ := hd.DeletePolicy(ctx, adminapi.DeletePolicyRequestObject{Id: uuid.MustParse(pid), Params: adminapi.DeletePolicyParams{IfMatch: etag}})
	if _, ok := dr.(adminapi.DeletePolicy409ApplicationProblemPlusJSONResponse); !ok {
		t.Fatalf("delete in use: %T", dr)
	}
	h.apps.put(app(exApp, "crm", ""))
	dr, _ = hd.DeletePolicy(ctx, adminapi.DeletePolicyRequestObject{Id: uuid.MustParse(pid), Params: adminapi.DeletePolicyParams{IfMatch: etag}})
	if _, ok := dr.(adminapi.DeletePolicy204Response); !ok {
		t.Fatalf("delete: %T %s", dr, problemDetail(dr))
	}
	if g, _ := hd.GetPolicy(ctx, adminapi.GetPolicyRequestObject{Id: uuid.MustParse(pid)}); g == nil {
		t.Fatal("nil")
	} else if _, ok := g.(adminapi.GetPolicy404ApplicationProblemPlusJSONResponse); !ok {
		t.Fatalf("after delete: %T", g)
	}

	// List with kind filter and pagination; PolicyReader.
	for i := range 3 {
		h.createPolicy(t, "extra "+string(rune('a'+i)), KindPolicy, groupRule("x"))
	}
	lr, _ := hd.ListPolicies(ctx, adminapi.ListPoliciesRequestObject{Params: adminapi.ListPoliciesParams{Limit: ptr(2), Kind: ptr(adminapi.ListPoliciesParamsKindPolicy)}})
	lp := lr.(adminapi.ListPolicies200JSONResponse)
	if len(lp.Items) != 2 || lp.NextCursor == nil {
		t.Fatalf("list page %+v", lp)
	}
	lr, _ = hd.ListPolicies(ctx, adminapi.ListPoliciesRequestObject{Params: adminapi.ListPoliciesParams{Cursor: lp.NextCursor, Kind: ptr(adminapi.ListPoliciesParamsKindPolicy)}})
	if lp := lr.(adminapi.ListPolicies200JSONResponse); len(lp.Items) != 1 || lp.NextCursor != nil {
		t.Fatalf("list page 2 %+v", lp)
	}
	if got, err := h.svc.GetPolicy(ctx, sub); err != nil || got.Name != "Ops sub" {
		t.Fatalf("PolicyReader: %v", err)
	}
}

// TestPolicyChangeCommitsWithRevocation: when the applications using a
// policy cannot be listed, the change is refused instead of committing
// without revocations; a committed change carries its revocations (FR-POL-07).
func TestPolicyChangeCommitsWithRevocation(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	hd := h.svc.AdminHandlers()
	pid := h.createPolicy(t, "CRM", KindPolicy, userRule("alice"))
	h.apps.put(app(exApp, "crm", pid))
	g, _ := hd.GetPolicy(ctx, adminapi.GetPolicyRequestObject{Id: uuid.MustParse(pid)})
	etag := *g.(adminapi.GetPolicy200JSONResponse).Body.Etag
	disable := adminapi.PolicyUpdate{Enabled: ptr(false)}

	h.apps.fail = errors.New("applications unavailable")
	if _, err := hd.UpdatePolicy(ctx, adminapi.UpdatePolicyRequestObject{Id: uuid.MustParse(pid), Params: adminapi.UpdatePolicyParams{IfMatch: etag}, Body: &disable}); err == nil {
		t.Fatal("update committed without the application list")
	}
	if p, _ := h.store.GetPolicy(ctx, pid); !p.Enabled {
		t.Fatal("policy disabled without revocation")
	}

	h.apps.fail = nil
	if _, err := hd.UpdatePolicy(ctx, adminapi.UpdatePolicyRequestObject{Id: uuid.MustParse(pid), Params: adminapi.UpdatePolicyParams{IfMatch: etag}, Body: &disable}); err != nil {
		t.Fatal(err)
	}
	act, _ := h.store.ActiveRevocations(ctx, h.clock.Now())
	if len(act) != 1 || act[0].Kind != TargetApplication || act[0].Target != exApp {
		t.Fatalf("revocations %+v", act)
	}
}

// createDoc stores a full document (with optional timezone).
func createDoc(t *testing.T, h *harness, name, kind, document string) adminapi.CreatePolicyResponseObject {
	t.Helper()
	var doc adminapi.PolicyDocument
	if err := json.Unmarshal([]byte(document), &doc); err != nil {
		t.Fatal(err)
	}
	r, err := h.svc.AdminHandlers().CreatePolicy(context.Background(), adminapi.CreatePolicyRequestObject{
		Body: &adminapi.PolicyCreate{Name: name, Kind: adminapi.PolicyCreateKind(kind), Document: doc},
	})
	if err != nil {
		t.Fatal(err)
	}
	return r
}
