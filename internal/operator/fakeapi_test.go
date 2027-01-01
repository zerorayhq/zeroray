package operator

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
)

// Test tokens; not secrets.
const (
	sysToken    = "test-system-administrator-token"
	policyToken = "test-policy-administrator-token"
)

// fakeAdmin is a stateful Admin API on top of the contract fake
// (internal/contracts/fakes), which validates every request and response
// against admin.yaml. It keeps applications, policies and ray groups with
// ETags, enforces If-Match, the roles of section 5.9 per token, the
// managed_by filters and the merge patch rules of ADR-0075 and ADR-0085.
type fakeAdmin struct {
	*fakes.REST
	t *testing.T

	mu    sync.Mutex
	store map[string]map[string]object
	seq   int
	// ignoreFilters makes list operations ignore managed_by_* (a server
	// older than admin.yaml 1.1.0).
	ignoreFilters bool
	// dropMarker makes writes discard managed_by (no #312).
	dropMarker bool
	// beforeUpdate runs before an update or assignment is applied.
	beforeUpdate func(coll, id string)
	// beforeDelete runs before a delete is applied.
	beforeDelete func(coll, id string)
	// deleteConflict answers DELETE with 409.
	deleteConflict bool
	// patches records the merge patch bodies by collection.
	patches map[string][]object
	// expires is the token expiry reported by GET /me.
	expires *time.Time
	// tokenValues are the issued enrollment tokens by token ID.
	tokenValues map[string]string
	// revoked lists the revoked ray IDs in order.
	revoked []string
	// now is the fake's clock for enrollment tokens; nil is time.Now.
	now func() time.Time
	// caFingerprints are the ca_fingerprints of new enrollment tokens
	// (ADR-0094); nil omits the field, as a control plane before it does.
	caFingerprints []any
	// mutate, when set, changes a JSON response body after the fake's
	// contract check, on its way to the operator (responses the fake would
	// refuse to send).
	mutate func(r *http.Request, body object)
}

func startFakeAdmin(t *testing.T) *fakeAdmin {
	t.Helper()
	f := &fakeAdmin{REST: fakes.StartAdminAPI(t), t: t, store: map[string]map[string]object{
		collApplications: {}, collPolicies: {}, collRayGroups: {}, collTokens: {}, collRays: {},
	}, patches: map[string][]object{}, tokenValues: map[string]string{}}
	f.registerRays()
	for coll, ops := range map[string][5]string{
		collApplications: {"listApplications", "getApplication", "createApplication", "updateApplication", "deleteApplication"},
		collPolicies:     {"listPolicies", "getPolicy", "createPolicy", "updatePolicy", "deletePolicy"},
		collRayGroups:    {"listRayGroups", "getRayGroup", "createRayGroup", "updateRayGroup", "deleteRayGroup"},
	} {
		f.On(ops[0], f.list(coll))
		f.On(ops[1], f.get(coll))
		f.On(ops[2], f.create(coll))
		f.On(ops[3], f.update(coll))
		f.On(ops[4], f.del(coll))
	}
	f.On("assignApplicationPolicy", f.assign)
	f.On("getCurrentPrincipal", func(r *fakes.RESTRequest) fakes.RESTResponse {
		role, ok := roleOf(r)
		if !ok {
			return problemResp(401, "unauthenticated")
		}
		p := object{"type": "api_token", "id": newID(), "roles": []string{string(role)}, "csrf_token": nil}
		if f.expires != nil {
			p["session_expires_at"] = f.expires.UTC().Format(time.RFC3339)
		}
		return fakes.RESTResponse{Status: 200, Body: p}
	})
	return f
}

func newID() string { return uuid.Must(uuid.NewV7()).String() }

func roleOf(r *fakes.RESTRequest) (Role, bool) {
	switch strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ") {
	case sysToken:
		return RoleSystemAdministrator, true
	case policyToken:
		return RolePolicyAdministrator, true
	}
	return "", false
}

func problemResp(status int, typ string) fakes.RESTResponse {
	return fakes.RESTResponse{Status: status, Body: object{
		"type": "urn:zeroray:problem:" + typ, "title": typ, "status": status, "code": strings.ReplaceAll(typ, "-", "_"),
	}}
}

// writer is the role that may write a collection (section 5.9).
func writer(coll string) Role {
	if coll == collPolicies {
		return RolePolicyAdministrator
	}
	return RoleSystemAdministrator
}

func (f *fakeAdmin) authorize(r *fakes.RESTRequest, need Role) *fakes.RESTResponse {
	role, ok := roleOf(r)
	if !ok {
		p := problemResp(401, "unauthenticated")
		return &p
	}
	if need != "" && role != need {
		p := problemResp(403, "forbidden")
		return &p
	}
	return nil
}

func decodeObj(raw []byte) object {
	var o object
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	_ = dec.Decode(&o)
	return o
}

func clone(o object) object { c, _ := toObject(o); return c }

func (f *fakeAdmin) bump(o object) string {
	f.seq++
	e := fmt.Sprintf(`"%d"`, f.seq)
	o["etag"] = e
	o["updated_at"] = time.Now().UTC().Format(time.RFC3339)
	return e
}

func (f *fakeAdmin) respond(status int, o object) fakes.RESTResponse {
	h := http.Header{}
	h.Set("ETag", o["etag"].(string))
	if status == 201 {
		h.Set("Location", "https://admin.example.com/api/admin/v1/x/"+o["id"].(string))
	}
	return fakes.RESTResponse{Status: status, Header: h, Body: clone(o)}
}

// writeOnly converts write-only members into their *_set flags.
func writeOnly(o object) {
	cred, ok := getPath(o, "remote.credentials")
	if !ok {
		return
	}
	c, _ := cred.(object)
	if c == nil {
		return
	}
	if _, ok := c["password"]; ok {
		delete(c, "password")
		c["password_set"] = true
	}
	if _, ok := c["private_key_pem"]; ok {
		delete(c, "private_key_pem")
		c["private_key_set"] = true
	}
	delete(c, "private_key_passphrase")
}

func (f *fakeAdmin) list(coll string) fakes.RESTHandler {
	return func(r *fakes.RESTRequest) fakes.RESTResponse {
		if p := f.authorize(r, ""); p != nil {
			return *p
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		tool, id := r.Query.Get("managed_by_tool"), r.Query.Get("managed_by_id")
		ids := make([]string, 0)
		for k := range f.store[coll] {
			ids = append(ids, k)
		}
		sort.Strings(ids)
		items := []any{}
		for _, k := range ids {
			o := f.store[coll][k]
			mt, mid, _ := markerOf(o)
			if !f.ignoreFilters && ((tool != "" && mt != tool) || (id != "" && mid != id)) {
				continue
			}
			items = append(items, clone(o))
		}
		return fakes.RESTResponse{Status: 200, Body: object{"items": items, "next_cursor": nil}}
	}
}

func (f *fakeAdmin) get(coll string) fakes.RESTHandler {
	return func(r *fakes.RESTRequest) fakes.RESTResponse {
		if p := f.authorize(r, ""); p != nil {
			return *p
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		o, ok := f.store[coll][r.PathParams["id"]]
		if !ok {
			return problemResp(404, "not-found")
		}
		return f.respond(200, o)
	}
}

func (f *fakeAdmin) create(coll string) fakes.RESTHandler {
	return func(r *fakes.RESTRequest) fakes.RESTResponse {
		if p := f.authorize(r, writer(coll)); p != nil {
			return *p
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		o := decodeObj(r.Body)
		if f.dropMarker {
			delete(o, "managed_by")
		}
		if coll == collApplications {
			// Slugs are unique per installation (FR-ACC-02).
			for _, x := range f.store[coll] {
				if strings.EqualFold(x["slug"].(string), o["slug"].(string)) {
					return problemResp(409, "conflict")
				}
			}
		}
		if coll != collApplications {
			for _, x := range f.store[coll] {
				if strings.EqualFold(x["name"].(string), o["name"].(string)) {
					return problemResp(409, "conflict")
				}
			}
		}
		id := newID()
		o["id"] = id
		o["created_at"] = time.Now().UTC().Format(time.RFC3339)
		switch coll {
		case collApplications:
			o["hostname"] = o["slug"].(string) + ".access.example.com"
			o["policy_id"] = nil
			if _, ok := o["enabled"]; !ok {
				o["enabled"] = true
			}
			writeOnly(o)
		case collPolicies:
			o["version"] = json.Number("1")
			if _, ok := o["enabled"]; !ok {
				o["enabled"] = true
			}
		case collRayGroups:
			o["ray_count"], o["online_count"], o["application_count"] = json.Number("0"), json.Number("0"), json.Number("0")
		}
		f.bump(o)
		f.store[coll][id] = o
		return f.respond(201, o)
	}
}

// mergePatch applies RFC 7396; managed_by and document are replaced whole.
func mergePatch(dst, patch object, top bool) {
	for k, v := range patch {
		if v == nil {
			delete(dst, k)
			continue
		}
		pv, isObj := v.(object)
		if !isObj || (top && (k == "managed_by" || k == "document")) {
			dst[k] = v
			continue
		}
		dv, ok := dst[k].(object)
		if !ok {
			dv = object{}
		}
		mergePatch(dv, pv, false)
		dst[k] = dv
	}
}

func (f *fakeAdmin) update(coll string) fakes.RESTHandler {
	return func(r *fakes.RESTRequest) fakes.RESTResponse {
		if p := f.authorize(r, writer(coll)); p != nil {
			return *p
		}
		id := r.PathParams["id"]
		if f.beforeUpdate != nil {
			f.beforeUpdate(coll, id)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		o, ok := f.store[coll][id]
		if !ok {
			return problemResp(404, "not-found")
		}
		if r.Header.Get("If-Match") != o["etag"] {
			return problemResp(412, "precondition-failed")
		}
		patch := decodeObj(r.Body)
		f.patches[coll] = append(f.patches[coll], clone(patch))
		if f.dropMarker {
			delete(patch, "managed_by")
		}
		oldDoc := o["document"]
		mergePatch(o, patch, true)
		writeOnly(o)
		if coll == collPolicies && !jsonEqual(oldDoc, o["document"]) {
			n, _ := o["version"].(json.Number).Int64()
			o["version"] = json.Number(fmt.Sprint(n + 1))
		}
		f.bump(o)
		return f.respond(200, o)
	}
}

func (f *fakeAdmin) del(coll string) fakes.RESTHandler {
	return func(r *fakes.RESTRequest) fakes.RESTResponse {
		if p := f.authorize(r, writer(coll)); p != nil {
			return *p
		}
		id := r.PathParams["id"]
		if f.beforeDelete != nil {
			f.beforeDelete(coll, id)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		o, ok := f.store[coll][id]
		if !ok {
			return problemResp(404, "not-found")
		}
		if r.Header.Get("If-Match") != o["etag"] {
			return problemResp(412, "precondition-failed")
		}
		if f.deleteConflict {
			return problemResp(409, "conflict")
		}
		if coll == collRayGroups {
			for _, ray := range f.store[collRays] {
				if ray["ray_group_id"] == id {
					return problemResp(409, "conflict")
				}
			}
		}
		delete(f.store[coll], id)
		return fakes.RESTResponse{Status: 204}
	}
}

func (f *fakeAdmin) assign(r *fakes.RESTRequest) fakes.RESTResponse {
	if p := f.authorize(r, RolePolicyAdministrator); p != nil {
		return *p
	}
	id := r.PathParams["id"]
	if f.beforeUpdate != nil {
		f.beforeUpdate(collApplications, id)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	o, ok := f.store[collApplications][id]
	if !ok {
		return problemResp(404, "not-found")
	}
	if r.Header.Get("If-Match") != o["etag"] {
		return problemResp(412, "precondition-failed")
	}
	body := decodeObj(r.Body)
	o["policy_id"] = body["policy_id"]
	f.bump(o)
	return f.respond(200, o)
}

// put stores a resource as if written by someone else; it returns its ID.
func (f *fakeAdmin) put(coll string, o object) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := newID()
	o["id"] = id
	o["created_at"] = time.Now().UTC().Format(time.RFC3339)
	switch coll {
	case collRayGroups:
		o["ray_count"], o["online_count"], o["application_count"] = json.Number("0"), json.Number("0"), json.Number("0")
	case collPolicies:
		o["version"] = json.Number("1")
	case collApplications:
		o["hostname"] = o["slug"].(string) + ".access.example.com"
		if _, ok := o["policy_id"]; !ok {
			o["policy_id"] = nil
		}
	}
	f.bump(o)
	f.store[coll][id] = clone(o)
	return id
}

// edit changes a stored resource as if through the admin UI.
func (f *fakeAdmin) edit(coll, id string, fn func(object)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	o := f.store[coll][id]
	fn(o)
	f.bump(o)
}

func (f *fakeAdmin) obj(coll, id string) object {
	f.mu.Lock()
	defer f.mu.Unlock()
	o, ok := f.store[coll][id]
	if !ok {
		return nil
	}
	return clone(o)
}

func (f *fakeAdmin) count(coll string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.store[coll])
}

// writes counts the write calls (create, update, delete, assign).
func (f *fakeAdmin) writes() int {
	n := 0
	for _, c := range f.Calls() {
		if c.Request.Method != http.MethodGet {
			n++
		}
	}
	return n
}

// checkCalls fails the test on any request that violated the contract.
func (f *fakeAdmin) checkCalls(t *testing.T) {
	t.Helper()
	for _, c := range f.Calls() {
		if len(c.Invalid) > 0 {
			t.Errorf("invalid request %s %s: %v", c.Request.Method, c.Request.Path, c.Invalid)
		}
		// DELETE /enrollment-tokens/{id} has no If-Match in admin.yaml.
		if c.Request.Method != http.MethodGet && c.Request.Method != http.MethodPost && c.Request.Header.Get("If-Match") == "" &&
			c.Operation != "deleteEnrollmentToken" {
			t.Errorf("%s %s without If-Match", c.Request.Method, c.Request.Path)
		}
		if c.Request.Header.Get("Cookie") != "" {
			t.Errorf("%s %s sent a cookie", c.Request.Method, c.Request.Path)
		}
	}
}
