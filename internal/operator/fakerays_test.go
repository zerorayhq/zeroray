package operator

import (
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
)

// Collections of the fake that the operator reads and writes for in-cluster
// rays (ADR-0085 decision 3.4).
const (
	collTokens = "enrollment-tokens"
	collRays   = "rays"
)

// registerRays adds ray enrollment tokens and rays to the fake Admin API:
// single-use tokens with state, used_by and expires_at, rays with revoke
// and delete (409 unless revoked), both only for the System Administrator
// (section 5.9). Tokens are used through enroll, as a ray would.
func (f *fakeAdmin) registerRays() {
	f.On("createEnrollmentToken", func(r *fakes.RESTRequest) fakes.RESTResponse {
		if p := f.authorize(r, RoleSystemAdministrator); p != nil {
			return *p
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		body := decodeObj(r.Body)
		gid, _ := body["ray_group_id"].(string)
		if _, ok := f.store[collRayGroups][gid]; !ok {
			return problemResp(422, "validation-failed")
		}
		secs, _ := body["expires_in_seconds"].(json.Number).Int64()
		if secs > 86400 {
			return problemResp(422, "validation-failed")
		}
		f.seq++
		id := newID()
		now := f.clock()
		o := object{"id": id, "kind": "ray", "ray_group_id": gid, "description": body["description"],
			"expires_at": now.Add(time.Duration(secs) * time.Second).UTC().Format(time.RFC3339),
			"state":      "active", "use_count": json.Number("0"), "used_at": nil, "used_by": nil,
			"created_at": now.UTC().Format(time.RFC3339), "created_by": "operator"}
		if f.caFingerprints != nil {
			o["ca_fingerprints"] = append([]any{}, f.caFingerprints...)
		}
		f.store[collTokens][id] = o
		f.tokenValues[id] = fmt.Sprintf("zrt_test_%032d", f.seq)
		resp := clone(o)
		resp["token"] = f.tokenValues[id]
		return fakes.RESTResponse{Status: 201, Header: map[string][]string{"Location": {"https://admin.example.com/api/admin/v1/enrollment-tokens/" + id}}, Body: resp}
	})
	f.On("listEnrollmentTokens", func(r *fakes.RESTRequest) fakes.RESTResponse {
		if p := f.authorize(r, ""); p != nil {
			return *p
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.listWhere(collTokens, func(o object) bool {
			g := r.Query.Get("ray_group_id")
			return (g == "" || o["ray_group_id"] == g) && (r.Query.Get("kind") == "" || o["kind"] == r.Query.Get("kind"))
		})
	})
	f.On("deleteEnrollmentToken", func(r *fakes.RESTRequest) fakes.RESTResponse {
		if p := f.authorize(r, RoleSystemAdministrator); p != nil {
			return *p
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		o, ok := f.store[collTokens][r.PathParams["id"]]
		if !ok {
			return problemResp(404, "not-found")
		}
		if o["state"] == "used" {
			return problemResp(409, "token-used")
		}
		o["state"] = "revoked"
		return fakes.RESTResponse{Status: 204}
	})
	f.On("listRays", func(r *fakes.RESTRequest) fakes.RESTResponse {
		if p := f.authorize(r, ""); p != nil {
			return *p
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.listWhere(collRays, func(o object) bool {
			g := r.Query.Get("ray_group_id")
			return g == "" || o["ray_group_id"] == g
		})
	})
	f.On("getRay", f.get(collRays))
	f.On("revokeRay", func(r *fakes.RESTRequest) fakes.RESTResponse {
		if p := f.authorize(r, RoleSystemAdministrator); p != nil {
			return *p
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		o, ok := f.store[collRays][r.PathParams["id"]]
		if !ok {
			return problemResp(404, "not-found")
		}
		if m := r.Header.Get("If-Match"); m != "" && m != o["etag"] {
			return problemResp(412, "precondition-failed")
		}
		body := decodeObj(r.Body)
		o["state"], o["revoked_at"], o["revocation_reason"] = "revoked", f.clock().UTC().Format(time.RFC3339), body["reason"]
		f.revoked = append(f.revoked, r.PathParams["id"])
		f.bump(o)
		return f.respond(200, o)
	})
	f.On("deleteRay", func(r *fakes.RESTRequest) fakes.RESTResponse {
		if p := f.authorize(r, RoleSystemAdministrator); p != nil {
			return *p
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		o, ok := f.store[collRays][r.PathParams["id"]]
		if !ok {
			return problemResp(404, "not-found")
		}
		if r.Header.Get("If-Match") != o["etag"] {
			return problemResp(412, "precondition-failed")
		}
		if o["state"] != "revoked" {
			return problemResp(409, "conflict")
		}
		delete(f.store[collRays], r.PathParams["id"])
		return fakes.RESTResponse{Status: 204}
	})
}

func (f *fakeAdmin) clock() time.Time {
	if f.now != nil {
		return f.now()
	}
	return time.Now()
}

func (f *fakeAdmin) listWhere(coll string, keep func(object) bool) fakes.RESTResponse {
	ids := make([]string, 0, len(f.store[coll]))
	for id := range f.store[coll] {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	items := []any{}
	for _, id := range ids {
		if o := f.store[coll][id]; keep(o) {
			items = append(items, clone(o))
		}
	}
	return fakes.RESTResponse{Status: 200, Body: object{"items": items, "next_cursor": nil}}
}

// enroll uses a token as a ray with this host name would (IF-4 enroll):
// the token becomes used, used_by names a new online ray of the token's
// group. It returns the ray ID.
func (f *fakeAdmin) enroll(tokenValue, hostname string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	for id, v := range f.tokenValues {
		tok := f.store[collTokens][id]
		if v != tokenValue || tok["state"] != "active" {
			continue
		}
		rayID := newID()
		now := f.clock().UTC().Format(time.RFC3339)
		ray := object{"id": rayID, "ray_group_id": tok["ray_group_id"], "name": hostname, "hostname": hostname,
			"version": "1.0.0", "state": "online", "enrolled_at": now, "created_at": now, "last_seen_at": now,
			"open_streams": json.Number("0"), "tunnels": []any{}, "revoked_at": nil, "revocation_reason": nil}
		f.bump(ray)
		f.store[collRays][rayID] = ray
		tok["state"], tok["used_by"], tok["used_at"], tok["use_count"] = "used", rayID, now, json.Number("1")
		return rayID
	}
	f.t.Fatalf("no active token %q to enroll with", "<redacted>")
	return ""
}

// rayState sets the state of a ray (online, offline, revoked).
func (f *fakeAdmin) setRayState(id, state string) {
	f.edit(collRays, id, func(o object) { o["state"] = state })
}
