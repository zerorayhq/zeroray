package sim

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
)

func problem(status int, name, title string) fakes.RESTResponse {
	return fakes.RESTResponse{
		Status:      status,
		ContentType: "application/problem+json",
		Body: map[string]any{
			"type":   "urn:zeroray:problem:" + strings.ReplaceAll(name, "_", "-"),
			"title":  title,
			"status": status,
			"code":   name,
		},
	}
}

func ok(status int, body any, etag *string) fakes.RESTResponse {
	r := fakes.RESTResponse{Status: status, Body: body}
	if etag != nil {
		r.Header = http.Header{"ETag": {*etag}}
	}
	return r
}

func newETag() *string { return ptr(`"` + randHex(8) + `"`) }

// authorized checks the API token on top of the fake's presence check.
func (s *System) authorized(r *fakes.RESTRequest) bool {
	return r.Header.Get("Authorization") == "Bearer "+s.token
}

func (s *System) programAdmin() {
	guard := func(h fakes.RESTHandler) fakes.RESTHandler {
		return func(r *fakes.RESTRequest) fakes.RESTResponse {
			if !s.authorized(r) {
				return problem(http.StatusUnauthorized, "unauthenticated", "Authentication required")
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			return h(r)
		}
	}
	a := s.admin
	a.On("createRayGroup", guard(func(r *fakes.RESTRequest) fakes.RESTResponse {
		var in adminapi.RayGroupCreate
		if err := r.Decode(&in); err != nil {
			return problem(http.StatusBadRequest, "invalid_body", "Invalid body")
		}
		now := time.Now().UTC()
		g := &adminapi.RayGroup{Id: ptr(mustV7()), Name: in.Name, Description: in.Description,
			CreatedAt: &now, UpdatedAt: &now, Etag: newETag(), RayCount: ptr(0), OnlineCount: ptr(0), ApplicationCount: ptr(0)}
		s.groups[*g.Id] = g
		s.configChanged()
		return ok(http.StatusCreated, *g, g.Etag)
	}))
	a.On("createEnrollmentToken", guard(func(r *fakes.RESTRequest) fakes.RESTResponse {
		var in adminapi.EnrollmentTokenCreate
		if err := r.Decode(&in); err != nil {
			return problem(http.StatusBadRequest, "invalid_body", "Invalid body")
		}
		if in.RayGroupId == nil || s.groups[*in.RayGroupId] == nil {
			return problem(http.StatusUnprocessableEntity, "validation_failed", "Unknown ray group")
		}
		ttl := 24 * time.Hour
		if in.ExpiresInSeconds != nil {
			ttl = time.Duration(*in.ExpiresInSeconds) * time.Second
		}
		now := time.Now().UTC()
		tok := &enrollToken{value: "oset_" + randHex(24)}
		tok.EnrollmentToken = adminapi.EnrollmentToken{Id: ptr(mustV7()), Kind: adminapi.EnrollmentTokenKindRay,
			RayGroupId: in.RayGroupId, CreatedAt: &now, CreatedBy: ptr("e2e-sim-token"), ExpiresAt: ptr(now.Add(ttl)), Description: in.Description,
			State: ptr(adminapi.EnrollmentTokenStateActive)}
		s.tokens[tok.value] = tok
		s.tokensByID[*tok.Id] = tok
		issued := adminapi.EnrollmentTokenIssued{Id: tok.Id, Kind: adminapi.EnrollmentTokenIssuedKindRay,
			RayGroupId: tok.RayGroupId, CreatedAt: tok.CreatedAt, CreatedBy: tok.CreatedBy, ExpiresAt: tok.ExpiresAt,
			State: ptr(adminapi.EnrollmentTokenIssuedStateActive), Token: tok.value}
		return ok(http.StatusCreated, issued, nil)
	}))
	a.On("getEnrollmentToken", guard(func(r *fakes.RESTRequest) fakes.RESTResponse {
		id, err := uuid.Parse(r.PathParams["id"])
		tok := s.tokensByID[id]
		if err != nil || tok == nil {
			return problem(http.StatusNotFound, "not_found", "Not found")
		}
		return ok(http.StatusOK, tok.EnrollmentToken, nil)
	}))
	a.On("listRays", guard(func(r *fakes.RESTRequest) fakes.RESTResponse {
		items := []adminapi.Ray{}
		group := r.Query.Get("ray_group_id")
		for _, c := range s.rays {
			if group == "" || c.RayGroupId.String() == group {
				items = append(items, *c)
			}
		}
		return ok(http.StatusOK, adminapi.RayList{Items: items}, nil)
	}))
	a.On("getRay", guard(func(r *fakes.RESTRequest) fakes.RESTResponse {
		id, err := uuid.Parse(r.PathParams["id"])
		c := s.rays[id]
		if err != nil || c == nil {
			return problem(http.StatusNotFound, "not_found", "Not found")
		}
		return ok(http.StatusOK, *c, c.Etag)
	}))
	a.On("createApplication", guard(func(r *fakes.RESTRequest) fakes.RESTResponse {
		var in adminapi.ApplicationCreate
		if err := r.Decode(&in); err != nil {
			return problem(http.StatusBadRequest, "invalid_body", "Invalid body")
		}
		if s.groups[in.RayGroupId] == nil {
			return problem(http.StatusUnprocessableEntity, "validation_failed", "Unknown ray group")
		}
		for _, other := range s.apps {
			if other.Slug == in.Slug {
				return problem(http.StatusConflict, "conflict", "Slug in use")
			}
		}
		var app adminapi.Application
		// Application and ApplicationCreate share their JSON shape apart from
		// write-only secrets, which HTTP applications do not have.
		b, _ := json.Marshal(in)
		_ = json.Unmarshal(b, &app)
		now := time.Now().UTC()
		app.Id, app.CreatedAt, app.UpdatedAt, app.Etag = ptr(mustV7()), &now, &now, newETag()
		app.Enabled = in.Enabled == nil || *in.Enabled
		app.Hostname = ptr(in.Slug + "." + AppDomain)
		app.PolicyId = nil
		app.Remote = nil
		s.apps[*app.Id] = &app
		s.configChanged()
		return ok(http.StatusCreated, app, app.Etag)
	}))
	a.On("getApplication", guard(func(r *fakes.RESTRequest) fakes.RESTResponse {
		id, err := uuid.Parse(r.PathParams["id"])
		app := s.apps[id]
		if err != nil || app == nil {
			return problem(http.StatusNotFound, "not_found", "Not found")
		}
		return ok(http.StatusOK, *app, app.Etag)
	}))
	a.On("assignApplicationPolicy", guard(func(r *fakes.RESTRequest) fakes.RESTResponse {
		id, err := uuid.Parse(r.PathParams["id"])
		app := s.apps[id]
		if err != nil || app == nil {
			return problem(http.StatusNotFound, "not_found", "Not found")
		}
		if r.Header.Get("If-Match") != *app.Etag {
			return problem(http.StatusPreconditionFailed, "precondition_failed", "Stale ETag")
		}
		var in adminapi.PolicyAssignment
		if err := r.Decode(&in); err != nil {
			return problem(http.StatusBadRequest, "invalid_body", "Invalid body")
		}
		if in.PolicyId != nil && s.policies[*in.PolicyId] == nil {
			return problem(http.StatusUnprocessableEntity, "validation_failed", "Unknown policy")
		}
		app.PolicyId, app.Etag = in.PolicyId, newETag()
		return ok(http.StatusOK, *app, app.Etag)
	}))
	a.On("createPolicy", guard(func(r *fakes.RESTRequest) fakes.RESTResponse {
		var in adminapi.PolicyCreate
		if err := r.Decode(&in); err != nil {
			return problem(http.StatusBadRequest, "invalid_body", "Invalid body")
		}
		now := time.Now().UTC()
		p := &adminapi.Policy{Id: ptr(mustV7()), Name: in.Name, Description: in.Description, Document: in.Document,
			Enabled: in.Enabled == nil || *in.Enabled, Kind: adminapi.PolicyKind(in.Kind), Version: ptr(1),
			CreatedAt: &now, UpdatedAt: &now, Etag: newETag()}
		s.policies[*p.Id] = p
		return ok(http.StatusCreated, *p, p.Etag)
	}))
	a.On("getSession", guard(func(r *fakes.RESTRequest) fakes.RESTResponse {
		id, err := uuid.Parse(r.PathParams["id"])
		sess := s.sessByID[id]
		if err != nil || sess == nil {
			return problem(http.StatusNotFound, "not_found", "Not found")
		}
		out := adminapi.Session{Id: sess.id, IdpId: s.idpID, CreatedAt: sess.created, LastSeenAt: time.Now().UTC(),
			ExpiresAt: sess.created.Add(10 * time.Hour), Amr: ptr(append([]string(nil), simAMR...)),
			User: adminapi.UserRef{Id: sess.user.id, IdpId: s.idpID, Subject: sess.user.subject, DisplayName: ptr(sess.user.name)}}
		if sess.ended {
			out.EndedAt = ptr(time.Now().UTC())
			out.EndedReason = ptr(adminapi.SessionEndedReasonLogout)
		}
		return ok(http.StatusOK, out, nil)
	}))
	a.On("listAuditEvents", guard(func(r *fakes.RESTRequest) fakes.RESTResponse {
		q := r.Query
		items := []adminapi.AuditEvent{}
		for i := len(s.audit) - 1; i >= 0; i-- { // newest first
			e := s.audit[i]
			if v := q.Get("class"); v != "" && string(e.Class) != v {
				continue
			}
			if v := q.Get("action"); v != "" && e.Action != v {
				continue
			}
			if v := q.Get("session_id"); v != "" && (e.SessionId == nil || e.SessionId.String() != v) {
				continue
			}
			if v := q.Get("target_id"); v != "" && (e.Target == nil || (*e.Target)["id"] != v) {
				continue
			}
			items = append(items, e)
		}
		return ok(http.StatusOK, adminapi.AuditEventList{Items: items}, nil)
	}))
}

// auditAccess appends an IF-8 event to the hash chain. Callers hold s.mu.
func (s *System) appendAudit(class adminapi.AuditEventClass, action, outcome string, sess *session,
	target map[string]any, details map[string]any) {
	e := adminapi.AuditEvent{
		Id: mustV7(), Time: time.Now().UTC(), Class: class, Action: action, Outcome: outcome,
		Component: ptr("controlplane"), Target: &target, PrevHash: ptr(s.lastHash),
	}
	if details != nil {
		e.Details = &details
	}
	if sess != nil {
		e.SessionId = &sess.id
		e.Actor = &map[string]any{"type": "user", "id": sess.user.id.String(), "name": sess.user.name, "idp": s.idpID.String()}
	}
	b, _ := json.Marshal(e)
	sum := sha256.Sum256(append([]byte(s.lastHash), b...))
	e.Hash = hex.EncodeToString(sum[:])
	s.lastHash = e.Hash
	s.audit = append(s.audit, e)
}
