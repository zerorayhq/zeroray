package policy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/adminaudit"
	"github.com/zerorayhq/zeroray/internal/platform/mergepatch"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
	"github.com/zerorayhq/zeroray/internal/policy"
)

var _ contracts.PoliciesHandlers = policiesHandlers{}
var _ contracts.PolicyReader = (*Service)(nil)

func ptr[T any](v T) *T { return &v }

// optID returns the canonical text of an optional resource ID, or "".
func optID(u *adminapi.ResourceId) string {
	if u == nil {
		return ""
	}
	return u.String()
}

// apiID converts a canonical ID to the generated type.
func apiID(s string) adminapi.ResourceId { return uuid.MustParse(s) }

func apiIDs(ss []string) []adminapi.ResourceId {
	out := make([]adminapi.ResourceId, len(ss))
	for i, s := range ss {
		out[i] = apiID(s)
	}
	return out
}

func etagOf(revision int) string { return fmt.Sprintf(`"r%d"`, revision) }

func prob(status int, typ, title, code, detail string, fields fieldErrors) adminapi.Problem {
	p := adminapi.Problem{Status: status, Type: problem.TypeBase + typ, Title: title, Code: &code, Detail: &detail}
	if len(fields) > 0 {
		errs := make([]struct {
			Detail  string `json:"detail"`
			Pointer string `json:"pointer"`
		}, len(fields))
		for i, f := range fields {
			errs[i].Detail, errs[i].Pointer = f.Detail, f.Pointer
		}
		p.Errors = &errs
	}
	return p
}

func notFound(id string) adminapi.Problem {
	return prob(404, "not-found", "Not found", "not_found", "Policy "+id+" does not exist.", nil)
}

func validationFailed(fields fieldErrors) adminapi.Problem {
	return prob(422, "validation-failed", "Validation failed", "validation_failed", "The policy is not valid.", fields)
}

func preconditionFailed() adminapi.Problem {
	return prob(412, "precondition-failed", "Precondition failed", "etag_mismatch",
		"The resource changed since it was read; fetch it again and retry.", nil)
}

func preconditionRequired() adminapi.Problem {
	return prob(428, "precondition-required", "Precondition required", "if_match_required",
		"This operation requires an If-Match header.", nil)
}

func conflict(code, detail string) adminapi.Problem {
	return prob(409, "conflict", "Conflict", code, detail, nil)
}

// usage holds the applications and policies that reference each policy.
type usage struct {
	apps     map[string][]string
	policies map[string][]string
}

func (s *Service) loadUsage(ctx context.Context) (usage, error) {
	u := usage{apps: map[string][]string{}, policies: map[string][]string{}}
	if s.applications != nil {
		opts := contracts.ListOptions{Limit: 200}
		for {
			page, err := s.applications.ListApplications(ctx, opts)
			if err != nil {
				return u, err
			}
			for _, a := range page.Items {
				if a.PolicyId != nil {
					pid := a.PolicyId.String()
					u.apps[pid] = append(u.apps[pid], optID(a.Id))
				}
			}
			if page.NextCursor == "" {
				break
			}
			opts.Cursor = page.NextCursor
		}
	}
	after := ""
	for {
		recs, err := s.store.ListPolicies(ctx, PolicyFilter{}, after, 500)
		if err != nil {
			return u, err
		}
		for _, r := range recs {
			for _, ref := range documentRefs(r.Document) {
				u.policies[ref] = append(u.policies[ref], r.ID)
			}
		}
		if len(recs) < 500 {
			break
		}
		after = recs[len(recs)-1].ID
	}
	return u, nil
}

func toAPI(r PolicyRecord, u *usage) (adminapi.Policy, error) {
	var doc adminapi.PolicyDocument
	if err := json.Unmarshal(r.Document, &doc); err != nil {
		return adminapi.Policy{}, err
	}
	p := adminapi.Policy{
		Id: ptr(apiID(r.ID)), Name: r.Name, Kind: adminapi.PolicyKind(r.Kind), Enabled: r.Enabled, Document: doc,
		Version: ptr(r.Version), Etag: ptr(etagOf(r.Revision)),
		CreatedAt: ptr(r.CreatedAt.UTC()), UpdatedAt: ptr(r.UpdatedAt.UTC()),
		ManagedBy: managedByToAPI(r.ManagedBy),
	}
	if r.Description != "" {
		p.Description = ptr(r.Description)
	}
	if r.UpdatedBy != "" {
		p.UpdatedBy = ptr(r.UpdatedBy)
	}
	if u != nil {
		a, b := slices.Clone(u.apps[r.ID]), slices.Clone(u.policies[r.ID])
		slices.Sort(a)
		slices.Sort(b)
		apps, pols := apiIDs(a), apiIDs(b)
		p.UsedBy = &struct {
			Applications *[]adminapi.ResourceId `json:"applications,omitempty"`
			Policies     *[]adminapi.ResourceId `json:"policies,omitempty"`
		}{&apps, &pols}
	}
	return p, nil
}

func pageLimit(l *int) int {
	if l == nil || *l < 1 {
		return 50
	}
	return min(*l, 200)
}

func encodeCursor(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func decodeCursor(c *string) (string, bool) {
	if c == nil || *c == "" {
		return "", true
	}
	b, err := base64.RawURLEncoding.DecodeString(*c)
	return string(b), err == nil
}

// GetPolicy implements contracts.PolicyReader.
func (s *Service) GetPolicy(ctx context.Context, id string) (adminapi.Policy, error) {
	r, err := s.store.GetPolicy(ctx, id)
	if err != nil {
		return adminapi.Policy{}, err
	}
	return toAPI(r, nil)
}

// ListPolicies serves GET /policies.
func (s *Service) ListPolicies(ctx context.Context, req adminapi.ListPoliciesRequestObject) (adminapi.ListPoliciesResponseObject, error) {
	after, ok := decodeCursor(req.Params.Cursor)
	if !ok {
		return adminapi.ListPolicies400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: adminapi.BadRequestApplicationProblemPlusJSONResponse(
			prob(400, "bad-request", "Bad request", "invalid_parameter", "Invalid cursor.", nil))}, nil
	}
	limit := pageLimit(req.Params.Limit)
	f := PolicyFilter{ManagedByTool: req.Params.ManagedByTool, ManagedByID: req.Params.ManagedById}
	if req.Params.Kind != nil {
		f.Kind = string(*req.Params.Kind)
	}
	if req.Params.Q != nil {
		f.Query = *req.Params.Q
	}
	recs, err := s.store.ListPolicies(ctx, f, after, limit+1)
	if err != nil {
		return nil, err
	}
	u, err := s.loadUsage(ctx)
	if err != nil {
		return nil, err
	}
	out := adminapi.ListPolicies200JSONResponse{Items: []adminapi.Policy{}}
	if len(recs) > limit {
		recs = recs[:limit]
		out.NextCursor = ptr(encodeCursor(recs[limit-1].ID))
	}
	for _, r := range recs {
		p, err := toAPI(r, &u)
		if err != nil {
			return nil, err
		}
		out.Items = append(out.Items, p)
	}
	return out, nil
}

// CreatePolicy serves POST /policies.
func (s *Service) CreatePolicy(ctx context.Context, req adminapi.CreatePolicyRequestObject) (adminapi.CreatePolicyResponseObject, error) {
	if req.Body == nil {
		return adminapi.CreatePolicy400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: adminapi.BadRequestApplicationProblemPlusJSONResponse(
			prob(400, "bad-request", "Bad request", "invalid_body", "A request body is required.", nil))}, nil
	}
	b := req.Body
	raw, err := marshalDocument(b.Document)
	if err != nil {
		return nil, err
	}
	enabled := b.Enabled == nil || *b.Enabled
	id := newID()
	errs, err := s.checkSave(ctx, id, string(b.Kind), enabled, raw)
	if err != nil {
		return nil, err
	}
	if len(errs) > 0 {
		return adminapi.CreatePolicy422ApplicationProblemPlusJSONResponse{ValidationFailedApplicationProblemPlusJSONResponse: adminapi.ValidationFailedApplicationProblemPlusJSONResponse(validationFailed(errs))}, nil
	}
	now := s.now().UTC().Truncate(time.Millisecond)
	rec := PolicyRecord{
		ID: id, Name: b.Name, Kind: string(b.Kind), Enabled: enabled, Version: 1, Revision: 1, Document: raw,
		CreatedAt: now, UpdatedAt: now, UpdatedBy: s.actor(ctx), ManagedBy: managedByFromAPI(b.ManagedBy),
	}
	if b.Description != nil {
		rec.Description = *b.Description
	}
	p, err := toAPI(rec, &usage{})
	if err != nil {
		return nil, err
	}
	actx, err := withAdminAudit(ctx, adminaudit.ActionCreate, policyTarget(rec), nil, p, nil)
	if err != nil {
		return nil, err
	}
	if err := s.store.CreatePolicy(actx, rec); errors.Is(err, ErrNameTaken) {
		return adminapi.CreatePolicy409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: adminapi.ConflictApplicationProblemPlusJSONResponse(
			conflict("name_taken", "A policy named "+strconv.Quote(b.Name)+" already exists."))}, nil
	} else if err != nil {
		return nil, err
	}
	return adminapi.CreatePolicy201JSONResponse{Body: p, Headers: adminapi.CreatePolicy201ResponseHeaders{
		ETag: ptr(etagOf(rec.Revision)), Location: ptr("/api/admin/v1/policies/" + id),
	}}, nil
}

// adminGet serves GET /policies/{id}.
func (s *Service) adminGet(ctx context.Context, id string) (adminapi.GetPolicyResponseObject, error) {
	r, err := s.store.GetPolicy(ctx, id)
	if errors.Is(err, contracts.ErrNotFound) {
		return adminapi.GetPolicy404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(notFound(id))}, nil
	}
	if err != nil {
		return nil, err
	}
	u, err := s.loadUsage(ctx)
	if err != nil {
		return nil, err
	}
	p, err := toAPI(r, &u)
	if err != nil {
		return nil, err
	}
	return adminapi.GetPolicy200JSONResponse{Body: p, Headers: adminapi.GetPolicy200ResponseHeaders{ETag: p.Etag}}, nil
}

// AdminHandlers returns the IF-1 PoliciesHandlers. The Service itself
// cannot implement both contracts.PolicyReader.GetPolicy and the handler's
// GetPolicy, so the handlers are a separate value.
func (s *Service) AdminHandlers() contracts.PoliciesHandlers { return policiesHandlers{s} }

type policiesHandlers struct{ s *Service }

func (h policiesHandlers) ListPolicies(ctx context.Context, r adminapi.ListPoliciesRequestObject) (adminapi.ListPoliciesResponseObject, error) {
	return h.s.ListPolicies(ctx, r)
}

func (h policiesHandlers) CreatePolicy(ctx context.Context, r adminapi.CreatePolicyRequestObject) (adminapi.CreatePolicyResponseObject, error) {
	return h.s.CreatePolicy(ctx, r)
}

func (h policiesHandlers) GetPolicy(ctx context.Context, r adminapi.GetPolicyRequestObject) (adminapi.GetPolicyResponseObject, error) {
	return h.s.adminGet(ctx, r.Id.String())
}

func (h policiesHandlers) UpdatePolicy(ctx context.Context, r adminapi.UpdatePolicyRequestObject) (adminapi.UpdatePolicyResponseObject, error) {
	return h.s.UpdatePolicy(ctx, r)
}

func (h policiesHandlers) DeletePolicy(ctx context.Context, r adminapi.DeletePolicyRequestObject) (adminapi.DeletePolicyResponseObject, error) {
	return h.s.DeletePolicy(ctx, r)
}

func (h policiesHandlers) ListPolicyVersions(ctx context.Context, r adminapi.ListPolicyVersionsRequestObject) (adminapi.ListPolicyVersionsResponseObject, error) {
	return h.s.ListPolicyVersions(ctx, r)
}

func (h policiesHandlers) GetPolicyVersion(ctx context.Context, r adminapi.GetPolicyVersionRequestObject) (adminapi.GetPolicyVersionResponseObject, error) {
	return h.s.GetPolicyVersion(ctx, r)
}

func (h policiesHandlers) EvaluatePolicy(ctx context.Context, r adminapi.EvaluatePolicyRequestObject) (adminapi.EvaluatePolicyResponseObject, error) {
	return h.s.EvaluatePolicy(ctx, r)
}

func ifMatch(header string, revision int) (missing, mismatch bool) {
	h := strings.TrimSpace(header)
	if h == "" {
		return true, false
	}
	if h == "*" {
		return false, false
	}
	for _, t := range strings.Split(h, ",") {
		if strings.TrimPrefix(strings.TrimSpace(t), "W/") == etagOf(revision) {
			return false, false
		}
	}
	return false, true
}

// UpdatePolicy serves PATCH /policies/{id}. A changed document creates a
// new version; a change of document or enabled state revokes the grants of
// every affected application (FR-POL-07).
func (s *Service) UpdatePolicy(ctx context.Context, req adminapi.UpdatePolicyRequestObject) (adminapi.UpdatePolicyResponseObject, error) {
	cur, err := s.store.GetPolicy(ctx, req.Id.String())
	if errors.Is(err, contracts.ErrNotFound) {
		return adminapi.UpdatePolicy404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(notFound(req.Id.String()))}, nil
	}
	if err != nil {
		return nil, err
	}
	missing, mismatch := ifMatch(req.Params.IfMatch, cur.Revision)
	if missing {
		return adminapi.UpdatePolicy428ApplicationProblemPlusJSONResponse{PreconditionRequiredApplicationProblemPlusJSONResponse: adminapi.PreconditionRequiredApplicationProblemPlusJSONResponse(preconditionRequired())}, nil
	}
	if mismatch {
		return adminapi.UpdatePolicy412ApplicationProblemPlusJSONResponse{PreconditionFailedApplicationProblemPlusJSONResponse: adminapi.PreconditionFailedApplicationProblemPlusJSONResponse(preconditionFailed())}, nil
	}
	if req.Body == nil {
		return adminapi.UpdatePolicy400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: adminapi.BadRequestApplicationProblemPlusJSONResponse(
			prob(400, "bad-request", "Bad request", "invalid_body", "A request body is required.", nil))}, nil
	}
	b := req.Body
	next := cur
	next.Revision = cur.Revision + 1
	if b.Name != nil {
		next.Name = *b.Name
	}
	mergepatch.Value(&next.Description, b.Description) // null clears it (issue #190)
	if b.Enabled != nil {
		next.Enabled = *b.Enabled
	}
	// The marker is replaced as a whole and never creates a new version
	// (ADR-0085 decision 8); only a changed document does.
	patchManagedBy(&next.ManagedBy, b.ManagedBy)
	newVersion := false
	if b.Document != nil {
		raw, err := marshalDocument(b.Document)
		if err != nil {
			return nil, err
		}
		if !jsonEqual(raw, cur.Document) {
			next.Document, next.Version, newVersion = raw, cur.Version+1, true
		}
	}
	effective := newVersion || next.Enabled != cur.Enabled
	if effective {
		errs, err := s.checkSave(ctx, next.ID, next.Kind, next.Enabled, next.Document)
		if err != nil {
			return nil, err
		}
		if len(errs) > 0 {
			return adminapi.UpdatePolicy422ApplicationProblemPlusJSONResponse{ValidationFailedApplicationProblemPlusJSONResponse: adminapi.ValidationFailedApplicationProblemPlusJSONResponse(validationFailed(errs))}, nil
		}
	}
	next.UpdatedAt = s.now().UTC().Truncate(time.Millisecond)
	next.UpdatedBy = s.actor(ctx)
	u, err := s.loadUsage(ctx)
	if err != nil {
		return nil, err
	}
	// The revocations commit with the change, so a committed change always
	// revokes the grants it affects (FR-POL-07).
	var revs []RevocationRecord
	if effective {
		for _, a := range affectedApplications(next.ID, u) {
			revs = append(revs, s.revocations.scope(TargetApplication, a, nil, edgev1.RevocationReason_REVOCATION_REASON_POLICY_CHANGED))
		}
	}
	before, err := toAPI(cur, &u)
	if err != nil {
		return nil, err
	}
	p, err := toAPI(next, &u)
	if err != nil {
		return nil, err
	}
	actx, err := withAdminAudit(ctx, adminaudit.ActionUpdate, policyTarget(next), before, p, nil)
	if err != nil {
		return nil, err
	}
	switch err := s.store.UpdatePolicy(actx, next, newVersion, revs); {
	case errors.Is(err, ErrRevisionMismatch):
		return adminapi.UpdatePolicy412ApplicationProblemPlusJSONResponse{PreconditionFailedApplicationProblemPlusJSONResponse: adminapi.PreconditionFailedApplicationProblemPlusJSONResponse(preconditionFailed())}, nil
	case errors.Is(err, ErrNameTaken):
		return adminapi.UpdatePolicy409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: adminapi.ConflictApplicationProblemPlusJSONResponse(
			conflict("name_taken", "A policy named "+strconv.Quote(next.Name)+" already exists."))}, nil
	case errors.Is(err, contracts.ErrNotFound):
		return adminapi.UpdatePolicy404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(notFound(req.Id.String()))}, nil
	case err != nil:
		return nil, err
	}
	if len(revs) > 0 {
		s.log.InfoContext(ctx, "grants revoked after policy change", "policy_id", next.ID, "applications", len(revs))
		s.revocations.wake()
	}
	return adminapi.UpdatePolicy200JSONResponse{Body: p, Headers: adminapi.UpdatePolicy200ResponseHeaders{ETag: p.Etag}}, nil
}

func jsonEqual(a, b []byte) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	xa, _ := json.Marshal(x)
	ya, _ := json.Marshal(y)
	return string(xa) == string(ya)
}

// affectedApplications lists the applications whose policy is id or
// reaches id through references (FR-POL-07).
func affectedApplications(id string, u usage) []string {
	affected := map[string]bool{id: true}
	queue := []string{id}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, p := range u.policies[cur] {
			if !affected[p] {
				affected[p] = true
				queue = append(queue, p)
			}
		}
	}
	var apps []string
	for p := range affected {
		apps = append(apps, u.apps[p]...)
	}
	slices.Sort(apps)
	return slices.Compact(apps)
}

// DeletePolicy serves DELETE /policies/{id}.
func (s *Service) DeletePolicy(ctx context.Context, req adminapi.DeletePolicyRequestObject) (adminapi.DeletePolicyResponseObject, error) {
	cur, err := s.store.GetPolicy(ctx, req.Id.String())
	if errors.Is(err, contracts.ErrNotFound) {
		return adminapi.DeletePolicy404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(notFound(req.Id.String()))}, nil
	}
	if err != nil {
		return nil, err
	}
	missing, mismatch := ifMatch(req.Params.IfMatch, cur.Revision)
	if missing {
		return adminapi.DeletePolicy428ApplicationProblemPlusJSONResponse{PreconditionRequiredApplicationProblemPlusJSONResponse: adminapi.PreconditionRequiredApplicationProblemPlusJSONResponse(preconditionRequired())}, nil
	}
	if mismatch {
		return adminapi.DeletePolicy412ApplicationProblemPlusJSONResponse{PreconditionFailedApplicationProblemPlusJSONResponse: adminapi.PreconditionFailedApplicationProblemPlusJSONResponse(preconditionFailed())}, nil
	}
	u, err := s.loadUsage(ctx)
	if err != nil {
		return nil, err
	}
	if n, m := len(u.apps[req.Id.String()]), len(u.policies[req.Id.String()]); n > 0 || m > 0 {
		return adminapi.DeletePolicy409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: adminapi.ConflictApplicationProblemPlusJSONResponse(
			conflict("in_use", fmt.Sprintf("Policy %s is still referenced by %d applications and %d policies.", cur.Name, n, m)))}, nil
	}
	before, err := toAPI(cur, &u)
	if err != nil {
		return nil, err
	}
	actx, err := withAdminAudit(ctx, adminaudit.ActionDelete, policyTarget(cur), before, nil, nil)
	if err != nil {
		return nil, err
	}
	switch err := s.store.DeletePolicy(actx, req.Id.String(), cur.Revision); {
	case errors.Is(err, ErrRevisionMismatch):
		return adminapi.DeletePolicy412ApplicationProblemPlusJSONResponse{PreconditionFailedApplicationProblemPlusJSONResponse: adminapi.PreconditionFailedApplicationProblemPlusJSONResponse(preconditionFailed())}, nil
	case errors.Is(err, contracts.ErrNotFound):
		return adminapi.DeletePolicy404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(notFound(req.Id.String()))}, nil
	case err != nil:
		return nil, err
	}
	return adminapi.DeletePolicy204Response{}, nil
}

func versionToAPI(v PolicyVersionRecord) (adminapi.PolicyVersion, error) {
	var doc adminapi.PolicyDocument
	if err := json.Unmarshal(v.Document, &doc); err != nil {
		return adminapi.PolicyVersion{}, err
	}
	by := v.CreatedBy
	if by == "" {
		by = "unknown"
	}
	return adminapi.PolicyVersion{Version: v.Version, Document: doc, CreatedAt: v.CreatedAt.UTC(), CreatedBy: by}, nil
}

// ListPolicyVersions serves GET /policies/{id}/versions, newest first.
func (s *Service) ListPolicyVersions(ctx context.Context, req adminapi.ListPolicyVersionsRequestObject) (adminapi.ListPolicyVersionsResponseObject, error) {
	cur, ok := decodeCursor(req.Params.Cursor)
	before := 0
	if ok && cur != "" {
		var err error
		if before, err = strconv.Atoi(cur); err != nil || before < 1 {
			ok = false
		}
	}
	if !ok {
		return adminapi.ListPolicyVersions400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: adminapi.BadRequestApplicationProblemPlusJSONResponse(
			prob(400, "bad-request", "Bad request", "invalid_parameter", "Invalid cursor.", nil))}, nil
	}
	limit := pageLimit(req.Params.Limit)
	vs, err := s.store.ListPolicyVersions(ctx, req.Id.String(), before, limit+1)
	if errors.Is(err, contracts.ErrNotFound) {
		return adminapi.ListPolicyVersions404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(notFound(req.Id.String()))}, nil
	}
	if err != nil {
		return nil, err
	}
	out := adminapi.ListPolicyVersions200JSONResponse{Items: []adminapi.PolicyVersion{}}
	if len(vs) > limit {
		vs = vs[:limit]
		out.NextCursor = ptr(encodeCursor(strconv.Itoa(vs[limit-1].Version)))
	}
	for _, v := range vs {
		av, err := versionToAPI(v)
		if err != nil {
			return nil, err
		}
		out.Items = append(out.Items, av)
	}
	return out, nil
}

// GetPolicyVersion serves GET /policies/{id}/versions/{version}.
func (s *Service) GetPolicyVersion(ctx context.Context, req adminapi.GetPolicyVersionRequestObject) (adminapi.GetPolicyVersionResponseObject, error) {
	v, err := s.store.GetPolicyVersion(ctx, req.Id.String(), req.Version)
	if errors.Is(err, contracts.ErrNotFound) {
		return adminapi.GetPolicyVersion404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(
			prob(404, "not-found", "Not found", "not_found", fmt.Sprintf("Policy %s has no version %d.", req.Id.String(), req.Version), nil))}, nil
	}
	if err != nil {
		return nil, err
	}
	av, err := versionToAPI(v)
	if err != nil {
		return nil, err
	}
	return adminapi.GetPolicyVersion200JSONResponse(av), nil
}

// EvaluatePolicy serves POST /policies/{id}:evaluate, the dry run of
// FR-POL-06: no side effects, no webhook calls, no audit entry.
func (s *Service) EvaluatePolicy(ctx context.Context, req adminapi.EvaluatePolicyRequestObject) (adminapi.EvaluatePolicyResponseObject, error) {
	rec, err := s.store.GetPolicy(ctx, req.Id.String())
	if errors.Is(err, contracts.ErrNotFound) {
		return adminapi.EvaluatePolicy404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: adminapi.NotFoundApplicationProblemPlusJSONResponse(notFound(req.Id.String()))}, nil
	}
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return adminapi.EvaluatePolicy400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: adminapi.BadRequestApplicationProblemPlusJSONResponse(
			prob(400, "bad-request", "Bad request", "invalid_body", "A request body is required.", nil))}, nil
	}
	b := req.Body
	raw, version := []byte(rec.Document), ptr(rec.Version)
	if b.Document != nil {
		if raw, err = marshalDocument(b.Document); err != nil {
			return nil, err
		}
		version = nil
		errs, err := schemaErrors(raw, "/document")
		if err != nil {
			return nil, err
		}
		if len(errs) > 0 {
			return adminapi.EvaluatePolicy422ApplicationProblemPlusJSONResponse{ValidationFailedApplicationProblemPlusJSONResponse: adminapi.ValidationFailedApplicationProblemPlusJSONResponse(validationFailed(errs))}, nil
		}
	}
	var app *adminapi.Application
	if b.ApplicationId != nil {
		a, err := s.applications.GetApplication(ctx, b.ApplicationId.String())
		if errors.Is(err, contracts.ErrNotFound) {
			var errs fieldErrors
			errs.add("/application_id", "application %s does not exist", b.ApplicationId.String())
			return adminapi.EvaluatePolicy422ApplicationProblemPlusJSONResponse{ValidationFailedApplicationProblemPlusJSONResponse: adminapi.ValidationFailedApplicationProblemPlusJSONResponse(validationFailed(errs))}, nil
		}
		if err != nil {
			return nil, err
		}
		app = &a
	}
	in := policy.Input{Time: s.now(), Subject: policy.Subject{IDP: b.Subject.IdpId.String(), Subject: b.Subject.Subject, ACR: b.Subject.Acr}}
	if b.Subject.Groups != nil {
		in.Subject.Groups = *b.Subject.Groups
	}
	if b.Subject.Amr != nil {
		in.Subject.AMR = *b.Subject.Amr
	}
	// The described context is enriched like a live request (section 5.3):
	// GeoIP unless the country is given, browser and OS from the User-Agent
	// and Client Hints.
	if c := b.Context; c != nil {
		if c.Time != nil {
			in.Time = *c.Time
		}
		var ip netip.Addr
		if c.ClientIp != nil {
			if a, err := netip.ParseAddr(*c.ClientIp); err == nil {
				ip = a.Unmap().WithZone("")
			}
		}
		var hints map[string]string
		if c.ClientHints != nil {
			hints = make(map[string]string, len(*c.ClientHints))
			for k, v := range *c.ClientHints {
				hints[strings.ToLower(k)] = v
			}
		}
		in.Client = s.enrich.client(ip, deref(c.UserAgent), hints, deref(c.Country))
	}
	if b.WebhookVerdicts != nil {
		in.Webhooks = map[string]policy.Verdict{}
		for id, v := range *b.WebhookVerdicts {
			in.Webhooks[id] = map[adminapi.EvaluationRequestWebhookVerdicts]policy.Verdict{
				"allow": policy.VerdictAllow, "deny": policy.VerdictDeny, "error": policy.VerdictError,
			}[v]
		}
	}
	if b.TemporaryAccessActive != nil && *b.TemporaryAccessActive {
		// An assumed grant valid at the evaluation time (ADR-0069); its ID is
		// never shown.
		in.TemporaryGrants = []policy.TemporaryGrant{{ID: "dry-run", NotBefore: in.Time.Add(-time.Minute), NotAfter: in.Time.Add(time.Hour)}}
	}
	var res policy.Result
	if app != nil && !app.Enabled {
		// The application's context applies: a disabled application denies
		// before its policy is evaluated (policy-evaluation.md section 4).
		res = policy.Result{Reason: policy.ReasonApplicationDisabled}
	} else if !rec.Enabled && b.Document == nil {
		res = policy.Invalid(errors.New("policy is disabled"))
	} else if doc, err := parseDocument(raw); err != nil {
		res = policy.Invalid(err)
	} else {
		resolver := newStoreResolver(ctx, s.store)
		res = policy.Evaluate(doc, resolver, in)
		if resolver.err != nil {
			return nil, resolver.err
		}
	}
	out := adminapi.EvaluatePolicy200JSONResponse{
		Decision: adminapi.EvaluationResultDecisionDeny, PolicyVersion: version,
		Reason: adminapi.EvaluationResultReason(res.Reason), Trace: []adminapi.DecisionTraceStep{},
	}
	if res.Allowed {
		out.Decision, out.Reason = adminapi.EvaluationResultDecisionAllow, adminapi.EvaluationResultReasonAllowed
	}
	if res.DecidingPath != "" {
		out.DecidingPath = ptr(res.DecidingPath)
	}
	// Temporary access (api/spec/policy-evaluation.md sections 4.3 and 4.4).
	out.RequestableByPolicy = ptr(res.RequestableByPolicy)
	if res.MaxDurationHours > 0 {
		out.MaxDurationHours = ptr(res.MaxDurationHours)
	}
	if res.Allowed {
		out.DependsOnTemporaryGrant = ptr(res.DependsOnTemporaryGrant)
	}
	for _, st := range res.Trace {
		step := adminapi.DecisionTraceStep{Path: st.Path, Node: st.Node, Outcome: adminapi.DecisionTraceStepOutcome(st.Outcome)}
		if st.Detail != "" {
			step.Detail = ptr(st.Detail)
		}
		out.Trace = append(out.Trace, step)
	}
	return out, nil
}
