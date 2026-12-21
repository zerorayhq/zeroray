package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	admin "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
)

// Role is the Admin API role whose token a call uses (ADR-0085 decision 7).
type Role string

// The two roles of the operator's API tokens (section 5.9).
const (
	RoleSystemAdministrator Role = "System Administrator"
	RolePolicyAdministrator Role = "Policy Administrator"
)

// Admin API collections the operator writes.
const (
	collApplications = "applications"
	collPolicies     = "policies"
	collRayGroups    = "ray-groups"
)

// object is an Admin API resource as decoded JSON (numbers as json.Number).
type object = map[string]any

// TokenSource returns the API token of a role; ok is false when the
// operator has no token for it.
type TokenSource interface {
	Token(role Role) (token string, ok bool)
}

// apiError is a non-2xx answer of the Admin API, carrying only the problem
// members that are safe to show (never a request body).
type apiError struct {
	Status     int
	Code       string
	Detail     string
	RetryAfter time.Duration
}

func (e *apiError) Error() string {
	msg := fmt.Sprintf("admin API answered %d", e.Status)
	if e.Code != "" {
		msg += " " + e.Code
	}
	if e.Detail != "" {
		msg += ": " + e.Detail
	}
	return msg
}

// errNoToken means the operator has no token for the role.
var errNoToken = errors.New("no API token for this role")

func statusOf(err error) int {
	var ae *apiError
	if errors.As(err, &ae) {
		return ae.Status
	}
	return 0
}

// AdminAPI is the operator's client of Admin API v1 over the generated
// client (ADR-0085 decision 12). It sends the token of the role named by
// each call as a bearer token, and never sends a session cookie.
type AdminAPI struct {
	c      *admin.Client
	tokens TokenSource
}

// NewAdminAPI returns a client of the Admin API at baseURL.
func NewAdminAPI(baseURL string, hc *http.Client, tokens TokenSource) (*AdminAPI, error) {
	c, err := admin.NewClient(strings.TrimRight(baseURL, "/"), admin.WithHTTPClient(hc))
	if err != nil {
		return nil, err
	}
	return &AdminAPI{c: c, tokens: tokens}, nil
}

func (a *AdminAPI) auth(role Role) (admin.RequestEditorFn, error) {
	tok, ok := a.tokens.Token(role)
	if !ok || tok == "" {
		return nil, errNoToken
	}
	return func(_ context.Context, req *http.Request) error {
		req.Header.Set("Authorization", "Bearer "+tok)
		return nil
	}, nil
}

func parseID(id string) (admin.ResourceId, error) {
	u, err := uuid.Parse(id)
	if err != nil {
		return admin.ResourceId{}, fmt.Errorf("invalid resource ID %q", id)
	}
	return u, nil
}

const jsonType = "application/json"

func marshal(body object) (io.Reader, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	return bytes.NewReader(raw), nil
}

// decode reads a response: a 2xx JSON object and its ETag, or an apiError.
func decode(resp *http.Response, err error) (object, string, error) {
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		ae := &apiError{Status: resp.StatusCode}
		var p struct {
			Code   string `json:"code"`
			Detail string `json:"detail"`
		}
		if json.Unmarshal(raw, &p) == nil {
			ae.Code, ae.Detail = p.Code, p.Detail
		}
		if s := resp.Header.Get("Retry-After"); s != "" {
			if n, err := strconv.Atoi(s); err == nil && n >= 0 {
				ae.RetryAfter = time.Duration(n) * time.Second
			} else if t, err := http.ParseTime(s); err == nil {
				ae.RetryAfter = time.Until(t)
			}
		}
		return nil, "", ae
	}
	if len(raw) == 0 {
		return nil, resp.Header.Get("ETag"), nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj object
	if err := dec.Decode(&obj); err != nil {
		return nil, "", fmt.Errorf("admin API: decode response: %w", err)
	}
	etag := resp.Header.Get("ETag")
	if etag == "" {
		etag, _ = obj["etag"].(string)
	}
	return obj, etag, nil
}

// List returns every item of a collection whose marker the server reports
// as tool and id, following the pages. The caller checks every item itself
// (ADR-0085 decision 6).
//
//nolint:bodyclose // decode closes every response body
func (a *AdminAPI) List(ctx context.Context, role Role, coll, tool, id string) ([]object, error) {
	ed, err := a.auth(role)
	if err != nil {
		return nil, err
	}
	var out []object
	var cursor *string
	limit := 100
	for range 1000 {
		var page object
		var err error
		switch coll {
		case collApplications:
			page, _, err = decode(a.c.ListApplications(ctx, &admin.ListApplicationsParams{Cursor: cursor, Limit: &limit, ManagedByTool: &tool, ManagedById: &id}, ed))
		case collPolicies:
			page, _, err = decode(a.c.ListPolicies(ctx, &admin.ListPoliciesParams{Cursor: cursor, Limit: &limit, ManagedByTool: &tool, ManagedById: &id}, ed))
		case collRayGroups:
			page, _, err = decode(a.c.ListRayGroups(ctx, &admin.ListRayGroupsParams{Cursor: cursor, Limit: &limit, ManagedByTool: &tool, ManagedById: &id}, ed))
		default:
			return nil, fmt.Errorf("unknown collection %s", coll)
		}
		if err != nil {
			return nil, err
		}
		items, _ := page["items"].([]any)
		for _, it := range items {
			if o, ok := it.(object); ok {
				out = append(out, o)
			}
		}
		next, _ := page["next_cursor"].(string)
		if next == "" {
			return out, nil
		}
		cursor = &next
	}
	return nil, errors.New("admin API: too many pages")
}

// Get reads one resource.
//
//nolint:bodyclose // decode closes every response body
func (a *AdminAPI) Get(ctx context.Context, role Role, coll, id string) (object, string, error) {
	ed, err := a.auth(role)
	if err != nil {
		return nil, "", err
	}
	rid, err := parseID(id)
	if err != nil {
		return nil, "", err
	}
	switch coll {
	case collApplications:
		return decode(a.c.GetApplication(ctx, rid, ed))
	case collPolicies:
		return decode(a.c.GetPolicy(ctx, rid, ed))
	case collRayGroups:
		return decode(a.c.GetRayGroup(ctx, rid, ed))
	}
	return nil, "", fmt.Errorf("unknown collection %s", coll)
}

// Create creates a resource.
//
//nolint:bodyclose // decode closes every response body
func (a *AdminAPI) Create(ctx context.Context, role Role, coll string, body object) (object, string, error) {
	ed, err := a.auth(role)
	if err != nil {
		return nil, "", err
	}
	r, err := marshal(body)
	if err != nil {
		return nil, "", err
	}
	switch coll {
	case collApplications:
		return decode(a.c.CreateApplicationWithBody(ctx, jsonType, r, ed))
	case collPolicies:
		return decode(a.c.CreatePolicyWithBody(ctx, jsonType, r, ed))
	case collRayGroups:
		return decode(a.c.CreateRayGroupWithBody(ctx, jsonType, r, ed))
	}
	return nil, "", fmt.Errorf("unknown collection %s", coll)
}

// Patch sends a JSON merge patch with If-Match (ADR-0075). The operator
// never writes without If-Match (ADR-0085 decision 6).
//
//nolint:bodyclose // decode closes every response body
func (a *AdminAPI) Patch(ctx context.Context, role Role, coll, id, etag string, patch object) (object, string, error) {
	ed, err := a.auth(role)
	if err != nil {
		return nil, "", err
	}
	rid, err := parseID(id)
	if err != nil {
		return nil, "", err
	}
	if etag == "" {
		return nil, "", errors.New("refusing to write without If-Match")
	}
	r, err := marshal(patch)
	if err != nil {
		return nil, "", err
	}
	const mergePatch = "application/merge-patch+json"
	switch coll {
	case collApplications:
		return decode(a.c.UpdateApplicationWithBody(ctx, rid, &admin.UpdateApplicationParams{IfMatch: etag}, mergePatch, r, ed))
	case collPolicies:
		return decode(a.c.UpdatePolicyWithBody(ctx, rid, &admin.UpdatePolicyParams{IfMatch: etag}, mergePatch, r, ed))
	case collRayGroups:
		return decode(a.c.UpdateRayGroupWithBody(ctx, rid, &admin.UpdateRayGroupParams{IfMatch: etag}, mergePatch, r, ed))
	}
	return nil, "", fmt.Errorf("unknown collection %s", coll)
}

// Delete deletes a resource with If-Match.
//
//nolint:bodyclose // decode closes every response body
func (a *AdminAPI) Delete(ctx context.Context, role Role, coll, id, etag string) error {
	ed, err := a.auth(role)
	if err != nil {
		return err
	}
	rid, err := parseID(id)
	if err != nil {
		return err
	}
	if etag == "" {
		return errors.New("refusing to delete without If-Match")
	}
	switch coll {
	case collApplications:
		_, _, err = decode(a.c.DeleteApplication(ctx, rid, &admin.DeleteApplicationParams{IfMatch: etag}, ed))
	case collPolicies:
		_, _, err = decode(a.c.DeletePolicy(ctx, rid, &admin.DeletePolicyParams{IfMatch: etag}, ed))
	case collRayGroups:
		_, _, err = decode(a.c.DeleteRayGroup(ctx, rid, &admin.DeleteRayGroupParams{IfMatch: etag}, ed))
	default:
		return fmt.Errorf("unknown collection %s", coll)
	}
	return err
}

// AssignPolicy sets the policy of an application with the Policy
// Administrator token (section 5.9); a nil policyID removes it.
//
//nolint:bodyclose // decode closes every response body
func (a *AdminAPI) AssignPolicy(ctx context.Context, appID, etag string, policyID *string) (object, string, error) {
	ed, err := a.auth(RolePolicyAdministrator)
	if err != nil {
		return nil, "", err
	}
	rid, err := parseID(appID)
	if err != nil {
		return nil, "", err
	}
	if etag == "" {
		return nil, "", errors.New("refusing to assign a policy without If-Match")
	}
	var v any
	if policyID != nil {
		v = *policyID
	}
	r, err := marshal(object{"policy_id": v})
	if err != nil {
		return nil, "", err
	}
	return decode(a.c.AssignApplicationPolicyWithBody(ctx, rid, &admin.AssignApplicationPolicyParams{IfMatch: etag}, jsonType, r, ed))
}

// BaseDomain reads base_domain of GET /settings, which both operator roles
// may read (section 5.9). The Ingress adapter publishes only hosts
// <slug>.<base domain> (ADR-0085 decision 11, FR-ACC-02).
//
//nolint:bodyclose // decode closes every response body
func (a *AdminAPI) BaseDomain(ctx context.Context, role Role) (string, error) {
	ed, err := a.auth(role)
	if err != nil {
		return "", err
	}
	obj, _, err := decode(a.c.GetSettings(ctx, ed))
	if err != nil {
		return "", err
	}
	d, _ := obj["base_domain"].(string)
	if d == "" {
		return "", errors.New("GET /settings has no base_domain")
	}
	return strings.ToLower(strings.TrimSuffix(d, ".")), nil
}

// Principal is the caller as GET /me reports it.
type Principal struct {
	Type      string
	Roles     []string
	ExpiresAt *time.Time
}

// Me reads the principal of the role's token.
//
//nolint:bodyclose // decode closes every response body
func (a *AdminAPI) Me(ctx context.Context, role Role) (*Principal, error) {
	ed, err := a.auth(role)
	if err != nil {
		return nil, err
	}
	obj, _, err := decode(a.c.GetCurrentPrincipal(ctx, ed))
	if err != nil {
		return nil, err
	}
	p := &Principal{}
	p.Type, _ = obj["type"].(string)
	if rs, ok := obj["roles"].([]any); ok {
		for _, r := range rs {
			if s, ok := r.(string); ok {
				p.Roles = append(p.Roles, s)
			}
		}
	}
	if s, ok := obj["session_expires_at"].(string); ok {
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			p.ExpiresAt = &t
		}
	}
	return p, nil
}

// ---- In-cluster rays (ADR-0085 decision 3.4): enrollment tokens and rays,
// all with the System Administrator token (section 5.9). ----

// pages follows next_cursor over a list operation.
func pages(fetch func(cursor *string) (object, error)) ([]object, error) {
	var out []object
	var cursor *string
	for range 1000 {
		page, err := fetch(cursor)
		if err != nil {
			return nil, err
		}
		items, _ := page["items"].([]any)
		for _, it := range items {
			if o, ok := it.(object); ok {
				out = append(out, o)
			}
		}
		next, _ := page["next_cursor"].(string)
		if next == "" {
			return out, nil
		}
		cursor = &next
	}
	return nil, errors.New("admin API: too many pages")
}

// CreateRayToken issues a single-use ray enrollment token for a group. The
// response carries the token itself: the caller writes it only to the
// enrollment Secret and never logs it.
//
//nolint:bodyclose // decode closes every response body
func (a *AdminAPI) CreateRayToken(ctx context.Context, groupID, description string, lifetime time.Duration) (object, error) {
	ed, err := a.auth(RoleSystemAdministrator)
	if err != nil {
		return nil, err
	}
	r, err := marshal(object{"kind": "ray", "ray_group_id": groupID, "description": description,
		"expires_in_seconds": int64(lifetime / time.Second)})
	if err != nil {
		return nil, err
	}
	obj, _, err := decode(a.c.CreateEnrollmentTokenWithBody(ctx, jsonType, r, ed))
	return obj, err
}

// ListRayTokens returns the ray enrollment tokens of a group.
//
//nolint:bodyclose // decode closes every response body
func (a *AdminAPI) ListRayTokens(ctx context.Context, groupID string) ([]object, error) {
	ed, err := a.auth(RoleSystemAdministrator)
	if err != nil {
		return nil, err
	}
	gid, err := parseID(groupID)
	if err != nil {
		return nil, err
	}
	limit, kind := 100, admin.ListEnrollmentTokensParamsKind("ray")
	return pages(func(cursor *string) (object, error) {
		page, _, err := decode(a.c.ListEnrollmentTokens(ctx, &admin.ListEnrollmentTokensParams{
			Cursor: cursor, Limit: &limit, RayGroupId: &gid, Kind: &kind}, ed))
		return page, err
	})
}

// DeleteEnrollmentToken revokes an unused token. The operation has no
// If-Match (admin.yaml); a used ray token answers 409.
//
//nolint:bodyclose // decode closes every response body
func (a *AdminAPI) DeleteEnrollmentToken(ctx context.Context, id string) error {
	ed, err := a.auth(RoleSystemAdministrator)
	if err != nil {
		return err
	}
	rid, err := parseID(id)
	if err != nil {
		return err
	}
	_, _, err = decode(a.c.DeleteEnrollmentToken(ctx, rid, ed))
	return err
}

// ListRays returns the rays of a group.
//
//nolint:bodyclose // decode closes every response body
func (a *AdminAPI) ListRays(ctx context.Context, groupID string) ([]object, error) {
	ed, err := a.auth(RoleSystemAdministrator)
	if err != nil {
		return nil, err
	}
	gid, err := parseID(groupID)
	if err != nil {
		return nil, err
	}
	limit := 100
	return pages(func(cursor *string) (object, error) {
		page, _, err := decode(a.c.ListRays(ctx, &admin.ListRaysParams{Cursor: cursor, Limit: &limit, RayGroupId: &gid}, ed))
		return page, err
	})
}

// GetRay reads one ray with its ETag.
//
//nolint:bodyclose // decode closes every response body
func (a *AdminAPI) GetRay(ctx context.Context, id string) (object, string, error) {
	ed, err := a.auth(RoleSystemAdministrator)
	if err != nil {
		return nil, "", err
	}
	rid, err := parseID(id)
	if err != nil {
		return nil, "", err
	}
	return decode(a.c.GetRay(ctx, rid, ed))
}

// RevokeRay revokes a ray with If-Match (the operator never writes without
// it, ADR-0085 decision 6); the reason goes to the audit entry.
//
//nolint:bodyclose // decode closes every response body
func (a *AdminAPI) RevokeRay(ctx context.Context, id, etag, reason string) (object, string, error) {
	ed, err := a.auth(RoleSystemAdministrator)
	if err != nil {
		return nil, "", err
	}
	rid, err := parseID(id)
	if err != nil {
		return nil, "", err
	}
	if etag == "" {
		return nil, "", errors.New("refusing to revoke without If-Match")
	}
	r, err := marshal(object{"reason": reason})
	if err != nil {
		return nil, "", err
	}
	return decode(a.c.RevokeRayWithBody(ctx, rid, &admin.RevokeRayParams{IfMatch: &etag}, jsonType, r, ed))
}

// DeleteRay deletes the record of a revoked ray with If-Match.
//
//nolint:bodyclose // decode closes every response body
func (a *AdminAPI) DeleteRay(ctx context.Context, id, etag string) error {
	ed, err := a.auth(RoleSystemAdministrator)
	if err != nil {
		return err
	}
	rid, err := parseID(id)
	if err != nil {
		return err
	}
	if etag == "" {
		return errors.New("refusing to delete without If-Match")
	}
	_, _, err = decode(a.c.DeleteRay(ctx, rid, &admin.DeleteRayParams{IfMatch: etag}, ed))
	return err
}
