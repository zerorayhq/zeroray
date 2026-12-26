package harness

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"

	"github.com/google/uuid"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
)

// RunID returns a short random suffix that keeps names of one run apart
// from earlier runs on the same installation.
func RunID() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Ray is the result of flow C.
type Ray struct {
	GroupID uuid.UUID
	TokenID uuid.UUID
	Token   string // the one-time enrollment token; never log it
	RayID   uuid.UUID
	Stop    func()
}

// CreateRayGroup creates a ray group (flow C step 1).
func CreateRayGroup(ctx context.Context, sys System, name string) (uuid.UUID, error) {
	res, err := sys.Admin().CreateRayGroupWithResponse(ctx, adminapi.CreateRayGroupJSONRequestBody{
		Name: name, Description: ptr("Created by the ZeroRay end-to-end suite"),
	})
	if err != nil {
		return uuid.Nil, err
	}
	if res.JSON201 == nil || res.JSON201.Id == nil {
		return uuid.Nil, fmt.Errorf("create ray group: status %d", res.StatusCode())
	}
	return *res.JSON201.Id, nil
}

// CreateEnrollmentToken requests a ray enrollment token for a group
// (flow C step 1).
func CreateEnrollmentToken(ctx context.Context, sys System, group uuid.UUID) (uuid.UUID, string, error) {
	kind := adminapi.EnrollmentTokenCreateKindRay
	res, err := sys.Admin().CreateEnrollmentTokenWithResponse(ctx, adminapi.CreateEnrollmentTokenJSONRequestBody{
		Kind: &kind, RayGroupId: &group, ExpiresInSeconds: ptr(3600),
	})
	if err != nil {
		return uuid.Nil, "", err
	}
	if res.JSON201 == nil || res.JSON201.Id == nil || res.JSON201.Token == "" {
		return uuid.Nil, "", fmt.Errorf("create enrollment token: status %d", res.StatusCode())
	}
	return *res.JSON201.Id, res.JSON201.Token, nil
}

// EnrollRay runs flow C (section 4.5): it creates a ray group and
// a token, starts a ray with the token and waits until the ray
// is online with a tunnel and a certificate.
func EnrollRay(ctx context.Context, sys System, name string) (*Ray, error) {
	c := &Ray{}
	var err error
	if c.GroupID, err = CreateRayGroup(ctx, sys, name); err != nil {
		return nil, err
	}
	if c.TokenID, c.Token, err = CreateEnrollmentToken(ctx, sys, c.GroupID); err != nil {
		return nil, err
	}
	if c.Stop, err = sys.StartRay(ctx, c.Token, name); err != nil {
		return nil, err
	}
	conn, err := WaitRayOnline(ctx, sys, c.GroupID)
	if err != nil {
		c.Stop()
		return nil, err
	}
	c.RayID = *conn.Id
	return c, nil
}

// WaitRayOnline waits for an online ray with at least one
// tunnel and an issued certificate in group.
func WaitRayOnline(ctx context.Context, sys System, group uuid.UUID) (adminapi.Ray, error) {
	var found adminapi.Ray
	err := Eventually(ctx, sys.Timeout(), func(ctx context.Context) (bool, error) {
		res, err := sys.Admin().ListRaysWithResponse(ctx, &adminapi.ListRaysParams{RayGroupId: &group})
		if err != nil {
			return false, err
		}
		if res.JSON200 == nil {
			return false, fmt.Errorf("list rays: status %d", res.StatusCode())
		}
		for _, c := range res.JSON200.Items {
			if c.Id != nil && c.State != nil && *c.State == adminapi.RayStateOnline &&
				c.Tunnels != nil && len(*c.Tunnels) > 0 && c.Certificate != nil {
				found = c
				return true, nil
			}
		}
		return false, nil
	})
	if err != nil {
		return found, fmt.Errorf("ray in group %s online: %w", group, err)
	}
	return found, nil
}

// HTTPApp describes an application the suite publishes.
type HTTPApp struct {
	ID    uuid.UUID
	Slug  string
	Name  string
	URL   string
	ETag  string
	Group uuid.UUID
}

// CreateHTTPApp publishes the sample web application under slug in group
// with identity headers on (FR-ACC-02).
func CreateHTTPApp(ctx context.Context, sys System, group uuid.UUID, slug, name string) (*HTTPApp, error) {
	host, port, _ := sys.Target()
	body := adminapi.CreateApplicationJSONRequestBody{
		Name: name, Slug: slug, Protocol: adminapi.ApplicationCreateProtocolHttp, RayGroupId: group,
		Enabled: ptr(true),
	}
	body.Target.Host, body.Target.Port = host, port
	body.Http = &struct {
		CaBundlePem           *string `json:"ca_bundle_pem,omitempty"`
		IdentityHeaders       *bool   `json:"identity_headers,omitempty"`
		MaxRequestBodyBytes   *int    `json:"max_request_body_bytes,omitempty"`
		PreserveHost          *bool   `json:"preserve_host,omitempty"`
		RequestTimeoutSeconds *int    `json:"request_timeout_seconds,omitempty"`
		TlsServerName         *string `json:"tls_server_name,omitempty"`
		TlsVerify             *bool   `json:"tls_verify,omitempty"`
	}{IdentityHeaders: ptr(true)}
	res, err := sys.Admin().CreateApplicationWithResponse(ctx, body)
	if err != nil {
		return nil, err
	}
	if res.JSON201 == nil || res.JSON201.Id == nil {
		return nil, fmt.Errorf("create application %s: status %d", slug, res.StatusCode())
	}
	a := &HTTPApp{ID: *res.JSON201.Id, Slug: slug, Name: name, URL: sys.AppURL(slug), Group: group}
	a.ETag = res.HTTPResponse.Header.Get("ETag")
	if a.ETag == "" && res.JSON201.Etag != nil {
		a.ETag = *res.JSON201.Etag
	}
	return a, nil
}

// CreatePolicy stores an IF-9 policy of kind policy with the given root node,
// as the Policy Administrator (section 5.9).
func CreatePolicy(ctx context.Context, sys System, name string, root map[string]any) (uuid.UUID, error) {
	res, err := sys.PolicyAdmin().CreatePolicyWithResponse(ctx, adminapi.CreatePolicyJSONRequestBody{
		Name: name, Kind: adminapi.PolicyCreateKindPolicy, Enabled: ptr(true),
		Document: adminapi.PolicyDocument{Schema: adminapi.ZerorayPolicyv1, Root: root},
	})
	if err != nil {
		return uuid.Nil, err
	}
	if res.JSON201 == nil || res.JSON201.Id == nil {
		return uuid.Nil, fmt.Errorf("create policy %s: status %d: %s", name, res.StatusCode(), res.Body)
	}
	return *res.JSON201.Id, nil
}

// AssignPolicy assigns policy to app (PUT /applications/{id}/policy) as the
// Policy Administrator (section 5.9).
func AssignPolicy(ctx context.Context, sys System, app *HTTPApp, policy uuid.UUID) error {
	if app.ETag == "" {
		res, err := sys.Admin().GetApplicationWithResponse(ctx, app.ID)
		if err != nil {
			return err
		}
		app.ETag = res.HTTPResponse.Header.Get("ETag")
		if app.ETag == "" {
			return errors.New("application has no ETag")
		}
	}
	res, err := sys.PolicyAdmin().AssignApplicationPolicyWithResponse(ctx, app.ID,
		&adminapi.AssignApplicationPolicyParams{IfMatch: app.ETag},
		adminapi.AssignApplicationPolicyJSONRequestBody{PolicyId: &policy})
	if err != nil {
		return err
	}
	if res.StatusCode() != http.StatusOK {
		return fmt.Errorf("assign policy to %s: status %d", app.Slug, res.StatusCode())
	}
	app.ETag = res.HTTPResponse.Header.Get("ETag")
	return nil
}

// GroupRule is an IF-9 group rule node (FR-POL-02).
func GroupRule(idp uuid.UUID, groups ...string) map[string]any {
	return map[string]any{"rule": "group", "idp": idp.String(), "in": groups}
}

// UserRule is an IF-9 user rule node (FR-POL-02).
func UserRule(idp uuid.UUID, subjects ...string) map[string]any {
	return map[string]any{"rule": "user", "idp": idp.String(), "in": subjects}
}

// BrowserRule is an IF-9 browser rule node (FR-POL-02).
func BrowserRule(families ...string) map[string]any {
	return map[string]any{"rule": "browser", "in": families}
}

// MFARule is an IF-9 mfa rule node that matches the given amr methods
// (FR-IDN-04).
func MFARule(methods ...string) map[string]any {
	return map[string]any{"rule": "mfa", "methods": methods}
}

// All is an IF-9 all node (FR-POL-03).
func All(nodes ...map[string]any) map[string]any {
	all := make([]any, len(nodes))
	for i, n := range nodes {
		all[i] = n
	}
	return map[string]any{"all": all}
}

// SubjectOf returns the identity provider subject of a logged-in user, read
// from the Admin API session record.
func SubjectOf(ctx context.Context, sys System, s *PortalSession) (string, error) {
	res, err := sys.Admin().GetSessionWithResponse(ctx, s.Me.Session.Id)
	if err != nil {
		return "", err
	}
	if res.JSON200 == nil {
		return "", fmt.Errorf("get session: status %d", res.StatusCode())
	}
	return res.JSON200.User.Subject, nil
}

// DeleteHTTPApp removes app (DELETE /applications/{id} with its current
// ETag), so tests that run against long-lived installations leave nothing
// behind. A missing application is not an error.
func DeleteHTTPApp(ctx context.Context, sys System, app *HTTPApp) error {
	got, err := sys.Admin().GetApplicationWithResponse(ctx, app.ID)
	if err != nil {
		return err
	}
	if got.StatusCode() == http.StatusNotFound {
		return nil
	}
	etag := got.HTTPResponse.Header.Get("ETag")
	if etag == "" {
		return fmt.Errorf("application %s: status %d without an ETag", app.Slug, got.StatusCode())
	}
	del, err := sys.Admin().DeleteApplicationWithResponse(ctx, app.ID, &adminapi.DeleteApplicationParams{IfMatch: etag})
	if err != nil {
		return err
	}
	if del.StatusCode() != http.StatusNoContent && del.StatusCode() != http.StatusNotFound {
		return fmt.Errorf("delete application %s: status %d", app.Slug, del.StatusCode())
	}
	return nil
}

// DeletePolicy removes a policy as the Policy Administrator (with its
// current ETag). A missing policy is not an error.
func DeletePolicy(ctx context.Context, sys System, id uuid.UUID) error {
	got, err := sys.PolicyAdmin().GetPolicyWithResponse(ctx, id)
	if err != nil {
		return err
	}
	if got.StatusCode() == http.StatusNotFound {
		return nil
	}
	etag := got.HTTPResponse.Header.Get("ETag")
	if etag == "" {
		return fmt.Errorf("policy %s: status %d without an ETag", id, got.StatusCode())
	}
	del, err := sys.PolicyAdmin().DeletePolicyWithResponse(ctx, id, &adminapi.DeletePolicyParams{IfMatch: etag})
	if err != nil {
		return err
	}
	if del.StatusCode() != http.StatusNoContent && del.StatusCode() != http.StatusNotFound {
		return fmt.Errorf("delete policy %s: status %d", id, del.StatusCode())
	}
	return nil
}
