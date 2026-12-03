package harness

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	enrollapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/enroll"
)

// System is the installation under test as the scenarios see it.
type System interface {
	Mode() Mode
	// Admin is an IF-1 client authenticated as a System Administrator.
	Admin() *adminapi.ClientWithResponses
	// PolicyAdmin is an IF-1 client allowed to write policies and policy
	// assignments (Policy Administrator, section 5.9).
	PolicyAdmin() *adminapi.ClientWithResponses
	// Transport reaches the portal, application and enrollment hosts.
	Transport() http.RoundTripper
	PortalURL() string
	EnrollURL() string
	// AppURL is the public URL of an application slug (FR-ACC-02).
	AppURL(slug string) string
	// Users returns a user in AllowedGroup and one outside it.
	Users() (allowed, denied User)
	AllowedGroup() string
	// IdPID is the identity provider the test users log in with.
	IdPID(ctx context.Context) (uuid.UUID, error)
	// StartRay runs a ray with an enrollment token (flow C step
	// 2) and returns a function that removes it.
	StartRay(ctx context.Context, token, name string) (stop func(), err error)
	// Target is the sample web application as seen from the ray and a
	// string its response contains.
	Target() (host string, port int, expect string)
	TOTP() *TOTPStore
	Timeout() time.Duration
}

// NewLive connects to a real installation described by c.
func NewLive(c Config) (System, error) {
	if c.Mode != ModeLive {
		return nil, errors.New("NewLive needs a live configuration")
	}
	rt, err := Transport(c.CAFile, c.Resolve)
	if err != nil {
		return nil, err
	}
	admin, err := AdminClient(c.AdminURL, c.AdminToken, rt)
	if err != nil {
		return nil, err
	}
	totp, err := OpenTOTPStore(c.TOTPFile)
	if err != nil {
		return nil, err
	}
	policyAdmin := admin
	if c.PolicyAdminToken != "" && c.PolicyAdminToken != c.AdminToken {
		if policyAdmin, err = AdminClient(c.AdminURL, c.PolicyAdminToken, rt); err != nil {
			return nil, err
		}
	}
	return &live{c: c, rt: rt, admin: admin, policyAdmin: policyAdmin, totp: totp}, nil
}

// AdminClient returns an IF-1 client that sends token as a bearer token.
func AdminClient(baseURL, token string, rt http.RoundTripper) (*adminapi.ClientWithResponses, error) {
	return adminapi.NewClientWithResponses(baseURL,
		adminapi.WithHTTPClient(&http.Client{Transport: rt, Timeout: 30 * time.Second}),
		adminapi.WithRequestEditorFn(func(_ context.Context, r *http.Request) error {
			r.Header.Set("Authorization", "Bearer "+token)
			return nil
		}))
}

// EnrollClient returns an IF-4 client for the enrollment origin.
func EnrollClient(sys System) (*enrollapi.ClientWithResponses, error) {
	return enrollapi.NewClientWithResponses(sys.EnrollURL(),
		enrollapi.WithHTTPClient(&http.Client{Transport: sys.Transport(), Timeout: 30 * time.Second}))
}

type live struct {
	c           Config
	rt          http.RoundTripper
	admin       *adminapi.ClientWithResponses
	policyAdmin *adminapi.ClientWithResponses
	totp        *TOTPStore
}

func (l *live) Mode() Mode                           { return ModeLive }
func (l *live) Admin() *adminapi.ClientWithResponses { return l.admin }

// PolicyAdmin implements System.
func (l *live) PolicyAdmin() *adminapi.ClientWithResponses { return l.policyAdmin }

func (l *live) Transport() http.RoundTripper { return l.rt }
func (l *live) PortalURL() string            { return l.c.PortalURL }
func (l *live) EnrollURL() string            { return l.c.EnrollURL }
func (l *live) Users() (User, User)          { return l.c.Allowed, l.c.Denied }
func (l *live) AllowedGroup() string         { return l.c.AllowedGroup }
func (l *live) TOTP() *TOTPStore             { return l.totp }
func (l *live) Timeout() time.Duration       { return l.c.Timeout }
func (l *live) Target() (string, int, string) {
	return l.c.TargetHost, l.c.TargetPort, l.c.TargetExpect
}

// AdminURL is the IF-1 base URL including /api/admin/v1.
func (l *live) AdminURL() string { return l.c.AdminURL }

// Approver returns the user who decides access requests in the admin UI and
// a group of theirs (ADR-0069).
func (l *live) Approver() (User, string) { return l.c.Approver, l.c.ApproverGroup }

// CanStopRay reports whether the ray of a scenario can be
// stopped (ZERORAY_E2E_RAY_STOP_CMD).
func (l *live) CanStopRay() bool { return l.c.RayStopCmd != "" }

func (l *live) AppURL(slug string) string {
	u, _ := url.Parse(l.c.PortalURL) // validated by LoadConfig
	return u.Scheme + "://" + slug + "." + l.c.AppDomain + portSuffix(u) + "/"
}

func (l *live) IdPID(ctx context.Context) (uuid.UUID, error) {
	if l.c.IdPID != "" {
		return uuid.Parse(l.c.IdPID)
	}
	res, err := l.admin.ListIdentityProvidersWithResponse(ctx, &adminapi.ListIdentityProvidersParams{})
	if err != nil {
		return uuid.Nil, err
	}
	if res.JSON200 == nil {
		return uuid.Nil, fmt.Errorf("list identity providers: status %d", res.StatusCode())
	}
	for _, p := range res.JSON200.Items {
		if p.Enabled && p.Id != nil {
			return *p.Id, nil
		}
	}
	return uuid.Nil, errors.New("no enabled identity provider; set ZERORAY_E2E_IDP_ID or configure one")
}

func (l *live) StartRay(ctx context.Context, token, name string) (func(), error) {
	env := append(os.Environ(),
		"ZERORAY_E2E_ENROLLMENT_TOKEN="+token,
		"ZERORAY_E2E_RAY_NAME="+name,
		"ZERORAY_E2E_ENROLL_URL="+l.c.EnrollURL,
	)
	if err := runShell(ctx, l.c.RayCmd, env, token, l.c.AdminToken, l.c.PolicyAdminToken, l.c.Allowed.Password, l.c.Denied.Password, l.c.Approver.Password); err != nil {
		return nil, fmt.Errorf("start ray: %w", err)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			if l.c.RayStopCmd == "" {
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			if err := runShell(ctx, l.c.RayStopCmd, append(os.Environ(), "ZERORAY_E2E_RAY_NAME="+name), token, l.c.AdminToken, l.c.PolicyAdminToken, l.c.Allowed.Password, l.c.Denied.Password, l.c.Approver.Password); err != nil {
				fmt.Fprintf(os.Stderr, "e2e: stop ray %s: %v\n", name, err)
			}
		})
	}, nil
}

// runShell runs an operator-supplied command. Its output ends up in test
// logs through the returned error, so every secret value is redacted first:
// the enrollment token stays valid for an hour after a failed start.
func runShell(ctx context.Context, script string, env []string, secrets ...string) error {
	cmd := exec.CommandContext(ctx, "sh", "-c", script) //nolint:gosec // operator-supplied hook
	cmd.Env = env
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		tail := Redact(out.String(), secrets...)
		if len(tail) > 2000 {
			tail = tail[len(tail)-2000:]
		}
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(tail))
	}
	return nil
}

// Redact replaces every non-empty secret in s.
func Redact(s string, secrets ...string) string {
	for _, v := range secrets {
		if len(v) >= 4 {
			s = strings.ReplaceAll(s, v, "[redacted]")
		}
	}
	return s
}
