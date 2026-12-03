// Package harness drives an ZeroRay installation as a black box for the
// end-to-end suite of WS13 (specification sections 4.3, 4.5, 10 WS13 and 11).
//
// A System is either live (a real installation, for example the k3d install
// of WS12, configured through environment variables) or simulated (package
// sim: the contract fakes of internal/contracts/fakes with a small stateful
// model behind them). The scenarios in test/e2e run unchanged against both, so
// the suite and its contract usage are checked on every pull request before
// the real components exist (ADR-0012).
package harness

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Mode names how a System is backed.
type Mode string

const (
	// ModeSim runs the scenarios against the simulated system (package sim).
	ModeSim Mode = "sim"
	// ModeLive runs the scenarios against a real installation.
	ModeLive Mode = "live"
)

// TargetMarker is logged by every scenario so that the traceability report
// can tell evidence from a live installation from simulated runs.
const TargetMarker = "zeroray-e2e-target="

// User is a test user at the identity provider.
type User struct {
	Username string
	Password string
}

// Config is the live-mode configuration, read from ZERORAY_E2E_*
// variables. No value is ever logged; passwords and tokens stay in memory.
type Config struct {
	Mode Mode

	// AdminURL is the IF-1 base URL including /api/admin/v1.
	AdminURL string
	// AdminToken is an API token (or the WS2 bootstrap token) sent as
	// Authorization: Bearer.
	AdminToken string
	// PolicyAdminToken is the token used for policy writes, which section
	// 5.9 gives to the Policy Administrator role. Empty means AdminToken.
	PolicyAdminToken string
	// PortalURL is the portal origin, https://portal.<base-domain>.
	PortalURL string
	// AppDomain is the base domain for application hostnames; applications
	// are published at https://<slug>.<AppDomain>/.
	AppDomain string
	// EnrollURL is the IF-4 origin, https://tunnel.<base-domain>.
	EnrollURL string
	// CAFile is a PEM bundle trusted in addition to the system roots, for
	// self-signed development certificates (FR-CRT-01).
	CAFile string
	// Resolve maps host names (exact or "*.suffix") to host:port, so that a
	// k3d install works without DNS records or /etc/hosts entries.
	Resolve map[string]string
	// IdPID selects the identity provider; empty means the first enabled one.
	IdPID string

	// Allowed is in AllowedGroup; Denied is not.
	Allowed      User
	Denied       User
	AllowedGroup string
	// Approver logs in to the admin UI through the identity provider's
	// admin_client and decides access requests (ADR-0069); ApproverGroup is
	// an identity provider group the approver is in, which the access
	// request scenario maps to the Access Approver role for its run. Default:
	// the allowed user and AllowedGroup.
	Approver      User
	ApproverGroup string
	// TOTPFile stores the TOTP secrets the harness enrolls (mode 0600, outside
	// the repository); the Playwright suite reads and writes the same file.
	TOTPFile string

	// RayCmd starts a ray (sh -c). It receives
	// ZERORAY_E2E_ENROLLMENT_TOKEN, ZERORAY_E2E_RAY_NAME and
	// ZERORAY_E2E_ENROLL_URL in its environment. RayStopCmd removes
	// it again and receives ZERORAY_E2E_RAY_NAME.
	RayCmd     string
	RayStopCmd string

	// TargetHost and TargetPort address the sample web application as seen
	// from the ray; TargetExpect is a string its response contains.
	TargetHost   string
	TargetPort   int
	TargetExpect string

	// Fault injection hooks of the drills (sh -c, optional; the drills skip
	// without them). ControlPlaneStopCmd makes the control plane
	// unreachable for the data plane and returns once it is;
	// ControlPlaneStartCmd brings it back and returns once it serves again.
	// DataPlaneKillCmd kills one data plane replica without a graceful
	// shutdown. DataPlaneReplicas is the number of data plane replicas
	// behind the public address (0: unknown).
	ControlPlaneStopCmd  string
	ControlPlaneStartCmd string
	DataPlaneKillCmd     string
	DataPlaneReplicas    int
	// DatabaseKillCmd kills the PostgreSQL primary without a graceful
	// shutdown (NFR-HA-03).
	DatabaseKillCmd string
	// OutageHold is how long the control plane drill keeps the control
	// plane away while established sessions must keep working (NFR-HA-02:
	// at least 5 minutes).
	OutageHold time.Duration

	// Timeout bounds every wait for an eventually consistent state.
	Timeout time.Duration
}

// LoadConfig reads the configuration. Without ZERORAY_E2E_TARGET or with
// the value "sim" it returns a sim configuration and ignores the rest.
func LoadConfig(getenv func(string) string) (Config, error) {
	c := Config{Mode: Mode(strings.TrimSpace(getenv("ZERORAY_E2E_TARGET")))}
	if c.Mode == "" {
		c.Mode = ModeSim
	}
	c.Timeout = 60 * time.Second
	if v := getenv("ZERORAY_E2E_TIMEOUT"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return c, fmt.Errorf("ZERORAY_E2E_TIMEOUT: %w", err)
		}
		c.Timeout = d
	}
	switch c.Mode {
	case ModeSim:
		return c, nil
	case ModeLive:
	default:
		return c, fmt.Errorf("ZERORAY_E2E_TARGET must be %q or %q, not %q", ModeSim, ModeLive, c.Mode)
	}

	var missing []string
	need := func(name string) string {
		v := strings.TrimSpace(getenv(name))
		if v == "" {
			missing = append(missing, name)
		}
		return v
	}
	c.AdminURL = strings.TrimRight(need("ZERORAY_E2E_ADMIN_URL"), "/")
	c.AdminToken = need("ZERORAY_E2E_ADMIN_TOKEN")
	c.PolicyAdminToken = or(strings.TrimSpace(getenv("ZERORAY_E2E_POLICY_ADMIN_TOKEN")), c.AdminToken)
	c.PortalURL = strings.TrimRight(need("ZERORAY_E2E_PORTAL_URL"), "/")
	c.Allowed = User{Username: or(getenv("ZERORAY_E2E_ALLOWED_USER"), "bob"), Password: need("ZERORAY_E2E_ALLOWED_PASSWORD")}
	c.Denied = User{Username: or(getenv("ZERORAY_E2E_DENIED_USER"), "carol"), Password: need("ZERORAY_E2E_DENIED_PASSWORD")}
	c.TOTPFile = need("ZERORAY_E2E_TOTP_FILE")
	c.RayCmd = need("ZERORAY_E2E_RAY_CMD")
	c.TargetHost = need("ZERORAY_E2E_TARGET_HOST")
	if len(missing) > 0 {
		return c, fmt.Errorf("live mode needs %s", strings.Join(missing, ", "))
	}

	c.AllowedGroup = or(getenv("ZERORAY_E2E_ALLOWED_GROUP"), "engineering")
	c.Approver = c.Allowed
	if u := strings.TrimSpace(getenv("ZERORAY_E2E_APPROVER_USER")); u != "" {
		c.Approver = User{Username: u, Password: getenv("ZERORAY_E2E_APPROVER_PASSWORD")}
		if c.Approver.Password == "" {
			return c, errors.New("ZERORAY_E2E_APPROVER_USER needs ZERORAY_E2E_APPROVER_PASSWORD")
		}
	}
	c.ApproverGroup = or(getenv("ZERORAY_E2E_APPROVER_GROUP"), c.AllowedGroup)
	c.RayStopCmd = getenv("ZERORAY_E2E_RAY_STOP_CMD")
	c.CAFile = getenv("ZERORAY_E2E_CA_FILE")
	c.IdPID = getenv("ZERORAY_E2E_IDP_ID")
	c.TargetExpect = or(getenv("ZERORAY_E2E_TARGET_EXPECT"), "X-Zeroray-User")
	port, err := strconv.Atoi(or(getenv("ZERORAY_E2E_TARGET_PORT"), "80"))
	if err != nil || port < 1 || port > 65535 {
		return c, errors.New("ZERORAY_E2E_TARGET_PORT must be a TCP port")
	}
	c.TargetPort = port

	pu, err := url.Parse(c.PortalURL)
	if err != nil || pu.Host == "" {
		return c, errors.New("ZERORAY_E2E_PORTAL_URL must be an absolute URL")
	}
	host := pu.Hostname()
	c.AppDomain = or(getenv("ZERORAY_E2E_APP_DOMAIN"), strings.TrimPrefix(host, "portal."))
	c.EnrollURL = strings.TrimRight(or(getenv("ZERORAY_E2E_ENROLL_URL"), pu.Scheme+"://tunnel."+c.AppDomain+portSuffix(pu)), "/")

	c.ControlPlaneStopCmd = getenv("ZERORAY_E2E_CONTROLPLANE_STOP_CMD")
	c.ControlPlaneStartCmd = getenv("ZERORAY_E2E_CONTROLPLANE_START_CMD")
	if (c.ControlPlaneStopCmd == "") != (c.ControlPlaneStartCmd == "") {
		return c, errors.New("ZERORAY_E2E_CONTROLPLANE_STOP_CMD and ZERORAY_E2E_CONTROLPLANE_START_CMD go together")
	}
	c.DataPlaneKillCmd = getenv("ZERORAY_E2E_DATAPLANE_KILL_CMD")
	c.DatabaseKillCmd = getenv("ZERORAY_E2E_DATABASE_KILL_CMD")
	if c.DataPlaneReplicas, err = strconv.Atoi(or(getenv("ZERORAY_E2E_DATAPLANE_REPLICAS"), "0")); err != nil || c.DataPlaneReplicas < 0 {
		return c, errors.New("ZERORAY_E2E_DATAPLANE_REPLICAS must be a number of replicas")
	}
	c.OutageHold = 5 * time.Minute
	if v := getenv("ZERORAY_E2E_OUTAGE_HOLD"); v != "" {
		if c.OutageHold, err = time.ParseDuration(v); err != nil || c.OutageHold <= 0 {
			return c, errors.New("ZERORAY_E2E_OUTAGE_HOLD must be a positive duration")
		}
	}

	c.Resolve, err = ParseResolve(getenv("ZERORAY_E2E_RESOLVE"))
	if err != nil {
		return c, err
	}
	return c, nil
}

// ParseResolve parses "host=addr,*.suffix=addr" into a map.
func ParseResolve(s string) (map[string]string, error) {
	m := map[string]string{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		host, addr, ok := strings.Cut(part, "=")
		if !ok || host == "" || !strings.Contains(addr, ":") {
			return nil, fmt.Errorf("ZERORAY_E2E_RESOLVE entry %q must be host=ip:port", part)
		}
		m[strings.ToLower(host)] = addr
	}
	return m, nil
}

// EnvFromOS is LoadConfig's usual argument.
func EnvFromOS(name string) string { return os.Getenv(name) }

func or(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return strings.TrimSpace(v)
}

func portSuffix(u *url.URL) string {
	if p := u.Port(); p != "" {
		return ":" + p
	}
	return ""
}
