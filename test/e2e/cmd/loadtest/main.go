// Command loadtest runs the WS13 load test (package test/e2e/load) against a
// live installation at the NFR-PERF-01 sizing and writes its report. It reads
// the same ZERORAY_E2E_* variables as the end-to-end suite
// (test/e2e/README.md) and needs ZERORAY_E2E_TARGET=live.
//
//	ZERORAY_LOAD_USERS_FILE=bin/e2e/load-users.txt \
//	go run ./test/e2e/cmd/loadtest -out bin/e2e/load-report.md \
//	  -dataplane-metrics https://dp-0:9090/metrics,https://dp-1:9090/metrics \
//	  -controlplane-metrics https://cp:9090/metrics
//
// The users file holds one "username:password" per line, every user in
// ZERORAY_E2E_ALLOWED_GROUP; it is read, never printed. Without it the
// allowed test user holds every session. Each user's logins run one after
// another at one TOTP code per 30 s, so the run refuses to start when that
// would take longer than an hour. The run publishes applications, ray
// groups and an allow policy that it does not remove, so it needs
// -disposable, which confirms that the target is a test installation.
// Exit status 1 means the report failed or is incomplete, 2 that the run
// could not complete.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/zerorayhq/zeroray/test/e2e/harness"
	"github.com/zerorayhq/zeroray/test/e2e/load"
)

func main() {
	code, err := run(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "loadtest:", err)
	}
	os.Exit(code)
}

func run(args []string) (int, error) {
	fs := flag.NewFlagSet("loadtest", flag.ContinueOnError)
	sessions := fs.Int("sessions", load.SizingSessions, "concurrent sessions")
	apps := fs.Int("apps", load.SizingApps, "published applications")
	rays := fs.Int("rays", load.SizingRays, "rays, one group each")
	perSession := fs.Int("apps-per-session", 4, "applications each session uses")
	duration := fs.Duration("duration", 5*time.Minute, "measured phase")
	think := fs.Duration("think", time.Second, "pause between two requests of one session")
	loginInterval := fs.Duration("login-interval", 1300*time.Millisecond, "least time between two login starts: every login comes from this one client address, below the data plane's per-address rate limit (0: no pacing)")
	dp := fs.String("dataplane-metrics", "", "comma-separated data plane /metrics URLs (NFR-PERF-02)")
	cp := fs.String("controlplane-metrics", "", "comma-separated control plane /metrics URLs (NFR-PERF-03 evaluation, NFR-PERF-04 decision)")
	requestTimeout := fs.Duration("request-timeout", 2*time.Second, "timeout of one request")
	out := fs.String("out", "", "write the Markdown report here as well as to stdout")
	disposable := fs.Bool("disposable", false, "confirm that the target is a test installation: the run leaves its applications, ray groups and allow policy behind")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}
	if !*disposable {
		return 2, errors.New("pass -disposable to confirm that the target is a test installation; the run publishes applications and an allow policy that it does not remove")
	}
	cfg, err := harness.LoadConfig(harness.EnvFromOS)
	if err != nil {
		return 2, err
	}
	if cfg.Mode != harness.ModeLive {
		return 2, errors.New("set ZERORAY_E2E_TARGET=live; the load test needs a real installation")
	}
	sys, err := harness.NewLive(cfg)
	if err != nil {
		return 2, err
	}
	allowed, _ := sys.Users()
	users := []harness.User{allowed}
	if f := os.Getenv("ZERORAY_LOAD_USERS_FILE"); f != "" {
		if users, err = readUsers(f); err != nil {
			return 2, err
		}
	}
	logins := loginTime(*sessions, len(users), *loginInterval)
	if logins > maxLoginTime {
		return 2, fmt.Errorf("%d sessions from %d users need about %s of logins (one TOTP code per user every 30 s, -login-interval between two starts), more than %s: list more users in ZERORAY_LOAD_USERS_FILE",
			*sessions, len(users), logins, maxLoginTime)
	}
	ctx, cancel := context.WithTimeout(context.Background(), logins+*duration+time.Hour)
	defer cancel()
	r, err := load.Run(ctx, sys, load.Config{
		Sessions: *sessions, Apps: *apps, Rays: *rays, AppsPerSession: *perSession,
		Duration: *duration, Think: *think, LoginInterval: *loginInterval, RequestTimeout: *requestTimeout, Users: users,
		DataPlaneMetrics: split(*dp), ControlPlaneMetrics: split(*cp),
		MetricsClient: &http.Client{Transport: sys.Transport(), Timeout: 10 * time.Second},
		Logf:          func(f string, a ...any) { fmt.Fprintf(os.Stderr, "loadtest: "+f+"\n", a...) },
	})
	if err != nil {
		return 2, err
	}
	md := r.Markdown()
	fmt.Print(md)
	if *out != "" {
		if err := os.WriteFile(*out, []byte(md), 0o600); err != nil {
			return 2, err
		}
	}
	if !r.Passed() {
		return 1, nil
	}
	return 0, nil
}

// maxLoginTime bounds the login phase the run accepts.
const maxLoginTime = time.Hour

// loginTime estimates the login phase: users log in in parallel, each
// user's sessions one after another, one TOTP code per 30 s, and no two
// login starts closer than interval.
func loginTime(sessions, users int, interval time.Duration) time.Duration {
	perUser := (sessions + users - 1) / users
	return max(time.Duration(perUser)*30*time.Second, time.Duration(sessions)*interval)
}

func split(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func readUsers(path string) ([]harness.User, error) {
	f, err := os.Open(path) //nolint:gosec // operator-supplied path
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var users []harness.User
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, pw, ok := strings.Cut(line, ":")
		if !ok || name == "" || pw == "" {
			return nil, fmt.Errorf("%s line %d: want username:password", path, n)
		}
		users = append(users, harness.User{Username: name, Password: pw})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(users) == 0 {
		return nil, fmt.Errorf("%s holds no user", path)
	}
	return users, nil
}
