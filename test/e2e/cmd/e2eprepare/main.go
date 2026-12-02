// Command e2eprepare sets up a live installation for the browser suite in
// test/e2e/browser (flows A and B in four browsers, FR-ACC-01): it runs flow
// C, publishes the sample web application and, when
// ZERORAY_E2E_REMOTE_TARGETS is set, one remote-access application per
// sample target with stored credentials (ZERORAY_E2E_REMOTE_USER and
// ZERORAY_E2E_REMOTE_PASSWORD), allows ZERORAY_E2E_ALLOWED_GROUP and
// writes a fixture file the Playwright tests read. It reads the same
// ZERORAY_E2E_* variables as the Go suite and needs ZERORAY_E2E_TARGET=live.
//
//	go run ./test/e2e/cmd/e2eprepare -out bin/e2e/browser-fixture.json
//
// The ray keeps running; ZERORAY_E2E_RAY_STOP_CMD removes it.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/zerorayhq/zeroray/test/e2e/harness"
)

// Fixture is what the browser suite reads. It holds no secret.
type Fixture struct {
	PortalURL string `json:"portal_url"`
	AppURL    string `json:"app_url"`
	AppName   string `json:"app_name"`
	AppID     string `json:"app_id"`
	RayName   string `json:"ray_name"`
	Expect    string `json:"expect"`
	// IdPID is the identity provider the policy names; the browser
	// suite signs in through it (auth/start?idp=).
	IdPID string `json:"idp_id"`
	// RemoteApps lists the remote-access applications (flow B).
	RemoteApps []RemoteApp `json:"remote_apps"`
}

// RemoteApp is a published remote-access application.
type RemoteApp struct {
	Protocol string `json:"protocol"`
	ID       string `json:"id"`
	Name     string `json:"name"`
}

func main() {
	out := flag.String("out", "bin/e2e/browser-fixture.json", "fixture file to write")
	flag.Parse()
	if err := run(*out); err != nil {
		fmt.Fprintln(os.Stderr, "e2eprepare:", err)
		os.Exit(1)
	}
}

func run(out string) error {
	cfg, err := harness.LoadConfig(harness.EnvFromOS)
	if err != nil {
		return err
	}
	if cfg.Mode != harness.ModeLive {
		return errors.New("set ZERORAY_E2E_TARGET=live; the browser suite needs a real installation")
	}
	sys, err := harness.NewLive(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	run := harness.RunID()
	idp, err := sys.IdPID(ctx)
	if err != nil {
		return err
	}
	name := "e2e-browser-" + run
	conn, err := harness.EnrollRay(ctx, sys, name)
	if err != nil {
		return err
	}
	app, err := harness.CreateHTTPApp(ctx, sys, conn.GroupID, "e2e-browser-"+run, "E2E browser "+run)
	if err != nil {
		return err
	}
	policy, err := harness.CreatePolicy(ctx, sys, "e2e-browser-"+run, harness.GroupRule(idp, sys.AllowedGroup()))
	if err != nil {
		return err
	}
	if err := harness.AssignPolicy(ctx, sys, app, policy); err != nil {
		return err
	}
	remote, err := remoteApps(ctx, sys, conn.GroupID, policy, run)
	if err != nil {
		return err
	}
	_, _, expect := sys.Target()
	b, err := json.MarshalIndent(Fixture{PortalURL: sys.PortalURL(), AppURL: app.URL, AppName: app.Name, AppID: app.ID.String(),
		RayName: name, Expect: expect, IdPID: idp.String(), RemoteApps: remote}, "", "  ")
	if err != nil {
		return err
	}
	// The CI job runs before anything created bin/e2e.
	if err := os.MkdirAll(filepath.Dir(out), 0o700); err != nil {
		return err
	}
	return os.WriteFile(out, append(b, '\n'), 0o600)
}

// remoteApps publishes one remote-access application per sample target in
// group and assigns policy to each (flow B, section 4.4).
func remoteApps(ctx context.Context, sys harness.System, group, policy uuid.UUID, run string) ([]RemoteApp, error) {
	targets, err := harness.ParseRemoteTargets(os.Getenv("ZERORAY_E2E_REMOTE_TARGETS"))
	if err != nil {
		return nil, err
	}
	out := []RemoteApp{}
	if len(targets) == 0 {
		return out, nil
	}
	user, password := os.Getenv("ZERORAY_E2E_REMOTE_USER"), os.Getenv("ZERORAY_E2E_REMOTE_PASSWORD")
	if user == "" || password == "" {
		return nil, errors.New("ZERORAY_E2E_REMOTE_TARGETS needs ZERORAY_E2E_REMOTE_USER and ZERORAY_E2E_REMOTE_PASSWORD")
	}
	for _, t := range targets {
		pw := password
		if t.Protocol == "vnc" && len(pw) > 8 {
			pw = pw[:8] // VNC authentication uses the first 8 characters
		}
		slug := "e2e-" + t.Protocol + "-" + run
		app, err := harness.CreateRemoteApp(ctx, sys, group, slug, "E2E "+strings.ToUpper(t.Protocol)+" "+run, t, user, pw)
		if err != nil {
			return nil, err
		}
		if err := harness.AssignPolicy(ctx, sys, app, policy); err != nil {
			return nil, err
		}
		out = append(out, RemoteApp{Protocol: t.Protocol, ID: app.ID.String(), Name: app.Name})
	}
	return out, nil
}
