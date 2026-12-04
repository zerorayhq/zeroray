// Command tourprepare sets up the feature tour kit's applications on a live
// installation (ADR-0061, issue #158, NFR-QA-02): it enrolls the kit's ray
// next to the kit's echo target (test/e2e/tour/kit/compose.echo.yaml) and
// the sample remote-access targets, publishes the applications that the k3d
// profile lists as existing_apps (test/e2e/tour/profiles/k3d.yaml), and
// gives them one policy that allows ZERORAY_E2E_ALLOWED_GROUP. It also
// creates the kit's self-signed certificate (CertificateName), so that the
// certificate list of the installation is not empty (certificates.inventory).
// It reads the
// same ZERORAY_E2E_* variables as the Go suite (ZERORAY_E2E_TARGET=live);
// deploy/ci/k3d-install.sh runs it after writing them.
//
//	go run ./test/e2e/cmd/tourprepare
//
// Running it again replaces the kit's applications and its ray (ray name
// "tour-kit", Compose project zeroray-ray-tour-kit); older kit ray groups
// stay behind. The ray keeps running; ZERORAY_E2E_RAY_STOP_CMD with
// ZERORAY_E2E_RAY_NAME=tour-kit removes it.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/test/e2e/harness"
)

// RayName is the kit ray's name and Compose project suffix.
const RayName = "tour-kit"

// CertificateName and CertificateHost name the kit's self-signed
// certificate. No application uses the host name, so the data plane never
// serves it to a browser.
const (
	CertificateName = "Tour kit certificate"
	CertificateHost = "tour-kit-certificate.zeroray.localhost"
)

// App is one application of the kit, as the k3d profile names it.
type App struct {
	Name      string
	Slug      string
	Protocol  string
	Host      string
	Port      int
	Recording string // remote only: off, on or required
}

// Apps returns the kit's applications. The names must match existing_apps
// of test/e2e/tour/profiles/k3d.yaml (TestAppsMatchK3dProfile).
func Apps(echoHost string, remote []harness.RemoteTarget) []App {
	out := []App{{Name: "Tour kit echo", Slug: "tour-kit-echo", Protocol: "http", Host: echoHost, Port: 8080}}
	label := map[string]string{"ssh": "SSH", "telnet": "Telnet", "vnc": "VNC", "rdp": "RDP"}
	for _, t := range remote {
		out = append(out, App{Name: "Tour kit " + label[t.Protocol], Slug: "tour-kit-" + t.Protocol, Protocol: t.Protocol, Host: t.Host, Port: t.Port, Recording: "off"})
	}
	for _, t := range remote {
		if t.Protocol == "ssh" {
			out = append(out, App{Name: "Tour kit SSH recorded", Slug: "tour-kit-ssh-recorded", Protocol: "ssh", Host: t.Host, Port: t.Port, Recording: "on"})
		}
	}
	return out
}

func main() {
	root, _ := os.Getwd()
	compose := flag.String("compose", filepath.Join(root, "test/e2e/tour/kit/compose.echo.yaml"), "Compose file with the echo target, added to the ray's project")
	echoHost := flag.String("echo-host", "tour-echo", "host name of the echo target as the ray sees it")
	image := flag.String("image", "zeroray/tourkit:ci", "tour kit image (repository:tag) of the echo target")
	flag.Parse()
	if err := run(*compose, *echoHost, *image); err != nil {
		fmt.Fprintln(os.Stderr, "tourprepare:", err)
		os.Exit(1)
	}
}

func run(compose, echoHost, image string) error {
	cfg, err := harness.LoadConfig(harness.EnvFromOS)
	if err != nil {
		return err
	}
	if cfg.Mode != harness.ModeLive {
		return errors.New("set ZERORAY_E2E_TARGET=live; the tour kit needs a real installation")
	}
	if cfg.RayStopCmd == "" {
		return errors.New("ZERORAY_E2E_RAY_STOP_CMD is required (the kit replaces its ray)")
	}
	remote, err := harness.ParseRemoteTargets(os.Getenv("ZERORAY_E2E_REMOTE_TARGETS"))
	if err != nil {
		return err
	}
	user, password := os.Getenv("ZERORAY_E2E_REMOTE_USER"), os.Getenv("ZERORAY_E2E_REMOTE_PASSWORD")
	if len(remote) > 0 && (user == "" || password == "") {
		return errors.New("ZERORAY_E2E_REMOTE_TARGETS needs ZERORAY_E2E_REMOTE_USER and ZERORAY_E2E_REMOTE_PASSWORD")
	}
	sys, err := harness.NewLive(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	apps := Apps(echoHost, remote)

	if err := removeApps(ctx, sys, apps); err != nil {
		return err
	}
	if err := replaceCertificate(ctx, sys); err != nil {
		return err
	}
	// The ray keeps its identity in the Compose volume: remove the
	// previous kit ray, so the new one enrolls with the new token.
	stop := exec.CommandContext(ctx, "sh", "-c", cfg.RayStopCmd) //nolint:gosec // operator-supplied hook
	stop.Env = append(os.Environ(), "ZERORAY_E2E_RAY_NAME="+RayName, "ZERORAY_E2E_RAY_COMPOSE_FILES="+compose)
	_ = stop.Run()

	repo, tag, ok := strings.Cut(image, ":")
	if !ok {
		return fmt.Errorf("-image must be repository:tag, got %s", image)
	}
	// deploy/ci/e2e-ray.sh adds these Compose files to the ray's project.
	_ = os.Setenv("ZERORAY_E2E_RAY_COMPOSE_FILES", compose)
	_ = os.Setenv("TOURKIT_IMAGE", repo)
	_ = os.Setenv("TOURKIT_TAG", tag)
	run := harness.RunID()
	group, err := harness.CreateRayGroup(ctx, sys, RayName+"-"+run)
	if err != nil {
		return err
	}
	_, token, err := harness.CreateEnrollmentToken(ctx, sys, group)
	if err != nil {
		return err
	}
	if _, err := sys.StartRay(ctx, token, RayName); err != nil {
		return err
	}
	if _, err := harness.WaitRayOnline(ctx, sys, group); err != nil {
		return err
	}
	idp, err := sys.IdPID(ctx)
	if err != nil {
		return err
	}
	policy, err := harness.CreatePolicy(ctx, sys, RayName+"-"+run, harness.GroupRule(idp, sys.AllowedGroup()))
	if err != nil {
		return err
	}
	for _, a := range apps {
		created, err := createApp(ctx, sys, group, a, user, password)
		if err != nil {
			return err
		}
		if err := harness.AssignPolicy(ctx, sys, created, policy); err != nil {
			return err
		}
		fmt.Printf("tourprepare: %s (%s, %s:%d) in ray group %s\n", a.Name, a.Protocol, a.Host, a.Port, RayName+"-"+run)
	}
	return nil
}

// removeApps deletes earlier kit applications with the same names.
func removeApps(ctx context.Context, sys harness.System, apps []App) error {
	names := map[string]bool{}
	for _, a := range apps {
		names[a.Name] = true
	}
	q := "Tour kit"
	res, err := sys.Admin().ListApplicationsWithResponse(ctx, &adminapi.ListApplicationsParams{Q: &q})
	if err != nil {
		return err
	}
	if res.JSON200 == nil {
		return fmt.Errorf("list applications: status %d", res.StatusCode())
	}
	for _, a := range res.JSON200.Items {
		if !names[a.Name] || a.Id == nil || a.Etag == nil {
			continue
		}
		del, err := sys.Admin().DeleteApplicationWithResponse(ctx, *a.Id, &adminapi.DeleteApplicationParams{IfMatch: *a.Etag})
		if err != nil {
			return err
		}
		if del.StatusCode() != http.StatusNoContent && del.StatusCode() != http.StatusNotFound {
			return fmt.Errorf("delete earlier kit application %s: status %d", a.Name, del.StatusCode())
		}
	}
	return nil
}

func createApp(ctx context.Context, sys harness.System, group uuid.UUID, a App, user, password string) (*harness.HTTPApp, error) {
	body := map[string]any{
		"name": a.Name, "slug": a.Slug, "protocol": a.Protocol, "ray_group_id": group, "enabled": true,
		"target": map[string]any{"host": a.Host, "port": a.Port},
	}
	if a.Protocol == "http" || a.Protocol == "https" {
		body["http"] = map[string]any{"identity_headers": false}
	} else {
		pw := password
		if a.Protocol == "vnc" && len(pw) > 8 {
			pw = pw[:8] // VNC authentication uses the first 8 characters
		}
		remote := map[string]any{
			"clipboard": false, "file_transfer": false,
			"credentials": map[string]any{"mode": "stored", "username": user, "password": pw},
			"recording":   map[string]any{"mode": a.Recording},
		}
		if a.Protocol == "rdp" {
			// The sample RDP target uses a self-signed certificate.
			remote["rdp"] = map[string]any{"security": "any", "ignore_certificate": true}
		}
		body["remote"] = remote
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	res, err := sys.Admin().CreateApplicationWithBodyWithResponse(ctx, "application/json", bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	if res.JSON201 == nil || res.JSON201.Id == nil {
		// The body may echo the request; never print it, it holds the password.
		return nil, fmt.Errorf("create kit application %s: status %d", a.Slug, res.StatusCode())
	}
	out := &harness.HTTPApp{ID: *res.JSON201.Id, Slug: a.Slug, Name: a.Name, Group: group}
	out.ETag = res.HTTPResponse.Header.Get("ETag")
	if out.ETag == "" && res.JSON201.Etag != nil {
		out.ETag = *res.JSON201.Etag
	}
	return out, nil
}

// replaceCertificate deletes earlier kit certificates and creates a new
// self-signed one, valid for 90 days (section 5.10).
func replaceCertificate(ctx context.Context, sys harness.System) error {
	src := adminapi.ListCertificatesParamsSource("self_signed")
	res, err := sys.Admin().ListCertificatesWithResponse(ctx, &adminapi.ListCertificatesParams{Source: &src})
	if err != nil {
		return err
	}
	if res.JSON200 == nil {
		return fmt.Errorf("list certificates: status %d", res.StatusCode())
	}
	for _, c := range res.JSON200.Items {
		if c.Name != CertificateName || c.Id == nil || c.Etag == nil {
			continue
		}
		del, err := sys.Admin().DeleteCertificateWithResponse(ctx, *c.Id, &adminapi.DeleteCertificateParams{IfMatch: *c.Etag})
		if err != nil {
			return err
		}
		if del.StatusCode() != http.StatusNoContent && del.StatusCode() != http.StatusNotFound {
			return fmt.Errorf("delete earlier kit certificate: status %d", del.StatusCode())
		}
	}
	raw, err := json.Marshal(map[string]any{"name": CertificateName, "source": "self_signed", "hostnames": []string{CertificateHost}})
	if err != nil {
		return err
	}
	cr, err := sys.Admin().CreateCertificateWithBodyWithResponse(ctx, "application/json", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	if cr.JSON201 == nil {
		return fmt.Errorf("create kit certificate: status %d", cr.StatusCode())
	}
	fmt.Printf("tourprepare: %s (self_signed, %s)\n", CertificateName, CertificateHost)
	return nil
}
