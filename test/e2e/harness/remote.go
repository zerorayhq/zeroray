package harness

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/google/uuid"
)

// RemoteTarget is a sample remote-access target as seen from the ray
// (deploy/ci/e2e-ray.sh, ZERORAY_E2E_REMOTE_TARGETS).
type RemoteTarget struct {
	Protocol string // ssh, telnet, vnc or rdp
	Host     string
	Port     int
}

// ParseRemoteTargets parses "ssh=target-ssh:22,vnc=target-vnc:5900".
func ParseRemoteTargets(s string) ([]RemoteTarget, error) {
	var out []RemoteTarget
	for _, item := range strings.Split(s, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		proto, addr, ok := strings.Cut(item, "=")
		if !ok {
			return nil, fmt.Errorf("remote target %q: want protocol=host:port", item)
		}
		switch proto {
		case "ssh", "telnet", "vnc", "rdp":
		default:
			return nil, fmt.Errorf("remote target %q: unknown protocol %q", item, proto)
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("remote target %q: %w", item, err)
		}
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("remote target %q: bad port", item)
		}
		out = append(out, RemoteTarget{Protocol: proto, Host: host, Port: p})
	}
	return out, nil
}

// CreateRemoteApp publishes a remote-access application (FR-ACC-03) with
// stored target credentials (FR-ACC-06), clipboard and file transfer off
// (FR-ACC-05) and recording off. The returned HTTPApp carries the ID, name
// and ETag; its URL is not used for remote applications.
func CreateRemoteApp(ctx context.Context, sys System, group uuid.UUID, slug, name string, t RemoteTarget, user, password string) (*HTTPApp, error) {
	remote := map[string]any{
		"clipboard": false, "file_transfer": false,
		"credentials": map[string]any{"mode": "stored", "username": user, "password": password},
		"recording":   map[string]any{"mode": "off"},
	}
	if t.Protocol == "rdp" {
		// The sample RDP target uses a self-signed certificate.
		remote["rdp"] = map[string]any{"security": "any", "ignore_certificate": true}
	}
	body, err := json.Marshal(map[string]any{
		"name": name, "slug": slug, "protocol": t.Protocol, "ray_group_id": group, "enabled": true,
		"target": map[string]any{"host": t.Host, "port": t.Port}, "remote": remote,
	})
	if err != nil {
		return nil, err
	}
	res, err := sys.Admin().CreateApplicationWithBodyWithResponse(ctx, "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if res.JSON201 == nil || res.JSON201.Id == nil {
		// The body may echo the request; never print it, it holds the password.
		return nil, fmt.Errorf("create %s application %s: status %d", t.Protocol, slug, res.StatusCode())
	}
	a := &HTTPApp{ID: *res.JSON201.Id, Slug: slug, Name: name, Group: group}
	a.ETag = res.HTTPResponse.Header.Get("ETag")
	if a.ETag == "" && res.JSON201.Etag != nil {
		a.ETag = *res.JSON201.Etag
	}
	return a, nil
}
