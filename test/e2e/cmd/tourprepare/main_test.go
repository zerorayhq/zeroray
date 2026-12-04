package main

import (
	"os"
	"path/filepath"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/zerorayhq/zeroray/test/e2e/harness"
)

// TestAppsMatchK3dProfileNFRQA02: the applications the kit publishes are
// exactly the existing applications of the k3d tour profile, with the same
// protocol and recording mode, so the tour's start-up probe finds them.
func TestAppsMatchK3dProfileNFRQA02(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "tour", "profiles", "k3d.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		ExistingApps []struct {
			Name      string `yaml:"name"`
			Protocol  string `yaml:"protocol"`
			Recording string `yaml:"recording"`
		} `yaml:"existing_apps"`
	}
	if err := yaml.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	remote, err := harness.ParseRemoteTargets("ssh=target-ssh:22,telnet=target-telnet:23,vnc=target-vnc:5900,rdp=target-rdp:3389")
	if err != nil {
		t.Fatal(err)
	}
	apps := Apps("tour-echo", remote)
	if len(apps) != len(p.ExistingApps) {
		t.Fatalf("the kit publishes %d applications, the k3d profile lists %d", len(apps), len(p.ExistingApps))
	}
	for i, a := range apps {
		want := p.ExistingApps[i]
		rec := want.Recording
		if rec == "" && a.Protocol != "http" {
			rec = "off"
		}
		if a.Name != want.Name || a.Protocol != want.Protocol || a.Recording != rec {
			t.Errorf("application %d: kit %s/%s/%s, profile %s/%s/%s", i, a.Name, a.Protocol, a.Recording, want.Name, want.Protocol, rec)
		}
	}
}
