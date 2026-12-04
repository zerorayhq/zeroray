package deploy_test

import (
	"path/filepath"
	"testing"
)

// TestControlPlaneMigrateInitContainer_NFR_OPS_01 checks that the chart
// applies the schema migrations in an init container, which no startup probe
// limits, before the control plane server starts (issue #130, ADR-0073).
func TestControlPlaneMigrateInitContainer_NFR_OPS_01(t *testing.T) {
	root := repoRoot(t)
	single := filepath.Join(root, "deploy/helm/zeroray/values-single-node.yaml")
	fixture := filepath.Join(root, "test/fixtures/keycloak/realm-zeroray-dev.json.tmpl")
	cases := map[string]struct {
		args    []string
		k3d     bool
		caMount bool
	}{
		"k3d":           {k3d: true},
		"single node":   {args: []string{"-f", single, "--set-file", "keycloak.bundled.realmTemplate=" + fixture}},
		"cloudnativepg": {k3d: true, args: []string{"--set", "database.bundled.enabled=false", "--set", "database.cloudnativepg.enabled=true"}, caMount: true},
		// Chart defaults: no PKCS#11 token, so no other init container.
		"external database": {args: []string{"--set", "database.external.existingSecret=pg"}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			var objs []object
			if c.k3d {
				objs = renderK3d(t, c.args...)
			} else {
				var err error
				if objs, err = render(t, c.args...); err != nil {
					t.Fatalf("helm template: %v", err)
				}
			}
			cp := find(t, objs, "Deployment", cpNS, "zeroray-controlplane")
			inits := list(podSpec(cp), "initContainers")
			if len(inits) == 0 {
				t.Fatal("control plane has no init containers")
			}
			mig := inits[len(inits)-1]
			if str(mig, "name") != "migrate" {
				t.Fatalf("last init container is %q, want migrate", str(mig, "name"))
			}
			if args := list(mig, "args"); len(args) != 1 || args[0] != "migrate" {
				t.Errorf("migrate args = %v", args)
			}
			if get(mig, "startupProbe") != nil {
				t.Error("migrate init container has a startup probe")
			}
			env := map[string]string{}
			for _, e := range list(mig, "env") {
				env[str(e, "name")] = str(e, "value")
			}
			for _, k := range []string{"ZERORAY_CONFIG", "ZERORAY_DATABASE_URL_FILE", "ZERORAY_DATABASE_MIGRATIONS_URL_FILE"} {
				if env[k] == "" {
					t.Errorf("migrate init container lacks %s", k)
				}
			}
			mounts := map[string]bool{}
			for _, m := range list(mig, "volumeMounts") {
				mounts[str(m, "name")] = true
			}
			if !mounts["config"] || !mounts["secrets"] || mounts["database-ca"] != c.caMount {
				t.Errorf("migrate volume mounts = %v", mounts)
			}
			if mounts["token"] || mounts["token-init-secrets"] {
				t.Error("migrate init container mounts the PKCS#11 token or its SO PIN")
			}
		})
	}
}
