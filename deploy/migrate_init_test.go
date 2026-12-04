package deploy_test

import (
	"path/filepath"
	"testing"
)

// TestControlPlaneMigrateInitContainer_NFR_OPS_01 checks that the chart
// applies the schema migrations in an init container, which no startup probe
// limits, before the control plane server starts (issue #130, ADR-0073), and
// that the container sees only the migration role's URL.
func TestControlPlaneMigrateInitContainer_NFR_OPS_01(t *testing.T) {
	root := repoRoot(t)
	single := filepath.Join(root, "deploy/helm/zeroray/values-single-node.yaml")
	fixture := filepath.Join(root, "test/fixtures/keycloak/realm-zeroray-dev.json.tmpl")
	extraEnv := []string{"--set", "controlplane.extraEnv[0].name=GODEBUG", "--set", "controlplane.extraEnv[0].value=x509sha1=0",
		"--set", "controlplane.extraEnv[1].name=ZERORAY_SOMETHING_FILE", "--set", "controlplane.extraEnv[1].value=/etc/zeroray/secrets/x",
		"--set", "controlplane.extraEnv[2].name=SOME_TOKEN", "--set", "controlplane.extraEnv[2].valueFrom.secretKeyRef.name=s",
		"--set", "controlplane.extraEnv[2].valueFrom.secretKeyRef.key=k"}
	cases := map[string]struct {
		args      []string
		k3d       bool
		caMount   bool
		secretKey string
		noMigrate bool
	}{
		"k3d":           {k3d: true, args: extraEnv, secretKey: "migrations-url"},
		"single node":   {args: []string{"-f", single, "--set-file", "keycloak.bundled.realmTemplate=" + fixture}, secretKey: "migrations-url"},
		"cloudnativepg": {k3d: true, args: []string{"--set", "database.bundled.enabled=false", "--set", "database.cloudnativepg.enabled=true"}, caMount: true, secretKey: "migrations-url"},
		// Chart defaults: no PKCS#11 token, so no other init container.
		"external database":      {args: []string{"--set", "database.external.existingSecret=pg", "--set", "database.external.migrationsUrlKey=mig"}, secretKey: "mig"},
		"database.migrate false": {k3d: true, args: []string{"--set", "controlplane.config.database.migrate=false"}, noMigrate: true},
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
			spec := podSpec(cp)
			inits := list(spec, "initContainers")
			var mig any
			for _, ic := range inits {
				if str(ic, "name") == "migrate" {
					mig = ic
				}
			}
			var vol any
			for _, v := range list(spec, "volumes") {
				if str(v, "name") == "migrate-secrets" {
					vol = v
				}
			}
			if c.noMigrate {
				if mig != nil || vol != nil {
					t.Fatal("migrate init container rendered with database.migrate false")
				}
				return
			}
			if mig == nil || str(inits[len(inits)-1], "name") != "migrate" {
				t.Fatalf("migrate is not the last init container: %v", inits)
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
			if env["ZERORAY_CONFIG"] == "" || env["ZERORAY_DATABASE_MIGRATIONS_URL_FILE"] != "/etc/zeroray/migrate-secrets/database-migrations-url" {
				t.Errorf("migrate env = %v", env)
			}
			if _, ok := env["ZERORAY_DATABASE_URL_FILE"]; ok {
				t.Error("migrate init container gets the runtime database URL")
			}
			if _, ok := env["ZERORAY_SOMETHING_FILE"]; ok {
				t.Error("migrate init container inherits an extraEnv *_FILE variable")
			}
			if _, ok := env["SOME_TOKEN"]; ok {
				t.Error("migrate init container inherits an extraEnv value from a Secret")
			}
			if name == "k3d" && env["GODEBUG"] != "x509sha1=0" {
				t.Error("migrate init container lacks the other extraEnv variables")
			}
			mounts := map[string]bool{}
			for _, m := range list(mig, "volumeMounts") {
				mounts[str(m, "name")] = true
			}
			want := map[string]bool{"config": true, "migrate-secrets": true, "tmp": true}
			if c.caMount {
				want["database-ca"] = true
			}
			if len(mounts) != len(want) {
				t.Errorf("migrate volume mounts = %v, want %v", mounts, want)
			}
			for m := range want {
				if !mounts[m] {
					t.Errorf("migrate volume mounts = %v, want %v", mounts, want)
				}
			}
			// Exactly one item: the migration role's URL.
			sources := list(vol, "projected", "sources")
			if len(sources) != 1 {
				t.Fatalf("migrate-secrets sources = %v", sources)
			}
			items := list(sources[0], "secret", "items")
			if len(items) != 1 || str(items[0], "key") != c.secretKey || str(items[0], "path") != "database-migrations-url" {
				t.Errorf("migrate-secrets items = %v", items)
			}
		})
	}
}
