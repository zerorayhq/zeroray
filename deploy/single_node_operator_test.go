package deploy_test

// Tests of the single-node installer's operator switch (ADR-0085 owner
// decision 7, issue #327): OPERATOR=1 turns the operator subchart on with
// the installation's registry and tag, a rerun without the switch keeps the
// earlier choice, OPERATOR=0 turns it off and revokes the installer's
// operator tokens, the operator image is required from the registry or the
// bundle only while the operator is on, and build-bundle.sh gives the
// bundle's operator subchart the bundle's version without touching the
// checkout (FR-ADM-08, NFR-OPS-01).

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// operatorSettingSnippet runs operator_setting and operator_args and prints
// the state, the saved choice and the Helm arguments, one per line.
const operatorSettingSnippet = `TAG=abcd1234 DOMAIN=demo.example.com
operator_setting
operator_args
echo "on=${OPERATOR_ON:-off} watch=${OP_WATCH[*]}"
echo "saved=$(cat "$STATE_DIR/$OP_STATE" 2>/dev/null || echo none)"
printf 'arg=%s\n' "${OPERATOR_ARGS[@]}"
`

func operatorArgs(out string) []string {
	var args []string
	for _, l := range strings.Split(out, "\n") {
		if a, ok := strings.CutPrefix(l, "arg="); ok && a != "" {
			args = append(args, a)
		}
	}
	return args
}

// TestSingleNodeOperatorSwitch_FR_ADM_08: the operator is off by default
// and on with OPERATOR=1; the choice and the watched namespaces are saved
// in STATE_DIR, so a rerun without the switch keeps them; OPERATOR=0 turns
// it off and forgets the choice; namespace names are checked.
func TestSingleNodeOperatorSwitch_FR_ADM_08(t *testing.T) {
	t.Run("off by default", func(t *testing.T) {
		r, _ := runSourced(t, "", operatorSettingSnippet)
		if r.err != nil || !strings.Contains(r.out, "on=off watch=\n") || !strings.Contains(r.out, "saved=none") {
			t.Fatalf("default: %v\n%s", r.err, r.out)
		}
		if a := operatorArgs(r.out); len(a) != 0 {
			t.Errorf("operator values while off: %q", a)
		}
		if strings.Contains(r.calls, "create namespace") {
			t.Errorf("namespaces created while off\n%s", r.calls)
		}
	})

	t.Run("on, then kept by a rerun, then off", func(t *testing.T) {
		r, dir := runSourced(t, "", operatorSettingSnippet, "OPERATOR=1", "OPERATOR_NAMESPACES=web-team  team-b web-team")
		if r.err != nil || !strings.Contains(r.out, "on=1 watch=web-team team-b\n") || !strings.Contains(r.out, "saved=web-team team-b") {
			t.Fatalf("OPERATOR=1: %v\n%s", r.err, r.out)
		}
		args := strings.Join(operatorArgs(r.out), " ")
		for _, want := range []string{
			"--set operator.enabled=true", "--set operator.instance=single-node",
			`--set-json operator.watchNamespaces=["web-team", "team-b"]`,
			"--set operator.image.repository=ghcr.io/zerorayhq/zeroray/operator --set operator.image.tag=abcd1234",
			"--set operator.adminApi.ca.configMap=zeroray-admin-ca",
			"--set operator.rays.image.repository=ghcr.io/zerorayhq/zeroray/ray --set operator.rays.image.tag=abcd1234",
			"--set operator.rays.dataPlaneURL=https://tunnel.demo.example.com",
		} {
			if !strings.Contains(args, want) {
				t.Errorf("operator values lack %q\n%s", want, args)
			}
		}
		if strings.Contains(args, "pullPolicy") {
			t.Errorf("pull policy set outside a bundle: %s", args)
		}
		for _, ns := range []string{"web-team", "team-b"} {
			if !strings.Contains(r.calls, "kubectl create namespace "+ns+" --dry-run=client -o yaml") {
				t.Errorf("namespace %s not created\n%s", ns, r.calls)
			}
		}

		// A rerun in the same state directory without the switch keeps it.
		saved, err := os.ReadFile(filepath.Join(dir, "state", "operator"))
		if err != nil {
			t.Fatal(err)
		}
		keep := "printf '%s' '" + strings.TrimSpace(string(saved)) + "' > \"$STATE_DIR/$OP_STATE\"\n"
		r, _ = runSourced(t, "", keep+operatorSettingSnippet)
		if r.err != nil || !strings.Contains(r.out, "on=1 watch=web-team team-b\n") {
			t.Errorf("rerun without OPERATOR: %v\n%s", r.err, r.out)
		}
		r, _ = runSourced(t, "", keep+operatorSettingSnippet, "OPERATOR_NAMESPACES=apps")
		if r.err != nil || !strings.Contains(r.out, "on=1 watch=apps\n") || !strings.Contains(r.out, "saved=apps") {
			t.Errorf("rerun with other namespaces: %v\n%s", r.err, r.out)
		}
		r, _ = runSourced(t, "", keep+operatorSettingSnippet, "OPERATOR=0")
		if r.err != nil || !strings.Contains(r.out, "on=off") || !strings.Contains(r.out, "saved=none") || len(operatorArgs(r.out)) != 0 {
			t.Errorf("OPERATOR=0: %v\n%s", r.err, r.out)
		}
	})

	t.Run("default namespace and bundle", func(t *testing.T) {
		r, _ := runSourced(t, "", "BUNDLE=1\n"+operatorSettingSnippet, "OPERATOR=1")
		if r.err != nil || !strings.Contains(r.out, "on=1 watch=default\n") {
			t.Fatalf("OPERATOR=1 alone: %v\n%s", r.err, r.out)
		}
		if args := strings.Join(operatorArgs(r.out), " "); !strings.Contains(args, "--set operator.image.pullPolicy=Never") {
			t.Errorf("bundle: the imported operator image may be pulled: %s", args)
		}
	})

	for name, c := range map[string]struct{ env, want string }{
		"bad switch":         {"OPERATOR=yes", `OPERATOR must be 1 (install the operator), 0 (switch it off) or empty`},
		"bad namespace":      {"OPERATOR_NAMESPACES=Web_Team", "OPERATOR_NAMESPACES: Web_Team is not a namespace name"},
		"own namespace":      {"OPERATOR_NAMESPACES=zeroray-controlplane", "zeroray-controlplane belongs to the installation"},
		"operator namespace": {"OPERATOR_NAMESPACES=zeroray-operator", "zeroray-operator belongs to the installation"},
		"system namespace":   {"OPERATOR_NAMESPACES=kube-system", "kube-system belongs to the installation or to Kubernetes"},
	} {
		t.Run(name, func(t *testing.T) {
			r, _ := runSourced(t, "", operatorSettingSnippet, "OPERATOR=1", c.env)
			if r.err == nil || !strings.Contains(r.out, c.want) {
				t.Errorf("%s accepted or wrong message: %v\n%s", c.env, r.err, r.out)
			}
		})
	}
}

// TestSingleNodeOperatorChart_FR_ADM_08: the chart renders the operator
// with exactly the values the installer passes, on top of the single-node
// profile: its Deployment runs the operator image of the installation's
// registry and tag, and each watched namespace gets the operator's Role.
func TestSingleNodeOperatorChart_FR_ADM_08(t *testing.T) {
	root := repoRoot(t)
	helmBinary(t)
	r, _ := runSourced(t, "", operatorSettingSnippet, "OPERATOR=1", "OPERATOR_NAMESPACES=web-team")
	if r.err != nil {
		t.Fatalf("operator_args: %v\n%s", r.err, r.out)
	}
	args := append([]string{"-f", filepath.Join(root, "deploy/helm/zeroray/values-single-node.yaml"),
		"--set", "baseDomain=demo.example.com",
		"--set-file", "keycloak.bundled.realmTemplate=" + filepath.Join(root, "test/fixtures/keycloak/realm-zeroray-dev.json.tmpl")},
		operatorArgs(r.out)...)
	objs, err := render(t, args...)
	if err != nil {
		t.Fatalf("helm template with the installer's operator values: %v\nargs %q", err, args)
	}
	dep := find(t, objs, "Deployment", "zeroray-operator", "zeroray-operator")
	containers, _ := get(dep, "spec", "template", "spec", "containers").([]any)
	if len(containers) == 0 || str(containers[0], "image") != "ghcr.io/zerorayhq/zeroray/operator:abcd1234" {
		t.Errorf("operator containers = %v", containers)
	}
	role := false
	for _, o := range objs {
		if str(o, "kind") == "Role" && str(o, "metadata", "namespace") == "web-team" {
			role = true
		}
	}
	if !role {
		t.Error("no Role of the operator in the watched namespace web-team")
	}
	// Off (no operator values), the profile renders no operator.
	objs, err = render(t, args[:6]...)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range objs {
		if str(o, "metadata", "namespace") == "zeroray-operator" {
			t.Errorf("operator object rendered while off: %s %s", str(o, "kind"), str(o, "metadata", "name"))
		}
	}
}

// TestSingleNodeOperatorImage_NFR_OPS_01: the operator image of TAG is
// pulled, or with IMAGES_DIR (a bundle) required among the imported ones,
// only while the operator is on.
func TestSingleNodeOperatorImage_NFR_OPS_01(t *testing.T) {
	// crictl knows every image but the operator; pull fails.
	const k3s = `cat > "$TEST_DIR/bin/k3s" <<'SH'
#!/bin/sh
echo "k3s $*" >> "$STUB_LOG"
case "$*" in
  "crictl inspecti "*/operator:*) exit 1 ;;
  "crictl pull "*) exit 1 ;;
esac
exit 0
SH
chmod 755 "$TEST_DIR/bin/k3s"
TAG=abcd1234
`
	r, _ := runSourced(t, "", k3s+"pull_images && echo pulled")
	if r.err != nil || !strings.Contains(r.out, "pulled") || strings.Contains(r.calls, "operator") {
		t.Errorf("operator off: %v\n%s\n%s", r.err, r.out, r.calls)
	}
	r, _ = runSourced(t, "", k3s+"OPERATOR_ON=1 IMAGES_DIR=$TEST_DIR/images\npull_images && echo pulled")
	if r.err == nil || !strings.Contains(r.out, "image ghcr.io/zerorayhq/zeroray/operator:abcd1234 is not in") {
		t.Errorf("operator on, image missing from the bundle: %v\n%s", r.err, r.out)
	}
	r, _ = runSourced(t, "", k3s+"OPERATOR_ON=1\npull_images && echo pulled")
	if r.err == nil || !strings.Contains(r.calls, "k3s crictl pull ghcr.io/zerorayhq/zeroray/operator:abcd1234") {
		t.Errorf("operator on: the operator image is not pulled: %v\n%s", r.err, r.calls)
	}
}

// operatorTokenPrelude stubs the Admin API (admin: GET /api-tokens answers
// $TEST_DIR/tokens.json, or with STUB_PAGED page 1 from tokens.json with a
// cursor and page 2 from tokens2.json; POST returns a new token, DELETE
// succeeds) and kubectl (Secrets of STUB_SECRETS exist and record the
// token IDs of STUB_IDS, name=id; a created Secret's token is logged;
// STUB_APPLY_FAILS makes the apply of a token Secret fail).
const operatorTokenPrelude = `start_admin_api() { echo "start_admin_api" >> "$STUB_LOG"; : > "$STATE_DIR/controlplane-ca.crt"; }
stop_admin_api() { echo "stop_admin_api" >> "$STUB_LOG"; }
admin() {
  echo "admin $1 $2 ${3:-}" >> "$STUB_LOG"
  case "$1 $2" in
    "GET /api-tokens?limit=200")
      if [[ -n "${STUB_PAGED:-}" ]]; then python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d["next_cursor"]="a+b="; print(json.dumps(d, indent=1))' "$TEST_DIR/tokens.json"
      else cat "$TEST_DIR/tokens.json"; fi ;;
    "GET /api-tokens?limit=200&cursor=a%2Bb%3D") cat "$TEST_DIR/tokens2.json" ;;
    "POST /api-tokens") echo '{"id":"new","token":"zr_new_secret_token"}' ;;
  esac
}
kubectl() {
  echo "kubectl $*" >> "$STUB_LOG"
  case "$*" in
    "-n zeroray-operator get secret "*" -o jsonpath="*)
      local p; for p in ${STUB_IDS:-}; do [[ "${p%%=*}" != "$5" ]] || printf '%s' "${p#*=}"; done ;;
    "-n zeroray-operator get secret "*) case " ${STUB_SECRETS:-} " in *" $5 "*) return 0 ;; *) return 1 ;; esac ;;
    *"create secret generic"*)
      local a; for a in "$@"; do case "$a" in --from-file=token=*) echo "token=$(cat "${a#--from-file=token=}")" >> "$STUB_LOG" ;; esac; done ;;
    "annotate --local "*) cat > /dev/null; echo "kind: Secret" ;;
    "apply -f -") local in; in=$(cat); [[ -z "${STUB_APPLY_FAILS:-}" || "$in" != *"kind: Secret"* ]] || return 1 ;;
  esac
  return 0
}
`

func tokenList(t *testing.T, dir string, items ...map[string]string) {
	t.Helper()
	b, err := json.Marshal(map[string]any{"items": items})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tokens.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestSingleNodeOperatorTokens_FR_ADM_08: with the operator on, the
// installer puts the Admin API CA into its ConfigMap and creates one API
// token per role (System Administrator, Policy Administrator; ADR-0085
// decision 7) into the Secret of the same name; a rerun keeps valid tokens
// and replaces one that expires within 30 days; OPERATOR=0 revokes only the
// installer's operator tokens and deletes their Secrets; off without the
// switch it does nothing.
func TestSingleNodeOperatorTokens_FR_ADM_08(t *testing.T) {
	const sys, pol = "zeroray-operator-system-administrator", "zeroray-operator-policy-administrator"
	run := func(t *testing.T, snippet string, items []map[string]string, env ...string) sourcedRun {
		t.Helper()
		if items == nil {
			items = []map[string]string{}
		}
		r, _ := runSourcedWith(t, func(dir string) { tokenList(t, dir, items...) }, operatorTokenPrelude+snippet, env...)
		return r
	}
	far := "2099-01-01T00:00:00Z"
	soon := "2000-01-01T00:00:00Z"

	t.Run("first run creates both tokens", func(t *testing.T) {
		r := run(t, "OPERATOR_ON=1\nconfigure_operator && echo configured", nil)
		if r.err != nil || !strings.Contains(r.out, "configured") {
			t.Fatalf("configure_operator: %v\n%s", r.err, r.out)
		}
		for _, want := range []string{
			"kubectl -n zeroray-operator create configmap zeroray-admin-ca --from-file=ca.crt=",
			`admin POST /api-tokens {"name":"` + sys + `","role":"System Administrator","expires_at":"`,
			`admin POST /api-tokens {"name":"` + pol + `","role":"Policy Administrator","expires_at":"`,
			"kubectl -n zeroray-operator create secret generic " + sys + " --from-file=token=",
			"kubectl -n zeroray-operator create secret generic " + pol + " --from-file=token=",
			"token=zr_new_secret_token\n",
			"kubectl annotate --local -f - zeroray.io/api-token-id=new -o yaml",
			"kubectl -n zeroray-operator rollout status deployment/zeroray-operator",
		} {
			if !strings.Contains(r.calls, want) {
				t.Errorf("calls lack %q\n%s", want, r.calls)
			}
		}
		if strings.Contains(r.calls, "admin DELETE") || strings.Contains(r.out, "zr_new_secret_token") {
			t.Errorf("revoked a token or printed one\n%s\n%s", r.out, r.calls)
		}
	})

	t.Run("rerun keeps valid tokens and renews an expiring one", func(t *testing.T) {
		r := run(t, "OPERATOR_ON=1\nconfigure_operator", []map[string]string{
			{"id": "s1", "name": sys, "expires_at": far},
			{"id": "p1", "name": pol, "expires_at": soon},
			{"id": "x1", "name": "someone-else", "expires_at": soon},
		}, "STUB_SECRETS="+sys+" "+pol, "STUB_IDS="+sys+"=s1 "+pol+"=p1")
		if r.err != nil {
			t.Fatalf("configure_operator: %v\n%s", r.err, r.out)
		}
		if strings.Contains(r.calls, `"name":"`+sys+`"`) || strings.Contains(r.calls, "DELETE /api-tokens/s1") {
			t.Errorf("the valid System Administrator token was replaced\n%s", r.calls)
		}
		if !strings.Contains(r.calls, `"name":"`+pol+`"`) || !strings.Contains(r.calls, "admin DELETE /api-tokens/p1") {
			t.Errorf("the expiring Policy Administrator token was not replaced\n%s", r.calls)
		}
		if strings.Contains(r.calls, "x1") || strings.Contains(r.calls, "DELETE /api-tokens/renew") {
			t.Errorf("revoked a token that is not the operator's\n%s", r.calls)
		}
		// The old token goes only after the Secret holds the new one.
		if i, j := strings.Index(r.calls, "create secret generic "+pol), strings.Index(r.calls, "DELETE /api-tokens/p1"); i < 0 || j < i {
			t.Errorf("old token revoked before the Secret was replaced\n%s", r.calls)
		}
	})

	t.Run("a valid token the Secret does not record is replaced", func(t *testing.T) {
		// s2 was created by a run that failed before storing it: the
		// Secret still records s1, which expires soon.
		r := run(t, "OPERATOR_ON=1\nconfigure_operator", []map[string]string{
			{"id": "s1", "name": sys, "expires_at": soon},
			{"id": "s2", "name": sys, "expires_at": far},
			{"id": "p1", "name": pol, "expires_at": far},
		}, "STUB_SECRETS="+sys+" "+pol, "STUB_IDS="+sys+"=s1 "+pol+"=p1")
		if r.err != nil {
			t.Fatalf("configure_operator: %v\n%s", r.err, r.out)
		}
		for _, want := range []string{`"name":"` + sys + `"`, "admin DELETE /api-tokens/s1", "admin DELETE /api-tokens/s2"} {
			if !strings.Contains(r.calls, want) {
				t.Errorf("calls lack %q\n%s", want, r.calls)
			}
		}
		if strings.Contains(r.calls, `"name":"`+pol+`"`) || strings.Contains(r.calls, "DELETE /api-tokens/p1") {
			t.Errorf("the recorded valid Policy Administrator token was replaced\n%s", r.calls)
		}
	})

	t.Run("a stray token beside a kept one is revoked", func(t *testing.T) {
		r := run(t, "OPERATOR_ON=1\nconfigure_operator", []map[string]string{
			{"id": "s1", "name": sys, "expires_at": far},
			{"id": "s9", "name": sys, "expires_at": far},
			{"id": "p1", "name": pol, "expires_at": far},
		}, "STUB_SECRETS="+sys+" "+pol, "STUB_IDS="+sys+"=s1 "+pol+"=p1")
		if r.err != nil {
			t.Fatalf("configure_operator: %v\n%s", r.err, r.out)
		}
		if !strings.Contains(r.calls, "admin DELETE /api-tokens/s9") {
			t.Errorf("the stray token stays live\n%s", r.calls)
		}
		if strings.Contains(r.calls, "admin POST") || strings.Contains(r.calls, "DELETE /api-tokens/s1") || strings.Contains(r.calls, "DELETE /api-tokens/p1") || strings.Contains(r.calls, "DELETE /api-tokens/keep") {
			t.Errorf("a recorded valid token was replaced\n%s", r.calls)
		}
	})

	t.Run("the operator state files belong to the installer", func(t *testing.T) {
		r := run(t, `for n in "$OP_STATE" "$OP_STATE.revoke"; do installer_state_entry "$n" && echo "own $n"; done`, nil)
		if r.err != nil || !strings.Contains(r.out, "own operator\n") || !strings.Contains(r.out, "own operator.revoke\n") {
			t.Errorf("operator state files counted as foreign: %v\n%s", r.err, r.out)
		}
	})

	t.Run("a token that cannot be stored is revoked", func(t *testing.T) {
		r := run(t, "OPERATOR_ON=1\nconfigure_operator", nil, "STUB_APPLY_FAILS=1")
		if r.err == nil || !strings.Contains(r.out, "cannot store the operator's System Administrator token") {
			t.Fatalf("apply failure not reported: %v\n%s", r.err, r.out)
		}
		if !strings.Contains(r.calls, "admin DELETE /api-tokens/new") {
			t.Errorf("the unstored token stays live\n%s", r.calls)
		}
		if strings.Contains(r.out, "zr_new_secret_token") {
			t.Errorf("token printed\n%s", r.out)
		}
	})

	t.Run("every page of the token list is read", func(t *testing.T) {
		r := run(t, "printf '%s' '{\"items\":[{\"id\":\"p9\",\"name\":\""+pol+"\",\"expires_at\":\""+far+"\"}],\"next_cursor\":null}' > \"$TEST_DIR/tokens2.json\"\nconfigure_operator", []map[string]string{
			{"id": "s1", "name": sys, "expires_at": far},
		}, "OPERATOR=0", "STUB_PAGED=1")
		if r.err != nil {
			t.Fatalf("configure_operator: %v\n%s", r.err, r.out)
		}
		for _, want := range []string{"admin GET /api-tokens?limit=200&cursor=a%2Bb%3D", "admin DELETE /api-tokens/s1", "admin DELETE /api-tokens/p9"} {
			if !strings.Contains(r.calls, want) {
				t.Errorf("calls lack %q\n%s", want, r.calls)
			}
		}
	})

	t.Run("a failed OPERATOR=0 is finished by a rerun", func(t *testing.T) {
		// operator_setting with OPERATOR=0 leaves the revoke marker; a
		// rerun without the switch still revokes, then drops the marker.
		r := run(t, `OPERATOR=0 operator_setting
OPERATOR= operator_setting
echo "on=${OPERATOR_ON:-off}"
OPERATOR= configure_operator
[[ -f "$STATE_DIR/$OP_STATE.revoke" ]] && echo marker-left || echo marker-gone`, []map[string]string{
			{"id": "s1", "name": sys, "expires_at": far},
		})
		if r.err != nil || !strings.Contains(r.out, "on=off") || !strings.Contains(r.out, "marker-gone") {
			t.Fatalf("rerun: %v\n%s", r.err, r.out)
		}
		if !strings.Contains(r.calls, "admin DELETE /api-tokens/s1") {
			t.Errorf("the rerun did not revoke\n%s", r.calls)
		}
	})

	t.Run("OPERATOR=0 revokes the operator's tokens", func(t *testing.T) {
		r := run(t, "configure_operator", []map[string]string{
			{"id": "s1", "name": sys, "expires_at": far},
			{"id": "p1", "name": pol, "expires_at": far},
			{"id": "x1", "name": "someone-else", "expires_at": far},
		}, "OPERATOR=0")
		if r.err != nil {
			t.Fatalf("configure_operator: %v\n%s", r.err, r.out)
		}
		for _, want := range []string{"admin DELETE /api-tokens/s1", "admin DELETE /api-tokens/p1",
			"kubectl -n zeroray-operator delete secret " + sys + " " + pol + " --ignore-not-found"} {
			if !strings.Contains(r.calls, want) {
				t.Errorf("calls lack %q\n%s", want, r.calls)
			}
		}
		if strings.Contains(r.calls, "x1") || strings.Contains(r.calls, "admin POST") {
			t.Errorf("revoked another token or created one\n%s", r.calls)
		}
	})

	t.Run("off without the switch does nothing", func(t *testing.T) {
		r := run(t, "configure_operator && echo done", nil)
		if r.err != nil || !strings.Contains(r.out, "done") || strings.Contains(r.calls, "admin") || strings.Contains(r.calls, "kubectl") {
			t.Errorf("configure_operator while off: %v\n%s\n%s", r.err, r.out, r.calls)
		}
	})
}

// runSourcedWith is runSourced with a hook that prepares the test
// directory before the snippet runs.
func runSourcedWith(t *testing.T, prepare func(dir string), snippet string, env ...string) (sourcedRun, string) {
	t.Helper()
	// runSourced creates the directory; the snippet copies the prepared
	// file from a directory known before, passed as PREP_DIR.
	prep := t.TempDir()
	prepare(prep)
	return runSourced(t, "", `cp "$PREP_DIR"/* "$TEST_DIR"/`+"\n"+snippet, append(env, "PREP_DIR="+prep)...)
}

// TestOperatorChartVersionCopy_FR_ADM_08: set-operator-chart-version.sh
// with a chart directory edits only that copy of the zeroray chart and its
// operator subchart, as build-bundle.sh uses it, and refuses a directory
// without the subchart.
func TestOperatorChartVersionCopy_FR_ADM_08(t *testing.T) {
	root := repoRoot(t)
	before := map[string][]byte{}
	for _, f := range []string{"deploy/helm/zeroray/Chart.yaml", "deploy/helm/zeroray-operator/Chart.yaml"} {
		b, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			t.Fatal(err)
		}
		before[f] = b
	}
	dir := filepath.Join(t.TempDir(), "chart")
	if out, err := exec.Command("cp", "-RL", filepath.Join(root, "deploy/helm/zeroray"), dir).CombinedOutput(); err != nil {
		t.Fatalf("cp: %v\n%s", err, out)
	}
	script := filepath.Join(root, "deploy/helm/set-operator-chart-version.sh")
	if out, err := exec.Command("bash", script, "4.5.6-rc.2", dir).CombinedOutput(); err != nil {
		t.Fatalf("set-operator-chart-version.sh: %v\n%s", err, out)
	}
	op := readChartMeta(t, filepath.Join(dir, "charts/zeroray-operator/Chart.yaml"))
	parent := readChartMeta(t, filepath.Join(dir, "Chart.yaml"))
	if op.Version != "4.5.6-rc.2" || op.AppVersion != "4.5.6-rc.2" || len(parent.Dependencies) != 1 || parent.Dependencies[0].Version != "4.5.6-rc.2" {
		t.Errorf("copy: operator %s/%s, dependency %+v", op.Version, op.AppVersion, parent.Dependencies)
	}
	for f, b := range before {
		if now, _ := os.ReadFile(filepath.Join(root, f)); string(now) != string(b) {
			t.Errorf("%s changed in the checkout", f)
		}
	}
	if err := exec.Command("bash", script, "4.5.6", t.TempDir()).Run(); err == nil {
		t.Error("accepted a directory without the zeroray chart")
	}
}

// TestBundleOperator_NFR_OPS_01 builds a bundle with a fake crane and Helm
// and checks that it carries the operator image (pulled, packed and listed
// in images.txt like the others) and a chart whose operator subchart has the
// bundle's version, while the checkout keeps its own (FR-ADM-08). The
// files come from the committed HEAD.
func TestBundleOperator_NFR_OPS_01(t *testing.T) {
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("needs a linux amd64 or arm64 host to run the fake Helm")
	}
	for _, tool := range []string{"bash", "go", "git", "python3", "tar", "od"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not found")
		}
	}
	root := repoRoot(t)
	if out, err := exec.Command("git", "-C", root, "show", "HEAD:deploy/single-node/build-bundle.sh").Output(); err != nil || !strings.Contains(string(out), "set-operator-chart-version.sh") {
		t.Skip("HEAD predates the bundled operator; the bundle uses committed files only")
	}
	out, err := exec.Command("bash", filepath.Join(root, "deploy/single-node/build-bundle.sh"), "--print-images").Output()
	if err != nil {
		t.Fatalf("--print-images: %v", err)
	}
	stubs := t.TempDir()
	// "<repository:tag> <index digest>": the pins of the third-party images;
	// ZeroRay images get a digest derived from their reference.
	var pins strings.Builder
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := strings.Fields(l)
		fmt.Fprintf(&pins, "%s %s\n", f[1], f[2])
	}
	if err := os.WriteFile(filepath.Join(stubs, "pins"), []byte(pins.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("config"))
	config := hex.EncodeToString(sum[:])
	crane := `#!/bin/bash
set -e
echo "crane $*" >> "$STUB_LOG"
cfg=` + config + `
case "$1" in
  digest)
    if [[ "$2" == --platform ]]; then echo "sha256:$(printf '%064d' 7)"; exit 0; fi
    pin=$(awk -v r="$2" '$1 == r {print $2}' "$STUBS/pins")
    echo "${pin:-sha256:$(printf '%064d' 1)}" ;;
  manifest) echo "{\"config\":{\"digest\":\"sha256:$cfg\"}}" ;;
  pull)
    d=$(mktemp -d)
    echo "[{\"Config\":\"blobs/sha256/$cfg\"}]" > "$d/manifest.json"
    tar -cf "$5" -C "$d" manifest.json ;;
  *) exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(stubs, "crane"), []byte(crane), 0o755); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	outDir := filepath.Join(dir, "out")
	cmd := exec.Command("bash", filepath.Join(root, "deploy/single-node/build-bundle.sh"), "v7.8.9", runtime.GOARCH)
	cmd.Env = append(os.Environ(), "PATH="+stubs+string(os.PathListSeparator)+os.Getenv("PATH"),
		"HELM_BIN="+buildFakeHelm(t, runtime.GOARCH, "v3.19.0+gtest"), "OUT="+outDir, "TMPDIR="+dir,
		"STUB_LOG="+filepath.Join(dir, "calls.log"), "STUBS="+stubs, "REGISTRY_TOKEN_FILE=", "REGISTRY=registry.example/zeroray")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build-bundle.sh: %v\n%s", err, b)
	}
	name := "zeroray-v7.8.9-linux-" + runtime.GOARCH
	f, err := os.Open(filepath.Join(outDir, name+".tar.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		rel := strings.TrimPrefix(h.Name, name+"/")
		switch rel {
		case "images/images.txt", "chart/Chart.yaml", "chart/charts/zeroray-operator/Chart.yaml", "SHA256SUMS":
			b, _ := io.ReadAll(tr)
			files[rel] = string(b)
		case "images/operator.tar":
			files[rel] = "present"
		}
	}
	if files["images/operator.tar"] == "" || !strings.Contains(files["SHA256SUMS"], "  images/operator.tar\n") {
		t.Error("the bundle has no operator image archive (or it is not in SHA256SUMS)")
	}
	if !strings.Contains(files["images/images.txt"], "\noperator registry.example/zeroray/operator:v7.8.9 sha256:") {
		t.Errorf("images.txt lacks the operator image:\n%s", files["images/images.txt"])
	}
	op, parent := files["chart/charts/zeroray-operator/Chart.yaml"], files["chart/Chart.yaml"]
	if !strings.Contains(op, "\nversion: 7.8.9\n") || !strings.Contains(op, "\nappVersion: \"7.8.9\"\n") ||
		!strings.Contains(parent, "  - name: zeroray-operator\n    version: 7.8.9\n") {
		t.Errorf("the bundle's operator subchart does not have the bundle's version:\n%s\n%s", op, parent)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "deploy/helm/zeroray-operator/Chart.yaml")); strings.Contains(string(b), "7.8.9") {
		t.Error("build-bundle.sh changed the checkout's operator chart")
	}
}
