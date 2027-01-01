package deploy_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// Test CA fingerprints (hex SHA-256 of made-up roots); public values.
const (
	pinFingerprintA = "3f0c9a1b5e7d2c4a6f8e0b1d3c5a7e9f2b4d6c8a0e1f3a5c7e9b1d3f5a7c9e0b"
	pinFingerprintB = "0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9"
)

// installRaySnippet runs install_ray of the sourced installer against
// stubbed Admin API and kubectl functions: the token response comes from
// STUB_TOKEN_RESPONSE, Secret creations are logged and applied manifests
// are collected in $TEST_DIR/applied.yaml.
const installRaySnippet = `start_admin_api() { :; }
stop_admin_api() { :; }
admin() {
  case "$1 $2" in
    "GET /ray-groups") echo '{"items":[{"id":"00000000-0000-4000-8000-000000000001","name":"local"}]}' ;;
    "POST /enrollment-tokens") printf '%s' "$STUB_TOKEN_RESPONSE" ;;
    "GET /rays"*) echo '{"items":[{"state":"online"}]}' ;;
  esac
}
kubectl() {
  echo "kubectl $*" >> "$STUB_LOG"
  case "$*" in
    *"get deploy ray"*) return 1 ;;
    *"create secret generic ray-enrollment"*) echo "token file: $(cat "$STATE_DIR/enroll.tmp")" >> "$STUB_LOG" ;;
    *"apply -f -"*) cat >> "$TEST_DIR/applied.yaml"; echo "---" >> "$TEST_DIR/applied.yaml" ;;
  esac
}
DOMAIN=demo.example.com TAG=1.0.0 PULL_POLICY=IfNotPresent TIMEOUT=5m
install_ray
echo "rc=0"
`

// TestSingleNodeRayPinned_NFR_SEC_03_FR_CON_01 (issue #430): the installer
// passes the ray enrollment token's ca_fingerprints (ADR-0094) to the ray
// in the cluster through the key ca-fingerprints of the Secret
// ray-enrollment, which the Deployment reads as the optional
// ZERORAY_ENROLLMENT_CA_FINGERPRINTS. A token without fingerprints (a
// control plane before ADR-0094) adds no key, and a malformed value stops
// the installer. Neither the API response nor the token is left in
// STATE_DIR once the installer's EXIT trap (cleanup, set by sourcing the
// script as in production) has run.
func TestSingleNodeRayPinned_NFR_SEC_03_FR_CON_01(t *testing.T) {
	const token = "zrt_test_not_a_secret"
	for name, tc := range map[string]struct {
		response string
		wantPin  string
		wantFail bool
	}{
		"two fingerprints": {response: `{"id":"t1","token":"` + token + `","ca_fingerprints":["` + pinFingerprintA + `","` + pinFingerprintB + `"]}`,
			wantPin: pinFingerprintA + "," + pinFingerprintB},
		"older control plane": {response: `{"id":"t1","token":"` + token + `"}`},
		"empty list":          {response: `{"id":"t1","token":"` + token + `","ca_fingerprints":[]}`},
		"malformed":           {response: `{"id":"t1","token":"` + token + `","ca_fingerprints":["ABC"]}`, wantFail: true},
	} {
		t.Run(name, func(t *testing.T) {
			run, dir := runSourced(t, "", installRaySnippet, "STUB_TOKEN_RESPONSE="+tc.response)
			state := filepath.Join(dir, "state")
			entries, err := os.ReadDir(state)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range entries {
				b, _ := os.ReadFile(filepath.Join(state, e.Name()))
				if strings.HasPrefix(e.Name(), "enroll") || strings.Contains(string(b), token) {
					t.Errorf("STATE_DIR keeps %s after the run (token response or token)", e.Name())
				}
			}
			if tc.wantFail {
				if run.err == nil || strings.Contains(run.out, "rc=0") || !strings.Contains(run.out, "unexpected ca_fingerprints") {
					t.Fatalf("malformed ca_fingerprints accepted: %v", run.err)
				}
				if strings.Contains(run.calls, "create secret") || strings.Contains(run.calls, "apply -f -") {
					t.Error("the Secret or the Deployment was written after malformed ca_fingerprints")
				}
				if _, err := os.Stat(filepath.Join(state, "ray-group")); err == nil {
					t.Error("the ray group was recorded after malformed ca_fingerprints")
				}
				return
			}
			if !strings.Contains(run.out, "rc=0") {
				t.Fatalf("install_ray failed: %s", run.out)
			}
			var secret string
			for _, l := range strings.Split(run.calls, "\n") {
				if strings.Contains(l, "create secret generic ray-enrollment") {
					secret = l
				}
			}
			if !strings.Contains(secret, "--from-file=token=") || !strings.Contains(run.calls, "token file: "+token) {
				t.Fatalf("Secret creation %q does not carry the token", secret)
			}
			hasPin := strings.Contains(secret, "--from-literal=ca-fingerprints=")
			if tc.wantPin == "" && hasPin {
				t.Errorf("Secret creation %q adds ca-fingerprints for a token without them", secret)
			}
			if tc.wantPin != "" && !strings.Contains(secret, "--from-literal=ca-fingerprints="+tc.wantPin+" ") {
				t.Errorf("Secret creation %q, want ca-fingerprints=%s", secret, tc.wantPin)
			}
			raw, err := os.ReadFile(filepath.Join(dir, "applied.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			if !deploymentReadsPin(t, raw) {
				t.Error("the ray Deployment does not read ZERORAY_ENROLLMENT_CA_FINGERPRINTS from the optional key ca-fingerprints of ray-enrollment")
			}
		})
	}
}

// deploymentReadsPin reports whether a ray Deployment in the manifests
// sets ZERORAY_ENROLLMENT_CA_FINGERPRINTS from the optional Secret key
// ray-enrollment/ca-fingerprints.
func deploymentReadsPin(t *testing.T, raw []byte) bool {
	t.Helper()
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	for {
		var o map[string]any
		if err := dec.Decode(&o); err != nil {
			return false
		}
		if o["kind"] != "Deployment" {
			continue
		}
		for _, c := range list(podSpec(o), "containers") {
			for _, e := range list(c, "env") {
				if str(e, "name") != "ZERORAY_ENROLLMENT_CA_FINGERPRINTS" {
					continue
				}
				ref := get(e, "valueFrom", "secretKeyRef")
				return str(ref, "name") == "ray-enrollment" && str(ref, "key") == "ca-fingerprints" &&
					get(ref, "optional") == true
			}
		}
	}
}
