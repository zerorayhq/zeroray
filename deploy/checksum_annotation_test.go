package deploy_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestChecksumAnnotationsQuoted_NFR_OPS_01 guards the pod-template checksum
// annotations. A truncated SHA-256 can consist of digits only (for example
// 8176568027139551); unquoted, YAML reads it as an integer and the API server
// refuses the Deployment ("annotations.checksum/config: expected string").
// Which value comes out depends on the rendered configuration, so a render
// test cannot catch it; every checksum annotation must be quoted instead.
func TestChecksumAnnotationsQuoted_NFR_OPS_01(t *testing.T) {
	root := repoRoot(t)
	files, err := filepath.Glob(filepath.Join(root, "deploy/helm/*/templates/*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	line := regexp.MustCompile(`^\s*checksum/[\w.-]+:\s*(.*)$`)
	found := 0
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, l := range strings.Split(string(data), "\n") {
			m := line.FindStringSubmatch(l)
			if m == nil {
				continue
			}
			found++
			v := strings.TrimSpace(m[1])
			if !strings.HasSuffix(v, "| quote }}") {
				rel, _ := filepath.Rel(root, f)
				t.Errorf("%s:%d: checksum annotation must end with `| quote }}`: %s", rel, i+1, v)
			}
		}
	}
	if found == 0 {
		t.Fatal("no checksum annotations found; template layout changed")
	}
}
