package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
)

// TestVerifyAnchorsCommand_FR_AUD_03 checks the argument handling of
// `controlplane audit verify-anchors` before it connects anywhere, and that
// the report is printed as JSON with a failing status when it is not valid
// (issue #279).
func TestVerifyAnchorsCommand_FR_AUD_03(t *testing.T) {
	env := func(string) (string, bool) { return "", false }
	for _, args := range [][]string{{"audit", "verify-anchors"}, {"audit", "verify-anchors", "a", "b"}, {"audit", "verify-anchors", "-nope", "-"}} {
		if err := run(t.Context(), args, env, &bytes.Buffer{}, nil); err == nil || !strings.Contains(err.Error(), "audit verify-anchors") {
			t.Errorf("%v: err = %v, want a usage error", args, err)
		}
	}
	// Without a configuration the command stops before connecting.
	err := runVerifyAnchors(t.Context(), []string{"-"}, env, strings.NewReader(""), &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "needs database.url") {
		t.Errorf("no configuration: err = %v", err)
	}

	var out bytes.Buffer
	if err := writeAnchorReport(&out, audit.AnchorReport{Checked: 1, Mismatches: []audit.AnchorMismatch{{ID: "x", Line: 3, Reason: audit.AnchorMissing}}}); !errors.Is(err, errAnchorsInvalid) {
		t.Fatalf("invalid report: err = %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || got["valid"] != false || got["checked"] != float64(1) {
		t.Fatalf("report output %q: %v", out.String(), err)
	}
	out.Reset()
	if err := writeAnchorReport(&out, audit.AnchorReport{Valid: true, Checked: 2}); err != nil {
		t.Fatalf("valid report: %v", err)
	}
}
