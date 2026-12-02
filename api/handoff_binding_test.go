package api

import (
	"regexp"
	"strings"
	"testing"
)

// TestHandoffBinding checks the IF-6 change of #118 (FR-IDN-05, section 8.3):
// /auth/start takes the handoff binding as an optional, well-formed query
// parameter; the launch of an HTTP application returns the application URL
// instead of a ticket URL; the redemption describes the binding check; remote
// launches keep their result.
func TestHandoffBinding(t *testing.T) {
	doc := loadYAMLDoc(t, "portal.yaml")

	var binding map[string]any
	for _, p := range dig(t, doc, "paths", "/auth/start", "get", "parameters").([]any) {
		if m := p.(map[string]any); m["name"] == "binding" {
			binding = m
		}
	}
	if binding == nil {
		t.Fatal("/auth/start has no binding parameter")
	}
	if binding["in"] != "query" || binding["required"] != false {
		t.Errorf("binding must be an optional query parameter: %v", binding)
	}
	pattern := dig(t, binding, "schema", "pattern").(string)
	re := regexp.MustCompile(pattern)
	if !re.MatchString(strings.Repeat("A", 43)) || re.MatchString(strings.Repeat("A", 44)) || re.MatchString(strings.Repeat("A", 42)+"=") {
		t.Errorf("binding pattern %q must accept exactly 43 base64url characters", pattern)
	}

	examples := dig(t, doc, "paths", "/applications/{id}:launch", "post", "responses", "200", "content", "application/json", "examples").(map[string]any)
	httpURL := dig(t, examples, "http", "value", "url").(string)
	if strings.Contains(httpURL, "ticket=") || strings.Contains(httpURL, "/.zeroray/") {
		t.Errorf("an HTTP launch must return the application URL, got %s", httpURL)
	}
	if _, ok := dig(t, examples, "remote", "value").(map[string]any)["remote"]; !ok {
		t.Error("the remote launch example lost its remote object")
	}

	start := dig(t, doc, "paths", "/auth/start", "get", "description").(string)
	if !strings.Contains(start, "handoff_binding_required") {
		t.Error("/auth/start description lacks the 400 code handoff_binding_required")
	}

	redeem := dig(t, doc, "paths", "/.zeroray/auth", "get", "description").(string)
	for _, want := range []string{"__Host-zeroray-handoff", "handoff_binding_mismatch", "consumed", "no-referrer"} {
		if !strings.Contains(redeem, want) {
			t.Errorf("/.zeroray/auth description lacks %q", want)
		}
	}
}
