package api

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// TestRecordingReplayIsAuditedBeforeAnyByte checks the IF-1 change of #125
// (FR-REC-04): a replay starts with the audited POST /recordings/{id}:replay,
// and every stream request, Range or not, needs the replay token it returned,
// so a Range-first request without a token is refused with 403.
func TestRecordingReplayIsAuditedBeforeAnyByte_FR_REC_04(t *testing.T) {
	doc := loadYAMLDoc(t, "admin.yaml")

	start := dig(t, doc, "paths", "/recordings/{id}:replay", "post").(map[string]any)
	if start["operationId"] != "startRecordingReplay" {
		t.Fatalf("operationId %v", start["operationId"])
	}
	if dig(t, start, "responses", "201", "content", "application/json", "schema", "$ref") != "#/components/schemas/RecordingReplay" {
		t.Error("startRecordingReplay does not return RecordingReplay")
	}
	csrf := false
	for _, s := range start["security"].([]any) {
		if _, ok := s.(map[string]any)["csrfToken"]; ok {
			csrf = true
		}
	}
	if !csrf {
		t.Error("startRecordingReplay must require the CSRF token with the admin session")
	}
	req := dig(t, doc, "components", "schemas", "RecordingReplay", "required").([]any)
	if len(req) != 3 {
		t.Errorf("RecordingReplay required = %v, want replay_id, token, expires_at", req)
	}

	stream := dig(t, doc, "paths", "/recordings/{id}/stream", "get").(map[string]any)
	var token, rng map[string]any
	for _, p := range stream["parameters"].([]any) {
		m, ok := p.(map[string]any)
		if !ok {
			continue
		}
		switch m["name"] {
		case "Zeroray-Replay-Token":
			token = m
		case "Range":
			rng = m
		}
	}
	if token == nil || token["in"] != "header" || token["required"] != true {
		t.Fatalf("stream: Zeroray-Replay-Token must be a required header, got %v", token)
	}
	if rng == nil || rng["required"] == true {
		t.Error("stream: Range must stay optional")
	}
	if _, ok := dig(t, stream, "responses").(map[string]any)["403"]; !ok {
		t.Error("stream: a request without a valid replay token needs a declared 403")
	}
}

// TestFailedReplayStartIsAuditedWithoutReplayID checks the audit schema for
// #125 (FR-REC-04): a successful admin.replay carries details.replay_id, a
// failed start is audited with outcome failure and carries none.
func TestFailedReplayStartIsAuditedWithoutReplayID_FR_REC_04(t *testing.T) {
	s, err := compileSchema(filepath.Join("schema", "audit-event.json"))
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join("schema", "examples", "audit-event", "10-admin-replay.json"))
	if err != nil {
		t.Fatal(err)
	}
	event := func(outcome string, withID bool) any {
		inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		m := inst.(map[string]any)
		m["outcome"] = outcome
		if !withID {
			delete(m["details"].(map[string]any), "replay_id")
		}
		return m
	}
	for _, tc := range []struct {
		outcome string
		withID  bool
		valid   bool
	}{
		{"success", true, true},
		{"success", false, false},
		{"failure", false, true},
		{"failure", true, false},
	} {
		err := s.Validate(event(tc.outcome, tc.withID))
		if (err == nil) != tc.valid {
			t.Errorf("outcome %s, replay_id %v: valid = %v, want %v (%v)", tc.outcome, tc.withID, err == nil, tc.valid, err)
		}
	}
}
