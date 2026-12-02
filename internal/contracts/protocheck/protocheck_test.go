package protocheck

import (
	"io/fs"
	"strings"
	"testing"

	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/zerorayhq/zeroray/api"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
)

// TestEveryExamplePassesTheConventions checks that the conventions the fakes
// enforce agree with the contract examples.
//
//reqtrace:ignore
func TestEveryExamplePassesTheConventions(t *testing.T) {
	files, err := fs.Glob(api.ProtoExamples, "proto/examples/*.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("no examples: %v", err)
	}
	seen := map[protoreflect.FullName]bool{}
	for _, f := range files {
		base := strings.TrimPrefix(f, "proto/examples/")
		parts := strings.Split(strings.TrimSuffix(base, ".json"), ".")
		name := protoreflect.FullName(strings.Join(parts[:len(parts)-1], "."))
		if seen[name] {
			continue
		}
		seen[name] = true
		ex, err := Examples(name)
		if err != nil {
			t.Error(err)
			continue
		}
		for _, e := range ex {
			if err := Validate(e.Message); err != nil {
				t.Errorf("%s.%s: %v", name, e.Name, err)
			}
		}
	}
}

//reqtrace:ignore
func TestValidateRejectsConventionViolations(t *testing.T) {
	cases := map[string]interface{ ProtoReflect() protoreflect.Message }{
		"uuid v4":         &edgev1.AuthorizeRequest{ApplicationId: "1b4e28ba-2fa1-41d2-883f-0016d3cca427"},
		"upper case uuid": &edgev1.AuthorizeRequest{ApplicationId: "0190A5C4-1234-7ABC-8DEF-0123456789AB"},
		"bad request id":  &edgev1.AuthorizeRequest{Context: &edgev1.RequestContext{RequestId: "has space"}},
		"empty envelope":  &tunnelv1.ControlMessage{},
	}
	for name, m := range cases {
		if err := Validate(m); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := Validate(&edgev1.AuthorizeRequest{ApplicationId: "0190a5c4-1234-7abc-8def-0123456789ab", Context: &edgev1.RequestContext{RequestId: "r-1"}}); err != nil {
		t.Errorf("valid message rejected: %v", err)
	}
}
