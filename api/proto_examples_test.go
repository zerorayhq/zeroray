package api

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
)

// The tests in this file validate the Protobuf contracts IF-2 (Edge API,
// including the IF-10 RecordingService) and IF-3 (tunnel protocol) beyond
// `buf lint`: every example under proto/examples must parse strictly into the
// message its file name names, the examples together must reach every
// message type and every oneof case of the contract packages, and every
// Edge API RPC must have an example of its request and its response.
//
// Example files are named <full message name>.<case>.json, for example
// zeroray.edge.v1.StartLoginRequest.chosen-idp.json, and use the canonical
// Protobuf JSON mapping.

const protoExamplesDir = "proto/examples"

// contractPackages are the Protobuf packages whose types must all be covered
// by examples.
var contractPackages = []protoreflect.FullName{
	"zeroray.common.v1",
	"zeroray.edge.v1",
	"zeroray.tunnel.v1",
}

// loadProtoFiles builds the buf module with `go tool buf build` and returns
// the resulting descriptors, including the well-known types.
func loadProtoFiles(t *testing.T) *protoregistry.Files {
	t.Helper()
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("go binary not found in PATH: %v", err)
	}
	image := filepath.Join(t.TempDir(), "image.binpb")
	cmd := exec.Command(goBin, "tool", "buf", "build", "-o", image)
	cmd.Dir = "." // api/, where buf.yaml lives
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("buf build: %v\n%s", err, out)
	}
	data, err := os.ReadFile(image)
	if err != nil {
		t.Fatalf("read image: %v", err)
	}
	// A buf image is wire compatible with FileDescriptorSet; the extra buf
	// fields are unknown here and discarded.
	var set descriptorpb.FileDescriptorSet
	if err := (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(data, &set); err != nil {
		t.Fatalf("unmarshal image: %v", err)
	}
	files, err := protodesc.NewFiles(&set)
	if err != nil {
		t.Fatalf("build descriptors: %v", err)
	}
	return files
}

// parseExample parses one example strictly: unknown fields and wrong types
// are errors.
func parseExample(files *protoregistry.Files, name protoreflect.FullName, data []byte) (protoreflect.Message, error) {
	d, err := files.FindDescriptorByName(name)
	if err != nil {
		return nil, fmt.Errorf("message %s: %w", name, err)
	}
	md, ok := d.(protoreflect.MessageDescriptor)
	if !ok {
		return nil, fmt.Errorf("%s is not a message", name)
	}
	msg := dynamicpb.NewMessage(md)
	if err := (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(data, msg); err != nil {
		return nil, err
	}
	return msg, nil
}

// exampleMessageName derives the message name from an example file name.
func exampleMessageName(path string) (protoreflect.FullName, error) {
	base := strings.TrimSuffix(filepath.Base(path), ".json")
	i := strings.LastIndex(base, ".")
	if i <= 0 || i == len(base)-1 {
		return "", fmt.Errorf("file name %q is not <message>.<case>.json", filepath.Base(path))
	}
	return protoreflect.FullName(base[:i]), nil
}

// coverage records which message types and oneof cases the examples reach.
type coverage struct {
	messages map[protoreflect.FullName]bool
	oneofs   map[protoreflect.FullName]bool // full name of the oneof field
}

func (c *coverage) walk(m protoreflect.Message) {
	c.messages[m.Descriptor().FullName()] = true
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if fd.ContainingOneof() != nil && !fd.ContainingOneof().IsSynthetic() {
			c.oneofs[fd.FullName()] = true
		}
		switch {
		case fd.IsList() && fd.Message() != nil:
			for i := 0; i < v.List().Len(); i++ {
				c.walk(v.List().Get(i).Message())
			}
		case fd.IsMap() && fd.MapValue().Message() != nil:
			v.Map().Range(func(_ protoreflect.MapKey, mv protoreflect.Value) bool {
				c.walk(mv.Message())
				return true
			})
		case !fd.IsList() && !fd.IsMap() && fd.Message() != nil:
			c.walk(v.Message())
		}
		return true
	})
}

func inContractPackage(name protoreflect.FullName) bool {
	for _, p := range contractPackages {
		if strings.HasPrefix(string(name), string(p)+".") {
			return true
		}
	}
	return false
}

func TestProtoExamplesParseAndCoverContracts(t *testing.T) {
	files := loadProtoFiles(t)
	examples := filesWithExt(t, protoExamplesDir, ".json")
	if len(examples) == 0 {
		t.Fatalf("no examples in %s", protoExamplesDir)
	}
	cov := &coverage{messages: map[protoreflect.FullName]bool{}, oneofs: map[protoreflect.FullName]bool{}}
	direct := map[protoreflect.FullName]bool{}
	for _, path := range examples {
		name, err := exampleMessageName(path)
		if err != nil {
			t.Error(err)
			continue
		}
		if !inContractPackage(name) {
			t.Errorf("%s: message %s is outside the contract packages", path, name)
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		msg, err := parseExample(files, name, data)
		if err != nil {
			t.Errorf("%s: %v", path, err)
			continue
		}
		direct[name] = true
		cov.walk(msg)
	}

	var missingMessages, missingOneofs, missingRPCs []string
	files.RangeFiles(func(fd protoreflect.FileDescriptor) bool {
		if !inContractPackage(fd.Package() + ".x") {
			return true
		}
		var visit func(protoreflect.MessageDescriptors)
		visit = func(mds protoreflect.MessageDescriptors) {
			for i := 0; i < mds.Len(); i++ {
				md := mds.Get(i)
				if md.IsMapEntry() {
					continue
				}
				if !cov.messages[md.FullName()] {
					missingMessages = append(missingMessages, string(md.FullName()))
				}
				for j := 0; j < md.Fields().Len(); j++ {
					f := md.Fields().Get(j)
					if o := f.ContainingOneof(); o != nil && !o.IsSynthetic() && !cov.oneofs[f.FullName()] {
						missingOneofs = append(missingOneofs, string(f.FullName()))
					}
				}
				visit(md.Messages())
			}
		}
		visit(fd.Messages())
		for i := 0; i < fd.Services().Len(); i++ {
			methods := fd.Services().Get(i).Methods()
			for j := 0; j < methods.Len(); j++ {
				m := methods.Get(j)
				for _, md := range []protoreflect.MessageDescriptor{m.Input(), m.Output()} {
					if !direct[md.FullName()] {
						missingRPCs = append(missingRPCs, fmt.Sprintf("%s (%s)", m.FullName(), md.FullName()))
					}
				}
			}
		}
		return true
	})
	for _, l := range [][]string{missingMessages, missingOneofs, missingRPCs} {
		sort.Strings(l)
	}
	if len(missingMessages) > 0 {
		t.Errorf("message types reached by no example:\n  %s", strings.Join(missingMessages, "\n  "))
	}
	if len(missingOneofs) > 0 {
		t.Errorf("oneof cases set in no example:\n  %s", strings.Join(missingOneofs, "\n  "))
	}
	if len(missingRPCs) > 0 {
		t.Errorf("RPC request or response types without their own example file:\n  %s", strings.Join(missingRPCs, "\n  "))
	}
}

// TestProtoExampleParserRejectsBrokenExamples proves that the strict parser
// used above fails on unknown fields, wrong types, unknown enum values and
// unknown messages, so a passing example test means something.
func TestProtoExampleParserRejectsBrokenExamples(t *testing.T) {
	files := loadProtoFiles(t)
	cases := []struct {
		name protoreflect.FullName
		json string
	}{
		{"zeroray.edge.v1.AuthorizeRequest", `{"sessionId":"x","notAField":1}`},
		{"zeroray.edge.v1.AuthorizeRequest", `{"sessionId":42}`},
		{"zeroray.tunnel.v1.StreamOpen", `{"streamType":"STREAM_TYPE_UDP"}`},
		{"zeroray.tunnel.v1.ControlMessage", `{"hello":{},"ping":{}}`},
		{"zeroray.edge.v1.NoSuchMessage", `{}`},
	}
	for _, c := range cases {
		if _, err := parseExample(files, c.name, []byte(c.json)); err == nil {
			t.Errorf("%s %s: parsed, want error", c.name, c.json)
		}
	}
	if _, err := exampleMessageName("Bad.json"); err == nil {
		t.Error("exampleMessageName accepted a file name without a case")
	}
}
