// Package protocheck checks Protobuf messages of the IF-2, IF-3 and IF-10
// contracts against the conventions in api/proto/README.md and loads the
// contract examples from api/proto/examples (issue #9). The gRPC and tunnel
// fakes use it to validate what they receive and what tests program them
// to send.
package protocheck

import (
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	"github.com/zerorayhq/zeroray/api"
	// The generated packages register the contract types used by name.
	_ "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	_ "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	_ "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
)

var (
	// uuidPattern is a canonical lowercase UUID; the version is checked
	// separately so the error can say what is wrong.
	uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	// requestIDPattern is the request ID format of ADR-0005.
	requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	// keyIDPattern is base64url without padding of 16 bytes (22 characters).
	keyIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)
)

// EdgeServices lists the full names of the IF-2 Edge API services,
// including the IF-10 RecordingService and the AccessRequestService of
// time-limited access (priority L, ADR-0069).
var EdgeServices = []protoreflect.FullName{
	"zeroray.edge.v1.AuthService",
	"zeroray.edge.v1.AccessService",
	"zeroray.edge.v1.ConfigService",
	"zeroray.edge.v1.TunnelRegistryService",
	"zeroray.edge.v1.EnrollmentService",
	"zeroray.edge.v1.TelemetryService",
	"zeroray.edge.v1.RecordingService",
	"zeroray.edge.v1.AccessRequestService",
}

// idRule is the format rule of a string field named *_id.
type idRule int

const (
	ruleUUIDv7 idRule = iota
	ruleRequestID
	ruleKeyID
	ruleFree // names that are not ZeroRay resource IDs
)

// idRules lists the *_id fields that are not UUIDv7 resource IDs.
var idRules = map[protoreflect.Name]idRule{
	"request_id":       ruleRequestID,
	"key_id":           ruleKeyID,
	"recipient_key_id": ruleKeyID,
	"replica_id":       ruleFree, // replica name from its certificate
	"component_id":     ruleFree, // replica name or ray ID
	"external_id":      ruleFree, // group ID at the identity provider
}

// Validate checks m against the contract conventions:
//
//   - string fields named *_id hold canonical lowercase UUIDv7 values,
//     except request IDs (ADR-0005 pattern), key IDs (22 base64url
//     characters) and the names listed in idRules; empty values are allowed
//     because proto3 cannot express presence for strings;
//   - every oneof declared directly in m's message type has a case set (the
//     envelopes ControlMessage, WatchConfigResponse, AuthorizeResponse and
//     others are meaningless without one).
//
// It returns nil or an error listing every violation.
func Validate(m proto.Message) error {
	if m == nil {
		return fmt.Errorf("nil message")
	}
	var problems []string
	r := m.ProtoReflect()
	oneofs := r.Descriptor().Oneofs()
	for i := 0; i < oneofs.Len(); i++ {
		o := oneofs.Get(i)
		if o.IsSynthetic() {
			continue
		}
		if r.WhichOneof(o) == nil {
			problems = append(problems, fmt.Sprintf("%s: oneof %s has no case set", r.Descriptor().FullName(), o.Name()))
		}
	}
	walk(r, string(r.Descriptor().Name()), &problems)
	if len(problems) > 0 {
		return fmt.Errorf("%s", strings.Join(problems, "; "))
	}
	return nil
}

func walk(r protoreflect.Message, where string, problems *[]string) {
	r.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		loc := where + "." + string(fd.Name())
		switch {
		case fd.IsMap():
			if fd.MapValue().Kind() == protoreflect.MessageKind {
				v.Map().Range(func(k protoreflect.MapKey, mv protoreflect.Value) bool {
					walk(mv.Message(), fmt.Sprintf("%s[%v]", loc, k.Interface()), problems)
					return true
				})
			}
		case fd.IsList():
			l := v.List()
			for i := 0; i < l.Len(); i++ {
				item := fmt.Sprintf("%s[%d]", loc, i)
				switch fd.Kind() {
				case protoreflect.MessageKind, protoreflect.GroupKind:
					walk(l.Get(i).Message(), item, problems)
				case protoreflect.StringKind:
					checkID(fd, l.Get(i).String(), item, problems)
				}
			}
		case fd.Kind() == protoreflect.MessageKind || fd.Kind() == protoreflect.GroupKind:
			walk(v.Message(), loc, problems)
		case fd.Kind() == protoreflect.StringKind:
			checkID(fd, v.String(), loc, problems)
		}
		return true
	})
}

func checkID(fd protoreflect.FieldDescriptor, s, loc string, problems *[]string) {
	name := fd.Name()
	if s == "" || (!strings.HasSuffix(string(name), "_id") && !strings.HasSuffix(string(name), "_ids")) {
		return
	}
	single := protoreflect.Name(strings.TrimSuffix(string(name), "s"))
	rule, ok := idRules[single]
	if !ok {
		rule = ruleUUIDv7
	}
	switch rule {
	case ruleRequestID:
		if !requestIDPattern.MatchString(s) {
			*problems = append(*problems, fmt.Sprintf("%s: %q does not match %s", loc, s, requestIDPattern))
		}
	case ruleKeyID:
		if !keyIDPattern.MatchString(s) {
			*problems = append(*problems, fmt.Sprintf("%s: %q is not a 22-character base64url key ID", loc, s))
		}
	case ruleUUIDv7:
		if err := CheckUUIDv7(s); err != nil {
			*problems = append(*problems, fmt.Sprintf("%s: %v", loc, err))
		}
	}
}

// IsResourceIDField reports whether a string field with this name must hold
// a UUIDv7 resource ID under the conventions Validate enforces.
func IsResourceIDField(name protoreflect.Name) bool {
	n := string(name)
	if !strings.HasSuffix(n, "_id") && !strings.HasSuffix(n, "_ids") {
		return false
	}
	_, exception := idRules[protoreflect.Name(strings.TrimSuffix(n, "s"))]
	return !exception
}

// CheckUUIDv7 reports whether s is a canonical lowercase UUIDv7 with the
// RFC 9562 variant.
func CheckUUIDv7(s string) error {
	if !uuidPattern.MatchString(s) {
		return fmt.Errorf("%q is not a canonical lowercase UUID", s)
	}
	if s[14] != '7' {
		return fmt.Errorf("%q is not a version 7 UUID", s)
	}
	if !strings.ContainsRune("89ab", rune(s[19])) {
		return fmt.Errorf("%q does not have the RFC 9562 variant", s)
	}
	return nil
}

// Example is one contract example.
type Example struct {
	// Name is the case part of the file name, for example "basic".
	Name    string
	Message proto.Message
}

// Examples returns the examples of a message type, ordered by name. The
// examples are files named <full name>.<case>.json in api/proto/examples.
func Examples(fullName protoreflect.FullName) ([]Example, error) {
	mt, err := protoregistry.GlobalTypes.FindMessageByName(fullName)
	if err != nil {
		return nil, fmt.Errorf("protocheck: %s: %w", fullName, err)
	}
	files, err := fs.Glob(api.ProtoExamples, "proto/examples/"+string(fullName)+".*.json")
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	var out []Example
	for _, f := range files {
		data, err := api.ProtoExamples.ReadFile(f)
		if err != nil {
			return nil, err
		}
		m := mt.New().Interface()
		if err := protojson.Unmarshal(data, m); err != nil {
			return nil, fmt.Errorf("protocheck: %s: %w", f, err)
		}
		base := path.Base(f)
		name := strings.TrimSuffix(strings.TrimPrefix(base, string(fullName)+"."), ".json")
		out = append(out, Example{Name: name, Message: m})
	}
	return out, nil
}

// FirstExample returns a copy of the first example of a message type, or an
// error when the type has none.
func FirstExample(fullName protoreflect.FullName) (proto.Message, error) {
	ex, err := Examples(fullName)
	if err != nil {
		return nil, err
	}
	if len(ex) == 0 {
		return nil, fmt.Errorf("protocheck: no example for %s", fullName)
	}
	return proto.Clone(ex[0].Message), nil
}
