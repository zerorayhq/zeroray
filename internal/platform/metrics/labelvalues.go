package metrics

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// HTTPMethods are the method label values of observability.md section 3.2;
// any other method is labelled OtherValue.
var HTTPMethods = []string{"GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH"}

// OtherValue labels a method, reason or opcode outside its bounded set, and
// UnmatchedRoute a request that matches no operation (section 3.2).
const (
	OtherValue     = "other"
	UnmatchedRoute = "unmatched"
)

var (
	snakeValue = regexp.MustCompile(`^[a-z0-9]+(_[a-z0-9]+)*$`)
	uuidValue  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	grpcName   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.]*$`)
	// routeValue is a route template: absolute path segments of literal
	// characters and {parameter} placeholders, with custom methods such as
	// /sessions/{id}:terminate; no query and no percent-encoding.
	routeValue = regexp.MustCompile(`^(/([A-Za-z0-9._~:-]|\{[A-Za-z0-9_]+\})+)+/?$|^/$`)
	// idSegment is a literal path segment that is an ID (UUID or a number),
	// the sign of a raw path in place of a template.
	idSegment = regexp.MustCompile(`^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9]+)(:.*)?$`)
	// remoteOpcodes is the IF-7 instruction allow-list (the opcode label
	// values besides other).
	remoteOpcodes = []string{"size", "mouse", "touch", "key", "sync", "nop", "disconnect", "clipboard",
		"file", "put", "get", "blob", "end", "ack", "argv", "zeroray-recording-ack", "filesystem",
		"body", "required"}
	grpcCodes = []string{"OK", "Canceled", "Unknown", "InvalidArgument", "DeadlineExceeded", "NotFound",
		"AlreadyExists", "PermissionDenied", "ResourceExhausted", "FailedPrecondition", "Aborted",
		"OutOfRange", "Unimplemented", "Internal", "Unavailable", "DataLoss", "Unauthenticated"}
	outcomes = append(append([]string{}, ResultOutcomes...), DecisionOutcomes...)
)

// checkLabelValue reports a label value outside the bounded set that
// section 3.2 allows for the label name. Labels whose values the section
// leaves to a contract (rule, opcode, check) are only checked for shape.
func checkLabelValue(name, value string) error {
	ok := true
	switch name {
	case "method":
		ok = value == OtherValue || slices.Contains(HTTPMethods, value)
	case "route":
		ok = value == UnmatchedRoute || routeValue.MatchString(value) && !hasIDSegment(value)
	case "code":
		n, err := strconv.Atoi(value)
		ok = err == nil && n >= 100 && n <= 599 && strconv.Itoa(n) == value
	case "grpc_code":
		ok = slices.Contains(grpcCodes, value)
	case "grpc_service", "grpc_method":
		ok = grpcName.MatchString(value)
	case "protocol":
		ok = slices.Contains(Protocols, value)
	case "stream_type":
		ok = slices.Contains(StreamTypes, value)
	case "outcome":
		ok = slices.Contains(outcomes, value)
	case "phase":
		ok = slices.Contains(DecisionPhases, value)
	case "opcode":
		ok = value == OtherValue || slices.Contains(remoteOpcodes, value)
	case "reason", "rule", "check":
		// Lower-case codes. Digits alone pass because the IF-7 close
		// reasons are numeric WebSocket close codes.
		ok = snakeValue.MatchString(value)
	case "ray_group", "endpoint":
		ok = uuidValue.MatchString(value)
	case "version", "revision", "goversion", "le":
		// build_info carries free text by design; le is the bucket bound.
	default:
		return nil // an unknown label name is reported by the label check
	}
	if !ok {
		return fmt.Errorf("label %s=%q is outside the values of observability.md section 3.2", name, value)
	}
	return nil
}

func hasIDSegment(route string) bool {
	for _, seg := range strings.Split(route, "/") {
		if idSegment.MatchString(seg) {
			return true
		}
	}
	return false
}
